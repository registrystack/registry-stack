use crate::PeerPolicy;
use registry_platform_httpsec::TraceContext;
use registry_platform_httputil::client::{
    build_client, read_failure_kind, send_failure_kind, OutboundOptions, ServiceBaseUrl,
};
use registry_platform_httputil::{
    read_bounded, url::append_path_segments, validate_response_headers, ResponseHeaderError,
};
use reqwest::header::{HeaderMap, CONTENT_TYPE};
use reqwest::{Response, Url};

use crate::{BRegProtocolFailure, BaseRegistryClientConfig, BaseRegistryClientError};

#[derive(Clone)]
pub(crate) struct Transport {
    peer_policy: PeerPolicy,
    pub(crate) http: reqwest::Client,
    pub(crate) base_url: ServiceBaseUrl,
    pub(crate) maximum_response_bytes: u64,
    pub(crate) trace: Option<TraceContext>,
    detect_gateway_answers: bool,
}

impl Transport {
    pub(crate) fn new(config: &BaseRegistryClientConfig) -> Result<Self, BaseRegistryClientError> {
        let options = OutboundOptions {
            request_timeout: config.attempt_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: config.user_agent.as_deref(),
            trusted_root_certificates: config
                .trusted_root_certificates
                .as_deref()
                .map(Vec::as_slice),
        };
        let (base_url, http) = match &config.private_relay {
            Some(relay_config) => (
                relay_config.relay.base_url().clone(),
                relay_config
                    .relay
                    .build_client(options, relay_config.report_dns_refusal),
            ),
            None => {
                let base_url = ServiceBaseUrl::new(config.base_url.clone()).map_err(|_| {
                    BaseRegistryClientError::configuration("the service base URL is not usable")
                })?;
                (base_url, build_client(options))
            }
        };
        let http = http.map_err(BaseRegistryClientError::configuration)?;
        Ok(Self {
            peer_policy: config.peer_policy,
            http,
            base_url,
            maximum_response_bytes: config.maximum_response_bytes,
            trace: None,
            detect_gateway_answers: config.detect_gateway_answers,
        })
    }

    pub(crate) fn url(&self, segments: &[&str]) -> Result<Url, BaseRegistryClientError> {
        append_path_segments(self.base_url.as_url(), segments).map_err(|_| {
            BaseRegistryClientError::configuration("a route identifier cannot be encoded")
        })
    }

    pub(crate) async fn send(
        &self,
        mut request: reqwest::RequestBuilder,
    ) -> Result<Response, BaseRegistryClientError> {
        if let Some(trace) = &self.trace {
            let mut headers = HeaderMap::new();
            trace.apply(&mut headers);
            request = request.headers(headers);
        }
        let response = request
            .send()
            .await
            .map_err(|error| BaseRegistryClientError::transport(send_failure_kind(&error)))?;
        validate_response_headers(response.headers(), self.peer_policy).map_err(
            |error| match error {
                ResponseHeaderError::DevelopmentPeer => BaseRegistryClientError::DevelopmentPeer,
                _ => BaseRegistryClientError::protocol(
                    response.status().as_u16(),
                    BRegProtocolFailure::HeaderBounds,
                    None,
                ),
            },
        )?;
        let status = response.status().as_u16();
        if self.detect_gateway_answers
            && matches!(status, 401 | 403 | 503)
            && response.headers().contains_key("registry-session-answer")
        {
            return Err(BaseRegistryClientError::GatewayAnswer { status });
        }
        Ok(response)
    }

    pub(crate) async fn read(
        &self,
        response: Response,
        maximum: u64,
    ) -> Result<Vec<u8>, BaseRegistryClientError> {
        read_bounded(response, maximum.min(self.maximum_response_bytes))
            .await
            .map_err(|error| BaseRegistryClientError::transport(read_failure_kind(&error)))
    }
}

pub(crate) fn exact_media_type(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    matches!((values.next(), values.next()), (Some(value), None) if value.as_bytes() == expected.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BaseRegistryClient;
    use axum::{http::StatusCode, routing::get, Router};

    #[tokio::test]
    async fn gateway_answer_detection_observes_only_opted_in_marked_refusals() {
        for (status, marked) in [(401, true), (403, true), (503, true), (401, false)] {
            let app = Router::new().route(
                "/source/v1/registry",
                get(move || async move {
                    let mut headers = HeaderMap::new();
                    if marked {
                        headers.insert("registry-session-answer", "1".parse().unwrap());
                    }
                    (
                        StatusCode::from_u16(status).unwrap(),
                        headers,
                        "not a BReg Problem",
                    )
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!(
                "http://{}/source/",
                listener.local_addr().unwrap()
            ))
            .unwrap();
            let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let config = BaseRegistryClientConfig::new_without_peer_policy(url);
            let legacy = BaseRegistryClient::new(config.clone()).unwrap();
            let opted_in = BaseRegistryClient::new(config.with_gateway_answer_detection()).unwrap();
            let legacy_error = legacy
                .registry_metadata(Some("reviewer"))
                .await
                .unwrap_err();
            assert!(matches!(
                legacy_error,
                BaseRegistryClientError::Protocol {
                    status: observed,
                    failure: BRegProtocolFailure::TraceContext,
                    trace_id: None,
                    metadata: None,
                } if observed == status
            ));
            let error = opted_in
                .registry_metadata(Some("reviewer"))
                .await
                .unwrap_err();
            if marked {
                assert_eq!(error, BaseRegistryClientError::GatewayAnswer { status });
                assert_eq!(error.status(), Some(status));
            } else {
                assert_eq!(error, legacy_error);
                assert_eq!(
                    error.to_string().as_bytes(),
                    legacy_error.to_string().as_bytes()
                );
            }
            task.abort();
        }
    }
}

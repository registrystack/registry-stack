// SPDX-License-Identifier: Apache-2.0

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::client::{PrivateKeyJwt, PrivateKeyJwtConfig, TokenProvider};
use registry_platform_httputil::select::select_credential_destination;
use registry_platform_httputil::{DestinationClientError, FetchUrlPolicy, OutboundClientBuilder};
use registry_platform_yaml::LocalId;
use reqwest::{header, Method, Request};
use url::Url;

const TOKEN_TIMEOUT: Duration = Duration::from_secs(15);
const CALL_TIMEOUT: Duration = Duration::from_secs(902);
const MAXIMUM_REQUEST_BYTES: u64 = 8 * 1024 * 1024;
const MAXIMUM_ANSWER_BYTES: u64 = 4 * 1024 * 1024;

pub struct Call<'a> {
    pub function: &'a LocalId,
    pub subpath: Option<&'a str>,
    pub method: &'a str,
    pub body_file: Option<&'a Path>,
    pub key: &'a str,
}

pub struct Answer {
    pub status: u16,
    /// A printable redirect origin or an omission notice when the header was unsafe.
    pub location: Option<String>,
    pub outcome_unknown: bool,
    pub confirmed_not_written: bool,
    pub body: Result<Vec<u8>, CallError>,
}

impl Answer {
    pub async fn read(response: reqwest::Response, credential: &[u8]) -> Result<Self, CallError> {
        let has_marker = |marker: &[u8]| {
            response
                .headers()
                .get_all("registry-function-outcome")
                .iter()
                .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
                .any(|value| value.trim_ascii().eq_ignore_ascii_case(marker))
        };
        let marked_unknown = has_marker(b"unknown");
        let confirmed_not_written = !marked_unknown && has_marker(b"not-written");
        let status = response.status();
        let contains_credential = |value: &[u8]| {
            !credential.is_empty()
                && value
                    .windows(credential.len())
                    .any(|part| part == credential)
        };
        if let Some(coding) = response
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
            .map(<[u8]>::trim_ascii)
            .find(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
        {
            if marked_unknown {
                return Err(CallError::OutcomeUnknown);
            }
            let coding = std::str::from_utf8(coding)
                .ok()
                .filter(|value| value.bytes().all(|byte| byte.is_ascii_graphic()))
                .filter(|value| !contains_credential(value.as_bytes()))
                .unwrap_or("[omitted]");
            return Err(CallError::EncodedAnswer {
                status: status.as_u16(),
                coding: coding.to_owned(),
            });
        }
        let location = if status.is_redirection() {
            response.headers().get(header::LOCATION).map(|value| {
                value
                    .to_str()
                    .ok()
                    .filter(|value| !contains_credential(value.as_bytes()))
                    .and_then(|value| redirect_origin(value, response.url()))
                    .filter(|value| !contains_credential(value.as_bytes()))
                    .unwrap_or_else(|| "[omitted]".to_owned())
            })
        } else {
            None
        };
        let body = registry_platform_httputil::read_bounded(response, MAXIMUM_ANSWER_BYTES).await;
        // Without a recognized marker, a success whose body is incomplete cannot
        // settle the key. A complete body rejected by the credential check is a
        // separate output error.
        let outcome_unknown =
            marked_unknown || (!confirmed_not_written && status.is_success() && body.is_err());
        let body = body
            .map_err(|_| {
                Operational("the function answer could not be read within the 4 MiB response bound")
            })
            .and_then(|body| {
                if contains_credential(&body) {
                    return Err(Operational(
                        "the function answer contained the caller credential",
                    ));
                }
                Ok(body)
            });
        Ok(Self {
            status: status.as_u16(),
            location,
            outcome_unknown,
            confirmed_not_written,
            body,
        })
    }
}

fn redirect_origin(value: &str, request_url: &Url) -> Option<String> {
    if value.is_empty()
        || value.contains('\\')
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    let url = request_url.join(value).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
}

#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error("{0}")]
    Usage(&'static str),
    #[error("{0}")]
    Operational(&'static str),
    #[error("the function outcome is unknown")]
    OutcomeUnknown,
    #[error(
        "function-answer-encoded: the function answered HTTP {status} with Content-Encoding \
         {coding}. rstack function call prints only an unencoded answer."
    )]
    EncodedAnswer { status: u16, coding: String },
}

impl CallError {
    pub fn from_send(error: DestinationClientError) -> Self {
        match error {
            // Once a request may have been sent, a lost answer cannot settle its key.
            DestinationClientError::Request(error) if !error.is_connect() => Self::OutcomeUnknown,
            _ => Self::Operational("the machine door did not answer"),
        }
    }
}

use CallError::{Operational, Usage};

pub fn invoke(caller_file: &Path, call: &Call<'_>) -> Result<Answer, CallError> {
    // Product CLIs may already run inside Tokio. Own the blocking invocation
    // on another thread so its HTTP runtime has an independent lifetime.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .spawn_scoped(scope, || invoke_on_thread(caller_file, call))
            .map_err(|_| Operational("cannot start the function call thread"))?
            .join()
            .map_err(|_| Operational("the function call thread failed"))?
    })
}

fn invoke_on_thread(caller_file: &Path, call: &Call<'_>) -> Result<Answer, CallError> {
    let raw = crate::identity_generate::read_bounded(caller_file)
        .map_err(|_| Operational("cannot read the caller file"))?;
    let caller = super::read("function-caller.yaml", &raw)
        .map_err(|_| Usage("invalid caller file; run rstack identity check on it"))?;
    let mut target = Url::parse(caller.base_url.as_str())
        .map_err(|_| Usage("baseUrl must name the public service origin"))?;
    {
        let mut segments = target
            .path_segments_mut()
            .map_err(|_| Usage("baseUrl must name the public service origin"))?;
        segments
            .clear()
            .extend(["api", "machine", "functions", call.function.as_str()]);
        if let Some(path) = call.subpath {
            let path = path.strip_prefix('/').unwrap_or(path);
            for segment in path.split('/') {
                if segment.is_empty()
                    || matches!(segment, "." | "..")
                    || segment.contains(['\\', '?', '#', '%'])
                    || segment.chars().any(char::is_control)
                {
                    return Err(Usage(
                        "--path must contain non-empty, unescaped path segments",
                    ));
                }
                segments.push(segment);
            }
        }
    }
    let method = Method::from_bytes(call.method.as_bytes())
        .map_err(|_| Usage("--method must name an HTTP method"))?;
    let key = header::HeaderValue::from_str(call.key)
        .ok()
        .filter(|_| !call.key.trim().is_empty() && call.key.len() <= 256)
        .ok_or(Usage(
            "--key must be a non-empty HTTP header value of at most 256 bytes",
        ))?;
    let mut request = Request::new(method, target.clone());
    request.headers_mut().insert("idempotency-key", key);
    request.headers_mut().insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static("identity"),
    );
    if let Some(path) = call.body_file {
        let body = bounded_file(path, MAXIMUM_REQUEST_BYTES)
            .map_err(|_| Operational("cannot read --body within the 8 MiB request bound"))?;
        request.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        *request.body_mut() = Some(body.into());
    }

    let root = caller_file
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .map_err(|_| Operational("cannot resolve the caller file directory"))?;
    let resolver = caller
        .secret_providers
        .resolver(None)
        .map_err(|_| Operational("cannot configure the signing key provider"))?;
    let key_bytes = resolver
        .resolve_reference(&caller.signing_key_ref)
        .map_err(|_| Operational("cannot load the signing key named by signingKeyRef"))?;
    let signing_key = std::str::from_utf8(key_bytes.expose_secret())
        .ok()
        .and_then(|text| PrivateJwk::parse(text).ok())
        .ok_or(Operational(
            "signingKeyRef must resolve to a private signing JWK",
        ))?;
    let ca = caller
        .ca_file
        .map(|path| {
            bounded_file(
                &root.join(path),
                registry_platform_httputil::MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES as u64,
            )
            .map_err(|_| {
                Operational("cannot read the certificate authority bundle named by caFile")
            })
        })
        .transpose()?;
    let endpoint = Url::parse(caller.token_endpoint.as_str())
        .map_err(|_| Usage("tokenEndpoint must name an issuer endpoint"))?;
    let config = PrivateKeyJwtConfig::new(endpoint, caller.client_id.as_str(), signing_key)
        .with_audience(caller.client_assertion_audience.as_str())
        .with_resource(caller.audience)
        .with_scopes([super::scope(call.function)])
        .with_attempt_timeout(TOKEN_TIMEOUT)
        .with_fetch_url_policy(FetchUrlPolicy {
            deny_private_ranges: false,
            ..FetchUrlPolicy::https_or_loopback()
        });
    let destination = select_credential_destination(&target, None, &[])
        .map_err(|_| Usage("baseUrl requires HTTPS or numeric loopback HTTP"))?;
    let builder = OutboundClientBuilder::new()
        .timeout(CALL_TIMEOUT)
        .destination(&destination);
    let (config, builder) = match ca {
        Some(ca) => (
            config.with_trusted_root_certificates(ca.clone()),
            builder.trusted_root_certificates(ca),
        ),
        None => (config, builder),
    };
    let tokens = PrivateKeyJwt::new(config)
        .map_err(|_| Operational("cannot configure the client credential"))?;
    let client = builder
        .try_build()
        .map_err(|_| Operational("cannot configure the machine door HTTP client"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Operational("cannot start the HTTP client"))?;
    runtime.block_on(async {
        let token = tokens
            .bearer_token()
            .await
            .map_err(|_| Operational("the issuer did not supply a usable access token"))?;
        let authorization = token.authorization_header_value();
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, authorization.clone());
        let response = client
            .execute(request)
            .await
            .map_err(CallError::from_send)?;
        let credential = &authorization.as_bytes()[b"Bearer ".len()..];
        Answer::read(response, credential).await
    })
}

fn bounded_file(path: &Path, bound: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(bound + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > bound {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

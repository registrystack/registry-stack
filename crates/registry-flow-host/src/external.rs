// SPDX-License-Identifier: Apache-2.0
//! A single credential-free observation of an independently approved peer.
//! The installed worker owns retries, budget exhaustion and protected state.

use registry_flow::{Binding, Error, Invocation, Kind, Observation, Package, Result};
use registry_flow_core::{
    external::{self, HttpRead, Parameter, ReadResponse},
    Fields, Settings,
};
use registry_flow_core::{Occurrence, Operation, Step};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict_within, ParseLimits};
use registry_platform_config::sha256_uri;
use registry_platform_httputil::{
    self as http,
    destination::{
        authored_http_fixed_path, disallowed_path_scalar, is_script_visible_response_header_name,
        MAX_DESTINATION_OPERATION_TIMEOUT, MAX_DESTINATION_TARGET_BYTES,
    },
    loopback::{loopback_host, PrivateRange},
    select::{select_destination, validate_selected_fetch, SelectedDestination, TransportClass},
    FetchUrlError, PeerPolicy, ResponseHeaderError,
};
use registry_platform_posture::Posture;
use registry_platform_yaml::{ExternalId, LocalId};
use serde_json::{json, Value};
use std::{net::IpAddr, time::Duration};
use url::Url;

#[derive(serde::Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "ExternalRead")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Config {
    #[serde(default)]
    pub(crate) allowed_private_cidrs: registry_platform_config::PrivateRanges,
    pub(crate) maximum_response_bytes: registry_platform_yaml::BoundedU32<1, 1048576>,
}

impl Config {
    pub(crate) fn check(
        &self,
        origin: &registry_platform_yaml::Url,
        posture: Posture,
    ) -> Result<()> {
        let ranges = self
            .allowed_private_cidrs
            .ranges()
            .map_err(|_invalid_private_ranges| Error::Denied)?;
        destination(origin, posture, &ranges).map(|_| ())
    }

    pub(crate) fn install(
        &self,
        package: &Package,
        process: &str,
        step: &Step,
        op: &Operation,
        origin: &registry_platform_yaml::Url,
        posture: Posture,
    ) -> Result<FixedRead> {
        let install = ReadInstallation {
            process: process.into(),
            step: step.id.clone(),
            operation: step.reference.clone(),
            destination: package
                .bindings
                .get(&step.reference)
                .ok_or(Error::Incompatible)?
                .destination
                .clone(),
            recipient: op.recipient.clone(),
            settings: op.settings.clone(),
            origin: origin.clone(),
            posture,
            allowed_private_cidrs: self
                .allowed_private_cidrs
                .ranges()
                .map_err(|_invalid_private_ranges| Error::Denied)?,
            maximum_response_bytes: self.maximum_response_bytes.get() as usize,
        };
        FixedRead::new(
            package,
            &package.binding_revision()?,
            install,
            op.fixed_read().cloned().ok_or(Error::Incompatible)?,
            op.inputs.clone(),
            op.outputs.clone(),
        )
    }
}

/// Trusted operator inputs for one approved independent read. The installer
/// must verify the peer, recipient, purpose, exact operation and settings
/// against the approved deployment. No permission or origin comes from a run.
#[derive(Clone)]
pub struct ReadInstallation {
    pub process: String,
    pub step: String,
    pub operation: String,
    pub destination: String,
    pub recipient: LocalId,
    pub settings: Settings,
    pub origin: registry_platform_yaml::Url,
    pub posture: Posture,
    pub allowed_private_cidrs: Vec<PrivateRange>,
    pub maximum_response_bytes: usize,
}

pub struct FixedRead {
    install: ReadInstallation,
    binding: Binding,
    revision: String,
    institution: String,
    project: String,
    origin: Url,
    selection: SelectedDestination,
    mapping: HttpRead,
    inputs: Fields,
    outputs: Fields,
    timeout: Duration,
}

fn destination(
    config: &registry_platform_yaml::Url,
    posture: Posture,
    ranges: &[PrivateRange],
) -> Result<(Url, SelectedDestination)> {
    let origin = Url::parse(config.as_str()).map_err(|_invalid_read_origin| Error::Incompatible)?;
    let host = origin
        .host_str()
        .ok_or(Error::Incompatible)?
        .trim_end_matches('.');
    if authored_http_fixed_path(config.as_str(), &origin) != Ok("/")
        || origin.query().is_some()
        || origin.fragment().is_some()
        || origin.port_or_known_default() == Some(0)
        || loopback_host(host).is_some()
        || host.ends_with(".localhost")
    {
        return Err(Error::Denied);
    }
    let transport = match posture {
        Posture::Production => TransportClass::VerifiedTls,
        Posture::Development => {
            let ip = host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .map_err(|_invalid_private_address| Error::Denied)?;
            if !ranges.iter().any(|c| c.contains(ip)) {
                return Err(Error::Denied);
            }
            if config.is_https() {
                TransportClass::VerifiedTls
            } else {
                TransportClass::PrivateNetworkPlaintext
            }
        }
    };
    let selection = select_destination(&origin, Some(transport), ranges)
        .map_err(|_disallowed_destination| Error::Denied)?;
    if !matches!(origin.host(), Some(url::Host::Domain(_))) {
        validate_selected_fetch(&selection).map_err(|_disallowed_fetch| Error::Denied)?;
    }
    Ok((origin, selection))
}

impl FixedRead {
    /// Freeze a checked package's read against its independent binding revision.
    /// Production requires verified HTTPS. Disposable development peers must
    /// be private address literals inside explicit private ranges. The platform
    /// rechecks and pins every DNS answer before a GET. The binding supplies
    /// the single-attempt deadline (at most ten seconds). Bodies are capped at
    /// the operator's limit (at most one MiB). No request carries credentials.
    pub fn new(
        package: &Package,
        approved_revision: &str,
        install: ReadInstallation,
        mapping: HttpRead,
        inputs: Fields,
        outputs: Fields,
    ) -> Result<Self> {
        let binding = package
            .bindings
            .get(&install.operation)
            .ok_or(Error::Incompatible)?;
        let revision = package.binding_revision()?;
        let timeout = Duration::from_millis(binding.attempt_timeout_milliseconds);
        if revision != approved_revision
            || binding.kind != Kind::Read
            || binding.owner_expiry
            || install.destination != binding.destination
            || [
                &package.institution,
                &package.project,
                &install.process,
                &install.step,
                &install.operation,
                &binding.destination,
                &binding.audience,
                &binding.role,
            ]
            .iter()
            .any(|s| s.trim() != s.as_str() || ExternalId::new(s.as_str()).is_err())
            || timeout.is_zero()
            || timeout > MAX_DESTINATION_OPERATION_TIMEOUT
            || !(1..=1_048_576).contains(&install.maximum_response_bytes)
        {
            return Err(Error::Incompatible);
        }
        mapping
            .validate(&inputs, &outputs)
            .map_err(|_invalid_read_mapping| Error::Incompatible)?;
        mapping
            .validate_settings(&install.settings)
            .map_err(|_invalid_mapping_settings| Error::Incompatible)?;
        if mapping
            .responses
            .values()
            .flat_map(|r| r.fields.values())
            .filter_map(|f| f.header.as_deref())
            .any(|name| !is_script_visible_response_header_name(name))
        {
            return Err(Error::Incompatible);
        }

        let (origin, selection) = destination(
            &install.origin,
            install.posture,
            &install.allowed_private_cidrs,
        )?;
        Ok(Self {
            install,
            binding: binding.clone(),
            revision,
            institution: package.institution.clone(),
            project: package.project.clone(),
            origin,
            selection,
            mapping,
            inputs,
            outputs,
            timeout,
        })
    }

    fn values<'a>(&self, request: &'a Invocation) -> Result<&'a Value> {
        let installed = &self.install;
        let occurrence: Occurrence =
            serde_json::from_value(request.protected["occurrence"].clone())
                .map_err(|_invalid_protected_occurrence| Error::Denied)?;
        if occurrence.run != request.run.to_string()
            || occurrence.step != installed.step
            || request.protected["procedure"] != installed.process
        {
            return Err(Error::Denied);
        }
        let key = occurrence
            .effect(
                &self.institution,
                &self.project,
                &installed.operation,
                &self.binding.destination,
                "business",
            )
            .map_err(|_invalid_read_key| Error::Denied)?;
        let call = &request.call;
        if request.run.is_nil()
            || request.operation_key != key
            || request.binding_revision != self.revision
            || request.protected["process"] != installed.process
            || request.step != installed.step
            || request.operation != installed.operation
            || request.service_role != self.binding.role
            || request.destination != self.binding.destination
            || request.audience != self.binding.audience
            || request.deadline_seconds.is_some()
            || call["step"] != installed.step
            || call["operation"] != installed.operation
            || call
                .as_object()
                .is_none_or(|m| m.len() != installed.settings.len() + 3)
            || installed
                .settings
                .iter()
                .any(|(k, v)| call[k] != v.as_str())
        {
            return Err(Error::Denied);
        }
        self.mapping
            .validate_values(&self.inputs, &call["values"])
            .map_err(|_inputs_outside_mapping| Error::Invalid)?;
        Ok(&call["values"])
    }

    fn target(&self, values: &Value) -> Result<(SelectedDestination, String)> {
        let mut segments = Vec::new();
        let mut length = 0;
        for segment in self.mapping.path.split('/').skip(1) {
            if segment.is_empty() {
                continue;
            }
            let raw = match external::path_input(segment) {
                Some(name) => scalar(&values[name])?,
                None => segment.to_owned(),
            };
            length += 1 + raw.len();
            if length > MAX_DESTINATION_TARGET_BYTES
                || !http::destination::valid_path_value(&raw)
                || raw.chars().any(disallowed_path_scalar)
            {
                return Err(Error::Invalid);
            }
            segments.push(raw);
        }
        let mut target = http::url::append_path_segments(
            &self.origin,
            &segments.iter().map(String::as_str).collect::<Vec<_>>(),
        )
        .map_err(|_invalid_read_path| Error::Invalid)?;
        for q in &self.mapping.query {
            let Some(value) = parameter(&q.value, values)? else {
                continue;
            };
            if value.len() > MAX_DESTINATION_TARGET_BYTES || value.chars().any(char::is_control) {
                return Err(Error::Invalid);
            }
            target.query_pairs_mut().append_pair(&q.name, &value);
        }
        if target[url::Position::BeforePath..].len() > MAX_DESTINATION_TARGET_BYTES
            || !self.selection.admits_url(&target)
        {
            return Err(Error::Invalid);
        }
        let accept = match self.mapping.headers.get("Accept") {
            Some(p) => parameter(p, values)?.ok_or(Error::Invalid)?,
            None => "*/*".to_owned(),
        };
        if !external::valid_accept(&accept) {
            return Err(Error::Invalid);
        }
        let selected = select_destination(
            &target,
            Some(self.selection.transport()),
            &self.install.allowed_private_cidrs,
        )
        .map_err(|_disallowed_request_target| Error::Denied)?;
        Ok((selected, accept))
    }

    /// Dispatch once. Transport uncertainty never selects an HTTP response
    /// mapping, including its default or its after-budget outcome.
    pub async fn observe(&self, request: &Invocation) -> Observation {
        match tokio::time::timeout(self.timeout, self.read(request)).await {
            Ok(Ok(observation)) => observation,
            Ok(Err(error @ (Error::Denied | Error::Unauthenticated))) => {
                crate::failed_attempt(error)
            }
            Err(_) | Ok(Err(Error::Unavailable)) => Observation::Unknown,
            Ok(Err(_)) => Observation::Invalid,
        }
    }

    async fn read(&self, request: &Invocation) -> Result<Observation> {
        let (selection, accept) = self.target(self.values(request)?)?;
        // DNS is blocking. Only the check runs there. A timed-out lookup
        // cannot go on to dispatch a request after this future is dropped.
        let fetch = tokio::task::spawn_blocking(move || validate_selected_fetch(&selection))
            .await
            .map_err(|_resolver_task_failed| Error::Unavailable)?;
        // A route for an exhausted budget is reached by counted attempts.
        let unsent = || match self.mapping.after_budget {
            None => Ok(Observation::NotDispatched),
            Some(_) => Err(Error::Unavailable),
        };
        let fetch = match fetch {
            Ok(fetch) => fetch,
            Err(FetchUrlError::Dns { .. } | FetchUrlError::NoAddresses) => return unsent(),
            Err(_refused_by_the_address_policy) => return Err(Error::Denied),
        };
        let response = match fetch
            .get(
                &accept
                    .parse()
                    .map_err(|_invalid_accept_header| Error::Invalid)?,
                self.timeout,
            )
            .await
        {
            Ok(response) => response,
            Err(FetchUrlError::Request(error)) if error.is_connect() => return unsent(),
            Err(_request_may_have_left) => return Err(Error::Unavailable),
        };
        let status = response.status().as_u16();
        let (output, record) = answer(
            &request.operation,
            &self.mapping,
            &self.outputs,
            self.install.maximum_response_bytes,
            PeerPolicy::from_posture(self.install.posture),
            response,
        )
        .await
        .map_err(|e| unread(e, status))?;
        let evidence = json!({"key":request.operation_key,"recipient":self.install.recipient,
            "responseDigest":sha256_uri(&record)});
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: None,
        })
    }
}

/// A partner has no mark of its own in a plain read. An answer that is not in
/// the approved form can come from something in front of it, so the read goes
/// again.
fn unread(error: Error, status: u16) -> Error {
    match error {
        Error::Invalid => crate::foreign_answer(status),
        known => known,
    }
}

/// Read one answer in the approved form. Returns the output and the record
/// that the evidence is bound to.
async fn answer(
    operation: &str,
    mapping: &HttpRead,
    outputs: &Fields,
    limit: usize,
    peer: PeerPolicy,
    response: reqwest::Response,
) -> Result<(Value, Vec<u8>)> {
    http::validate_response_headers(response.headers(), peer).map_err(|e| {
        if e == ResponseHeaderError::DevelopmentPeer {
            Error::Denied
        } else {
            Error::Invalid
        }
    })?;
    let status = response.status().as_u16();
    match status {
        401 => return Err(Error::Unauthenticated),
        403 | 451 => return Err(Error::Denied),
        // Only a proxy answers 407.
        407 | 408 | 425 | 429 | 500..=599 => return Err(Error::Unavailable),
        _ => {}
    }
    let rule = mapping.response(status).ok_or(Error::Invalid)?;
    let header = |name: &str| -> Result<Option<String>> {
        let mut values = response.headers().get_all(name).iter();
        let first = values.next();
        if values.next().is_some() {
            return Err(Error::Invalid);
        }
        first
            .map(|v| {
                v.to_str()
                    .map(str::to_owned)
                    .map_err(|_non_text_response_header| Error::Invalid)
            })
            .transpose()
    };
    if header("content-encoding")?.is_some_and(|s| !s.eq_ignore_ascii_case("identity")) {
        return Err(Error::Invalid);
    }
    let mime = header("content-type")?;
    let mut output = json!({"status":rule.status});
    for (name, field) in &rule.fields {
        if let Some(h) = &field.header {
            if let Some(value) = header(h)? {
                output[name] = Value::String(value);
            }
        }
    }
    let bytes = http::read_bounded(response, limit as u64)
        .await
        .map_err(|e| match e {
            http::BoundedReadError::Transport(_) => Error::Unavailable,
            _ => {
                over_limit(operation, "maximumResponseBytes", limit);
                Error::Unavailable
            }
        })?;
    project(rule, mime.as_deref(), &bytes, &mut output)?;
    mapping
        .validate_values(outputs, &output)
        .map_err(|_outputs_outside_mapping| Error::Invalid)?;
    // Bind the status, wire bytes and selected header values. Retain only
    // the digest and routing evidence, never an owner receipt or raw body.
    let record = canonicalize_json(&json!([status, sha256_uri(&bytes), output]))
        .map_err(|_noncanonical_read_evidence| Error::Invalid)?;
    Ok((output, record))
}

#[async_trait::async_trait]
impl registry_flow::Owner for FixedRead {
    async fn permits(&self, request: &Invocation) -> bool {
        self.values(request).is_ok()
    }
    async fn observe(
        &self,
        request: &Invocation,
        mode: registry_flow::Mode,
        accepted: Option<&registry_flow::Acceptance>,
    ) -> Observation {
        if mode != registry_flow::Mode::Dispatch || accepted.is_some() {
            return Observation::Invalid;
        }
        self.observe(request).await
    }
}

/// The log names the installed provider alias, operation and limit. It repeats
/// neither an address nor any content.
fn over_limit(operation: &str, limit: &'static str, bytes: usize) {
    tracing::warn!(
        operation,
        limit,
        bytes,
        "a request or an answer is larger than the size limit in force; the lower limit of \
         the installation and the approved package applies"
    );
}

fn parameter(param: &Parameter, values: &Value) -> Result<Option<String>> {
    match param {
        Parameter::Value(v) => Ok(Some(v.clone())),
        Parameter::From(name) => values.get(name).map(scalar).transpose(),
    }
}

fn scalar(value: &Value) -> Result<String> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(_) | Value::Bool(_) => Ok(value.to_string()),
        _ => Err(Error::Invalid),
    }
}

fn project(rule: &ReadResponse, mime: Option<&str>, body: &[u8], output: &mut Value) -> Result<()> {
    let text = rule.fields.values().any(|f| f.body.is_some());
    let pointers = rule.fields.values().any(|f| f.pointer.is_some());
    let mut data = Value::Null;
    if text || pointers || rule.when.is_some() || !body.is_empty() {
        let mut parts = mime.ok_or(Error::Invalid)?.split(';').map(str::trim);
        let kind = parts.next().ok_or(Error::Invalid)?;
        let expected: &[&str] = if text {
            &["text/plain"]
        } else {
            &["application/json", "application/problem+json"]
        };
        if !expected.iter().any(|e| kind.eq_ignore_ascii_case(e))
            || parts
                .next()
                .is_some_and(|v| !v.eq_ignore_ascii_case("charset=utf-8"))
            || parts.next().is_some()
        {
            return Err(Error::Invalid);
        }
        data = if text {
            Value::String(
                std::str::from_utf8(body)
                    .map_err(|_non_utf8_response| Error::Invalid)?
                    .to_owned(),
            )
        } else {
            parse_json_strict_within(
                body,
                ParseLimits {
                    memory: 8 * 1024 * 1024,
                    depth: 64,
                },
            )
            .map_err(|_invalid_response_json| Error::Invalid)?
        };
    }
    if rule.when.as_ref().is_some_and(|w| !w.matches(&data)) {
        return Err(Error::Invalid);
    }
    for (key, field) in &rule.fields {
        if let Some(pointer) = &field.pointer {
            if let Some(value) = data.pointer(pointer) {
                if !matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_)) {
                    return Err(Error::Invalid);
                }
                output[key] = value.clone();
            }
        } else if field.body.is_some() {
            output[key] = data.take();
        }
        if let (Some(codes), Some(value)) = (&field.codes, output.get(key)) {
            if !codes.iter().any(|c| value == c.as_str()) {
                return Err(Error::Invalid);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

pub(crate) mod direct;
pub(crate) use direct::install;

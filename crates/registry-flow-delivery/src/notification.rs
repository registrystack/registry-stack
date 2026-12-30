// SPDX-License-Identifier: Apache-2.0

//! A fixed, two-field, acknowledgement protocol for an installed local office.
//! This receiver is independent of every Registry Stack product.
use std::{collections::BTreeMap, time::Duration};

use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httputil::{
    client::{build_client, BearerToken, OutboundOptions, ServiceBaseUrl},
    read_bounded, retry_after_seconds,
};
use registry_platform_yaml::{ExternalId, LocalId};
use reqwest::{header, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

use crate::{
    delivery::{identifier, local},
    digest, invalid_binding, invalid_evidence, Effect, Failure, Mode,
};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Protection {
    /// The owner keeps the business identity spent after the receipt expires.
    UniqueEvent,
    /// Never resend after a reservation, even when lookup reports absence.
    LookupOnly,
}

#[derive(Clone, Serialize)]
pub struct Operation {
    name: LocalId,
    version: u32,
    protection: Protection,
}

impl Operation {
    pub fn new(name: &str, version: u32, protection: Protection) -> Result<Self, Failure> {
        if version == 0 {
            return Err(Failure::Binding);
        }
        Ok(Self {
            name: local(name)?,
            version,
            protection,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Notification {
    event_ref: ExternalId,
    record: ExternalId,
}
impl Notification {
    pub fn new(event_ref: &str, record: &str) -> Result<Self, Failure> {
        let value = Self {
            event_ref: identifier(event_ref)?,
            record: identifier(record)?,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn event_ref(&self) -> &str {
        self.event_ref.as_str()
    }
    pub fn record(&self) -> &str {
        self.record.as_str()
    }

    pub fn validate(&self) -> Result<(), Failure> {
        for id in [self.event_ref(), self.record()] {
            if id.len() > 160
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
            {
                return Err(Failure::Binding);
            }
        }
        Ok(())
    }

    pub fn request_digest(&self) -> Result<String, Failure> {
        digest(self)
    }
}

/// The digest pins the actual deployment binding as well as the projection.
/// Persist this with the effect. Compare it before recovering from a restart.
pub struct Prepared {
    operation: Operation,
    key: String,
    digest: String,
    payload: Notification,
}

impl Prepared {
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Acknowledgement {
    pub acknowledgement: Uuid,
    pub event_ref: String,
    pub record: String,
}

impl Acknowledgement {
    /// The public result correlates the signed event. Keep the receiver's
    /// own acknowledgement ID in protected evidence.
    pub fn output(&self) -> Value {
        json!({"status":"acknowledged","ack":self.event_ref})
    }
}

pub struct Connection {
    base: ServiceBaseUrl,
    destination: ExternalId,
    client: reqwest::Client,
    operations: BTreeMap<(LocalId, u32), Operation>,
}

impl Connection {
    pub fn install(
        url: Url,
        destination: &str,
        operations: impl IntoIterator<Item = Operation>,
    ) -> Result<Self, Failure> {
        if !matches!(url.host(),Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            && !matches!(url.host(),Some(url::Host::Ipv6(ip)) if ip.is_loopback())
        {
            return Err(Failure::Binding);
        }
        let base = ServiceBaseUrl::new(url).map_err(|_invalid_office_url| Failure::Binding)?;
        let mut installed = BTreeMap::new();
        for operation in operations {
            if installed
                .insert((operation.name.clone(), operation.version), operation)
                .is_some()
            {
                return Err(Failure::Binding);
            }
        }
        let client = build_client(OutboundOptions {
            request_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(2),
            user_agent: None,
            trusted_root_certificates: None,
        })
        .map_err(|_client_build_failed| Failure::Unavailable)?;
        Ok(Self {
            base,
            destination: identifier(destination)?,
            client,
            operations: installed,
        })
    }

    fn binding(
        &self,
        key: &str,
        operation: &Operation,
        payload: &Notification,
    ) -> Result<String, Failure> {
        let installed = self
            .operations
            .get(&(operation.name.clone(), operation.version))
            .ok_or(Failure::Unavailable)?;
        digest(&(
            key,
            &self.destination,
            self.base.as_url().as_str(),
            installed,
            payload,
        ))
    }

    pub fn prepare(
        &self,
        effect: Effect<'_>,
        version: u32,
        payload: Notification,
    ) -> Result<Prepared, Failure> {
        self.prepare_key(
            effect.destination,
            effect.operation,
            version,
            &effect.key("notification")?,
            payload,
        )
    }

    /// Map a checked call. Neither a URL nor operation settings may be
    /// supplied by the caller. Compare the independently reserved step,
    /// qualified operation and owner before selecting the installation.
    pub fn prepare_call(
        &self,
        destination: &str,
        step: &str,
        operation: &str,
        version: u32,
        key: &str,
        call: &Value,
    ) -> Result<Prepared, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Call {
            step: String,
            operation: String,
            #[serde(default)]
            settings: BTreeMap<String, Value>,
            values: Notification,
        }
        let call: Call = serde_json::from_value(call.clone()).map_err(invalid_binding)?;
        let (alias, name) = operation.split_once('.').ok_or(Failure::Binding)?;
        if !call.settings.is_empty()
            || call.step != step
            || call.operation != operation
            || alias.is_empty()
            || step.is_empty()
        {
            return Err(Failure::Binding);
        }
        self.prepare_key(destination, name, version, key, call.values)
    }

    /// Use the original worker reservation verbatim for both routes. A
    /// replacement connection must not reinterpret a saved binding.
    pub fn prepare_key(
        &self,
        destination: &str,
        operation: &str,
        version: u32,
        key: &str,
        payload: Notification,
    ) -> Result<Prepared, Failure> {
        if destination != self.destination.as_str()
            || matches!(key, "" | "." | "..")
            || key.len() > 160
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        {
            return Err(Failure::Binding);
        }
        payload.validate()?;
        let name = local(operation)?;
        let operation = self
            .operations
            .get(&(name, version))
            .ok_or(Failure::Unavailable)?
            .clone();
        let digest = self.binding(key, &operation, &payload)?;
        Ok(Prepared {
            operation,
            key: key.to_owned(),
            digest,
            payload,
        })
    }

    pub fn validate(&self, command: &Prepared) -> Result<(), Failure> {
        if command.digest != self.binding(&command.key, &command.operation, &command.payload)? {
            return Err(Failure::Binding);
        }
        Ok(())
    }

    /// Lookup uses the exact key without issuing a second mutation.
    /// The bearer is supplied afresh for each exchange.
    pub async fn exchange(
        &self,
        command: &Prepared,
        bearer: &BearerToken,
        mode: Mode,
    ) -> Result<Acknowledgement, Failure> {
        self.observe(command, bearer, mode)
            .await?
            .ok_or(Failure::Unknown)
    }

    /// The office reports absence with a closed empty JSON object. This is
    /// authoritative for the instant of lookup only. A delayed submission
    /// or an expired receipt can have the same answer.
    pub async fn observe(
        &self,
        command: &Prepared,
        bearer: &BearerToken,
        mode: Mode,
    ) -> Result<Option<Acknowledgement>, Failure> {
        self.validate(command)?;
        if mode == Mode::Repeat && command.operation.protection != Protection::UniqueEvent {
            return Err(Failure::UnsafeRepeat);
        }
        let request = if mode == Mode::Lookup {
            let path = format!("v1/notifications/{}", command.key());
            self.client.get(
                self.base
                    .join(&path)
                    .map_err(|_invalid_office_path| Failure::Binding)?,
            )
        } else {
            let url = self
                .base
                .join("v1/notifications")
                .map_err(|_invalid_office_path| Failure::Binding)?;
            self.client
                .post(url)
                .header("Idempotency-Key", command.key())
                .json(&command.payload)
        };
        let response = request
            .header(header::AUTHORIZATION, bearer.authorization_header_value())
            .send()
            .await
            .map_err(|may_quote_url| {
                if mode != Mode::Lookup && may_quote_url.is_connect() {
                    Failure::NotSent
                } else {
                    Failure::Unknown
                }
            })?;
        let absent = mode == Mode::Lookup && response.status() == StatusCode::NOT_FOUND;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::NOT_FOUND if absent => (),
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => return Err(Failure::Denied),
            StatusCode::GONE => return Err(Failure::Expired),
            StatusCode::CONFLICT => return Err(Failure::Binding),
            // Only an office that takes an event once may get it again.
            StatusCode::TOO_MANY_REQUESTS
                if mode != Mode::Lookup
                    && command.operation.protection == Protection::UniqueEvent =>
            {
                return Err(Failure::Busy(
                    retry_after_seconds(response.headers(), 86_400),
                    None,
                ))
            }
            _ => return Err(Failure::Unknown),
        }
        if response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
        {
            return Err(Failure::InvalidEvidence);
        }
        let raw = read_bounded(response, 4096)
            .await
            .map_err(|_incomplete_owner_response| Failure::Unknown)?;
        let value = parse_json_strict(&raw)
            .map_err(|_may_quote_acknowledgement| Failure::InvalidEvidence)?;
        if absent {
            return if value == json!({}) {
                Ok(None)
            } else {
                Err(Failure::InvalidEvidence)
            };
        }
        let ack: Acknowledgement = serde_json::from_value(value).map_err(invalid_evidence)?;
        if ack.acknowledgement.is_nil()
            || ack.event_ref != command.payload.event_ref()
            || ack.record != command.payload.record()
        {
            return Err(Failure::InvalidEvidence);
        }
        Ok(Some(ack))
    }
}

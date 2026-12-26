// SPDX-License-Identifier: Apache-2.0

//! A fixed, two-field, acknowledgement protocol for an installed local office.
//! This receiver is independent of every Registry Stack product.
use std::{collections::BTreeMap, time::Duration};

use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httputil::{
    client::{build_client, BearerToken, OutboundOptions, ServiceBaseUrl},
    read_bounded,
};
use registry_platform_yaml::{ExternalId, LocalId};
use reqwest::{header, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::{digest, Effect, Failure, Mode};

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
            name: LocalId::new(name).map_err(|_| Failure::Binding)?,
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
        let id = |s: &str| ExternalId::new(s).map_err(|_| Failure::Binding);
        let value = Self {
            event_ref: id(event_ref)?,
            record: id(record)?,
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
            if !id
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
    pub ack_ref: Uuid,
    pub event_ref: String,
    pub key: String,
    pub operation: String,
    pub version: u32,
    pub request_digest: String,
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
        let base = ServiceBaseUrl::new(url).map_err(|_| Failure::Binding)?;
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
        .map_err(|_| Failure::Unavailable)?;
        Ok(Self {
            base,
            destination: ExternalId::new(destination).map_err(|_| Failure::Binding)?,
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
        if effect.destination != self.destination.as_str() {
            return Err(Failure::Binding);
        }
        payload.validate()?;
        let name = LocalId::new(effect.operation).map_err(|_| Failure::Binding)?;
        let operation = self
            .operations
            .get(&(name, version))
            .ok_or(Failure::Unavailable)?
            .clone();
        let key = effect.key("notification")?;
        let digest = self.binding(&key, &operation, &payload)?;
        Ok(Prepared {
            operation,
            key,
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

    /// The two routes share the exact key, operation, version and body.
    /// The bearer is supplied afresh for each exchange.
    pub async fn exchange(
        &self,
        command: &Prepared,
        bearer: &BearerToken,
        mode: Mode,
    ) -> Result<Acknowledgement, Failure> {
        self.validate(command)?;
        if mode == Mode::Repeat && command.operation.protection != Protection::UniqueEvent {
            return Err(Failure::UnsafeRepeat);
        }
        let path = if mode == Mode::Lookup {
            "v1/notifications/receipt"
        } else {
            "v1/notifications"
        };
        let url = self.base.join(path).map_err(|_| Failure::Binding)?;
        let response = self
            .client
            .post(url)
            .header(header::AUTHORIZATION, bearer.authorization_header_value())
            .header("Idempotency-Key", command.key())
            .header("Registry-Operation", command.operation.name.as_str())
            .header("Registry-Version", command.operation.version)
            .json(&command.payload)
            .send()
            .await
            .map_err(|_| Failure::Unknown)?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => return Err(Failure::Denied),
            StatusCode::GONE => return Err(Failure::Expired),
            StatusCode::CONFLICT => return Err(Failure::Binding),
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
            .map_err(|_| Failure::Unknown)?;
        let value = parse_json_strict(&raw).map_err(|_| Failure::InvalidEvidence)?;
        let ack: Acknowledgement =
            serde_json::from_value(value).map_err(|_| Failure::InvalidEvidence)?;
        if ack.ack_ref.is_nil()
            || ack.key != command.key
            || ack.event_ref != command.payload.event_ref()
            || ack.operation != command.operation.name.as_str()
            || ack.version != command.operation.version
            || ack.request_digest != command.payload.request_digest()?
        {
            return Err(Failure::InvalidEvidence);
        }
        Ok(ack)
    }
}

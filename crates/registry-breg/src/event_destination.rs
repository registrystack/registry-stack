// SPDX-License-Identifier: Apache-2.0
//! Activation of deployment bindings for governed hook destinations.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::Duration,
};

use ipnet::IpNet;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::{ProtectedSecret, SecretError, SecretReference, SecretResolver};
use registry_platform_crypto::delivery_signature::{
    distinct_delivery_keys, DeliveryKey, DeliveryKeyError, DeliveryKeys,
};
use registry_platform_hooks::{
    delivery::{
        CapturedBinding, HookDestination, SharedUrlDestination, UrlDestination, UrlDestinationParts,
    },
    HookHandlerKind,
};
use registry_platform_httputil::destination::{
    DestinationDnsFamily, DestinationProfile, DestinationTlsMaterial, EventDestinationPolicy,
    EventDestinationRequestTemplate, MAX_DESTINATION_ORIGIN_URL_BYTES,
    MAX_DESTINATION_PRIVATE_CIDRS, MAX_DESTINATION_REQUEST_BODY_BYTES,
    MAX_DESTINATION_REQUEST_HEADER_BYTES, MAX_DESTINATION_TARGET_BYTES,
};
use registry_platform_httputil::select::{select_destination, TransportClass};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::contract::Classification;
use crate::{
    compiler::{
        HookRetrySchedule, MAX_HOOK_ATTEMPTS, MAX_HOOK_ATTEMPT_TIMEOUT_MS, MAX_HOOK_PAYLOAD_BYTES,
        MIN_HOOK_ATTEMPT_TIMEOUT_MS,
    },
    model::CompiledRegistry,
};

const DESTINATION_BINDING_SCHEMA_VERSION: &str = "breg.event-destinations/v1";
const MAX_EVENT_REQUEST_BYTES: usize = MAX_DESTINATION_TARGET_BYTES
    + MAX_DESTINATION_REQUEST_HEADER_BYTES
    + MAX_DESTINATION_REQUEST_BODY_BYTES;

const _: () = assert!(MAX_HOOK_PAYLOAD_BYTES as usize == MAX_DESTINATION_REQUEST_BODY_BYTES);

/// Value-free refusal while activating deployed event destinations.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum EventDestinationActivationError {
    #[error("event destination activation found an invalid deployment binding")]
    InvalidBinding,
    #[error("event destination activation requires an exact compiled binding set")]
    InventoryMismatch,
    #[error("event destination runtime ceilings exceed compiled delivery authority")]
    DeliveryCeilingWidening,
    #[error("destinations.hooks.{destination}.classificationCeiling is {ceiling}, but hook {hook} sends {required} data. Set it to {required} if the receiver may hold such data, or give the hook another destination.")]
    ClassificationAboveCeiling {
        destination: String,
        ceiling: &'static str,
        hook: String,
        required: &'static str,
    },
    #[error("event destination secret resolution failed")]
    Secret,
    #[error("{path} could not be resolved: {reason}. {action}")]
    SigningKeyUnavailable {
        path: String,
        reason: String,
        action: &'static str,
    },
    #[error("{path} has {length} bytes (trailing newline: {trailing_newline}). {}", signing_key_action(.reason))]
    InvalidSigningKey {
        path: String,
        length: usize,
        trailing_newline: bool,
        reason: DeliveryKeyError,
    },
    #[error("{first} and {second} resolve to the same key bytes. Give {second} its own key by writing 32 new random bytes to another secret and referencing it there.")]
    RepeatedSigningKey { first: String, second: String },
    #[error("{previous} holds the same bytes as {current}. To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}.")]
    PreviousEqualsCurrent { current: String, previous: String },
    #[error("event destination TLS material is invalid")]
    InvalidTlsMaterial,
}

pub(crate) const CURRENT_KEY_MEMBER: &str = "hmacSha256KeyRef";
pub(crate) const PREVIOUS_KEY_MEMBER: &str = "previousHmacSha256KeyRef";

pub(crate) fn present_hook_key_reference<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<SecretReference>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    SecretReference::deserialize(deserializer).map(Some)
}

pub(crate) fn signing_key_action(reason: &DeliveryKeyError) -> &'static str {
    match reason {
        DeliveryKeyError::TooShort { .. } | DeliveryKeyError::TooLong { .. } => {
            "Supply 32 to 64 exact key bytes."
        }
        DeliveryKeyError::SecretText => "Supply the exact key bytes without the whsec_ encoding.",
        DeliveryKeyError::PreviousEqualsCurrent => unreachable!("key equality has both paths"),
    }
}

fn resolve_delivery_key(
    secrets: &SecretResolver,
    path: &str,
    reference: &SecretReference,
) -> Result<DeliveryKey> {
    let secret = secrets
        .resolve_binary_reference(reference)
        .map_err(
            |error| EventDestinationActivationError::SigningKeyUnavailable {
                path: path.to_owned(),
                reason: error.to_string(),
                action: error.suggested_action(),
            },
        )?;
    let bytes = secret.expose_secret();
    let length = bytes.len();
    let trailing_newline = bytes.ends_with(b"\n");
    let key = DeliveryKey::new(bytes).map_err(|reason| {
        EventDestinationActivationError::InvalidSigningKey {
            path: path.to_owned(),
            length,
            trailing_newline,
            reason,
        }
    })?;
    Ok(key)
}

pub(crate) fn resolve_delivery_keys(
    secrets: &SecretResolver,
    block: &str,
    current: &SecretReference,
    previous: Option<&SecretReference>,
) -> Result<DeliveryKeys> {
    let current = resolve_delivery_key(secrets, &format!("{block}.{CURRENT_KEY_MEMBER}"), current)?;
    let Some(previous) = previous else {
        return Ok(DeliveryKeys::new(current, None).expect("one validated key"));
    };
    let path = format!("{block}.{PREVIOUS_KEY_MEMBER}");
    let previous = resolve_delivery_key(secrets, &path, previous)?;
    DeliveryKeys::new(current, Some(previous)).map_err(|_| {
        EventDestinationActivationError::PreviousEqualsCurrent {
            current: format!("{block}.{CURRENT_KEY_MEMBER}"),
            previous: path,
        }
    })
}

pub(crate) fn labeled_delivery_keys<'a>(
    block: &str,
    keys: &'a DeliveryKeys,
) -> impl Iterator<Item = (String, &'a DeliveryKey)> + use<'a> {
    std::iter::once((format!("{block}.{CURRENT_KEY_MEMBER}"), keys.current())).chain(
        keys.previous()
            .map(|key| (format!("{block}.{PREVIOUS_KEY_MEMBER}"), key)),
    )
}

impl From<SecretError> for EventDestinationActivationError {
    fn from(_error: SecretError) -> Self {
        Self::Secret
    }
}

pub type Result<T> = std::result::Result<T, EventDestinationActivationError>;

/// The exact activated deployment bindings for one compiled Registry.
///
/// The registry deliberately has no iterator over configured names. A caller
/// must already hold a compiler-issued logical destination id to obtain a
/// binding.
pub struct ActivatedEventDestinationRegistry {
    binding_digest: String,
    bindings: BTreeMap<String, Arc<UrlDestination>>,
    payload_retention: Duration,
}

/// The activated destinations a package activation checks retained work
/// against.
///
/// This inventory deliberately exposes no URL, path, TLS material, or secret
/// reference. It only answers whether an activated destination is the
/// recipient a retained delivery was captured for.
#[derive(Clone, Default)]
pub struct EventDestinationCompatibilityInventory {
    destinations: BTreeMap<String, SharedUrlDestination>,
}

impl EventDestinationCompatibilityInventory {
    #[must_use]
    pub fn binding_digest(&self, logical_destination_id: &str) -> Option<&str> {
        self.destinations
            .get(logical_destination_id)
            .map(HookDestination::binding_digest)
    }

    /// Whether the delivery worker would send a delivery captured under this
    /// binding to the destination it names.
    pub(crate) fn accepts(&self, captured: &CapturedBinding<'_>) -> bool {
        captured
            .logical_destination_id
            .and_then(|logical_id| self.destinations.get(logical_id))
            .is_some_and(|destination| destination.accepts(captured))
    }
}

impl fmt::Debug for EventDestinationCompatibilityInventory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EventDestinationCompatibilityInventory")
            .field("binding_count", &self.destinations.len())
            .finish()
    }
}

impl ActivatedEventDestinationRegistry {
    pub(crate) fn activate(
        compiled: &CompiledRegistry,
        configured: &EventDestinationConfigs,
        secrets: &SecretResolver,
        other_keys: Vec<(String, &DeliveryKey)>,
        peer_policy: registry_platform_httputil::PeerPolicy,
    ) -> Result<Self> {
        configured
            .check_against(compiled)
            .map_err(|refusal| *refusal.error)?;

        let mut policies = configured
            .bindings
            .iter()
            .map(|(id, config)| {
                config
                    .platform_binding(id)
                    .map(|policy| (id, policy.with_peer_policy(peer_policy)))
                    .map_err(|_| EventDestinationActivationError::InvalidBinding)
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut keys = configured
            .bindings
            .iter()
            .map(|(id, config)| {
                let block = format!("destinations.hooks.{id}");
                resolve_delivery_keys(
                    secrets,
                    &block,
                    &config.hmac_sha256_key_ref,
                    config.previous_hmac_sha256_key_ref.as_ref(),
                )
                .map(|keys| (id, keys))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let labeled_keys = keys
            .iter()
            .flat_map(|(id, keys)| labeled_delivery_keys(&format!("destinations.hooks.{id}"), keys))
            .chain(other_keys)
            .collect::<Vec<_>>();
        distinct_delivery_keys(labeled_keys.iter().map(|(path, key)| (path.as_str(), *key)))
            .map_err(
                |error| EventDestinationActivationError::RepeatedSigningKey {
                    first: error.first().to_owned(),
                    second: error.second().to_owned(),
                },
            )?;

        let mut bindings = BTreeMap::new();
        for (logical_id, config) in &configured.bindings {
            let deliveries = compiled
                .event_deliveries()
                .deliveries
                .iter()
                .filter(|delivery| delivery.destination_id.as_deref() == Some(logical_id.as_str()))
                .collect::<Vec<_>>();
            let maximum_payload_bytes = deliveries
                .iter()
                .map(|delivery| delivery.maximum_payload_bytes)
                .max()
                .ok_or(EventDestinationActivationError::InventoryMismatch)?;
            let resolved_keys = keys
                .remove(logical_id)
                .expect("one resolved key set per destination");
            let activated = config.activate(
                logical_id,
                maximum_payload_bytes,
                secrets,
                resolved_keys,
                policies
                    .remove(logical_id)
                    .expect("one policy per destination"),
            )?;
            if bindings
                .insert(logical_id.clone(), Arc::new(activated))
                .is_some()
            {
                return Err(EventDestinationActivationError::InventoryMismatch);
            }
        }

        Ok(Self {
            binding_digest: configured.binding_digest()?,
            bindings,
            payload_retention: Duration::from_secs(7 * 24 * 60 * 60),
        })
    }

    pub(crate) fn with_payload_retention(mut self, payload_retention: Duration) -> Self {
        self.payload_retention = payload_retention;
        self
    }

    /// Deployment-selected lifetime of a retained pending or dead-letter body.
    #[must_use]
    pub fn payload_retention(&self) -> Duration {
        self.payload_retention
    }

    /// Digest of the exact non-secret deployment binding document.
    #[must_use]
    pub fn binding_digest(&self) -> &str {
        &self.binding_digest
    }

    /// Look up a binding only by its compiler-issued logical destination id.
    #[must_use]
    pub fn lookup(&self, compiled_logical_id: &str) -> Option<&UrlDestination> {
        self.bindings.get(compiled_logical_id).map(Arc::as_ref)
    }

    /// Owned handle to a binding, for callers that carry it across an await
    /// point. Same lookup discipline as [`Self::lookup`].
    #[must_use]
    pub fn lookup_shared(&self, compiled_logical_id: &str) -> Option<Arc<UrlDestination>> {
        self.bindings.get(compiled_logical_id).cloned()
    }

    /// Build the inventory used to keep queued delivery compatible across a
    /// package activation.
    #[must_use]
    pub fn compatibility_inventory(&self) -> EventDestinationCompatibilityInventory {
        EventDestinationCompatibilityInventory {
            destinations: self
                .bindings
                .iter()
                .map(|(logical_id, destination)| {
                    (
                        logical_id.clone(),
                        SharedUrlDestination(Arc::clone(destination)),
                    )
                })
                .collect(),
        }
    }
}

impl fmt::Debug for ActivatedEventDestinationRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ActivatedEventDestinationRegistry")
            .field("binding_digest", &self.binding_digest)
            .field("binding_count", &self.bindings.len())
            .field("payload_retention", &self.payload_retention)
            .finish()
    }
}

/// A destination binding that does not fit the compiled hooks.
pub(crate) struct EventDestinationBindingRefusal {
    /// The RFC 6901 pointer into the runtime file.
    pub(crate) pointer: String,
    pub(crate) error: Box<EventDestinationActivationError>,
    pub(crate) reason: String,
}

#[derive(Clone, Default)]
pub(crate) struct EventDestinationConfigs {
    bindings: BTreeMap<String, EventDestinationConfig>,
}

impl EventDestinationConfigs {
    pub(crate) fn from_raw(raw: RawEventDestinationConfigs) -> ConfigResult<Self> {
        if raw.len() > 128 {
            return Err(EventDestinationConfigError);
        }
        let mut bindings = BTreeMap::new();
        for (logical_id, raw_config) in raw {
            if !valid_logical_destination_id(&logical_id) {
                return Err(EventDestinationConfigError);
            }
            let config = EventDestinationConfig::from_raw(&logical_id, raw_config)?;
            if bindings.insert(logical_id, config).is_some() {
                return Err(EventDestinationConfigError);
            }
        }
        Ok(Self { bindings })
    }

    /// Hold the destinations to the hooks of the compiled Registry: each
    /// logical destination a hook names is bound, no other one is, and no
    /// binding widens what the hook declares. Activation refuses the same.
    pub(crate) fn check_against(
        &self,
        compiled: &CompiledRegistry,
    ) -> std::result::Result<(), EventDestinationBindingRefusal> {
        let deliveries = &compiled.event_deliveries().deliveries;
        let compiled_ids = deliveries
            .iter()
            .filter_map(|delivery| delivery.destination_id.as_deref())
            .collect::<BTreeSet<_>>();
        if let Some(id) = compiled_ids
            .iter()
            .find(|id| !self.bindings.contains_key(**id))
        {
            return Err(EventDestinationBindingRefusal {
                pointer: "/destinations/hooks".to_owned(),
                error: Box::new(EventDestinationActivationError::InventoryMismatch),
                reason: format!(
                    "A hook of the package names the destination {id}, which destinations.hooks does not bind."
                ),
            });
        }
        for (id, config) in &self.bindings {
            let pointer = format!("/destinations/hooks/{id}");
            if !compiled_ids.contains(id.as_str()) {
                return Err(EventDestinationBindingRefusal {
                    pointer,
                    error: Box::new(EventDestinationActivationError::InventoryMismatch),
                    reason: format!("No hook of the package names the destination {id}."),
                });
            }
            let ceilings = &config.delivery_ceilings;
            for delivery in deliveries
                .iter()
                .filter(|delivery| delivery.destination_id.as_deref() == Some(id.as_str()))
            {
                if ceilings.attempt_timeout_milliseconds > delivery.attempt_timeout_ms
                    || ceilings.maximum_attempts > delivery.maximum_attempts
                {
                    return Err(EventDestinationBindingRefusal {
                        pointer: format!("{pointer}/deliveryCeilings"),
                        error: Box::new(EventDestinationActivationError::DeliveryCeilingWidening),
                        reason: format!(
                            "The delivery ceilings are above those of hook {}: an attempt timeout of {} milliseconds and {} attempts.",
                            delivery.event_id, delivery.attempt_timeout_ms, delivery.maximum_attempts
                        ),
                    });
                }
                if delivery.classification_ceiling > config.classification_ceiling {
                    let error = EventDestinationActivationError::ClassificationAboveCeiling {
                        destination: id.clone(),
                        ceiling: config.classification_ceiling.as_str(),
                        hook: delivery.event_id.clone(),
                        required: delivery.classification_ceiling.as_str(),
                    };
                    return Err(EventDestinationBindingRefusal {
                        pointer: format!("{pointer}/classificationCeiling"),
                        reason: error.to_string(),
                        error: Box::new(error),
                    });
                }
            }
        }
        Ok(())
    }

    /// The attempt limit of each destination, and how long its last attempt
    /// may end after the event was saved, when every attempt runs into its
    /// timeout.
    pub(crate) fn longest_deliveries(&self) -> impl Iterator<Item = (&str, u8, Duration)> {
        self.bindings.iter().map(|(logical_id, config)| {
            let ceilings = &config.delivery_ceilings;
            let schedule = HookRetrySchedule {
                maximum_attempts: ceilings.maximum_attempts,
                ..HookRetrySchedule::for_handler(HookHandlerKind::Url)
            };
            let waits = schedule.delays_ms().into_iter().map(u64::from).sum::<u64>();
            let attempts = u64::from(ceilings.maximum_attempts)
                * u64::from(ceilings.attempt_timeout_milliseconds);
            (
                logical_id.as_str(),
                ceilings.maximum_attempts,
                Duration::from_millis(waits + attempts),
            )
        })
    }

    fn binding_digest(&self) -> Result<String> {
        let destinations = self
            .bindings
            .iter()
            .map(|(logical_id, config)| config.digest_value(logical_id))
            .collect::<Vec<_>>();
        let value = json!({
            "schemaVersion": DESTINATION_BINDING_SCHEMA_VERSION,
            "eventDestinations": destinations,
        });
        canonical_binding_digest(&value)
    }
}

impl fmt::Debug for EventDestinationConfigs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EventDestinationConfigs")
            .field("binding_count", &self.bindings.len())
            .finish()
    }
}

#[derive(Clone)]
struct EventDestinationConfig {
    origin: String,
    path: String,
    network_profile: EventDestinationNetworkProfile,
    dns_family: EventDestinationDnsFamily,
    allowed_private_cidrs: Vec<IpNet>,
    hmac_sha256_key_ref: SecretReference,
    previous_hmac_sha256_key_ref: Option<SecretReference>,
    classification_ceiling: Classification,
    tls: Option<EventDestinationTlsConfig>,
    delivery_ceilings: EventDestinationDeliveryCeilings,
}

impl EventDestinationConfig {
    fn from_raw(logical_id: &str, raw: RawEventDestinationConfig) -> ConfigResult<Self> {
        if matches!(
            raw.network_profile,
            EventDestinationNetworkProfile::LoopbackHttp
        ) && raw.tls.is_some()
        {
            return Err(EventDestinationConfigError);
        }
        let hmac_sha256_key_ref = raw.hmac_sha256_key_ref;
        let tls = raw
            .tls
            .map(EventDestinationTlsConfig::from_raw)
            .transpose()?;
        let delivery_ceilings = EventDestinationDeliveryCeilings::from_raw(raw.delivery_ceilings)?;
        let allowed_private_cidrs = parse_private_cidrs(raw.allowed_private_cidrs)?;
        let config = Self {
            origin: raw.origin,
            path: raw.path,
            network_profile: raw.network_profile,
            dns_family: raw.dns_family,
            allowed_private_cidrs,
            hmac_sha256_key_ref,
            previous_hmac_sha256_key_ref: raw.previous_hmac_sha256_key_ref,
            classification_ceiling: raw.classification_ceiling,
            tls,
            delivery_ceilings,
        };
        config.platform_binding(logical_id)?;
        Ok(config)
    }

    fn platform_binding(&self, logical_id: &str) -> ConfigResult<EventDestinationPolicy> {
        let template = EventDestinationRequestTemplate::signed_event_delivery(
            &self.path,
            MAX_DESTINATION_REQUEST_BODY_BYTES,
            MAX_EVENT_REQUEST_BYTES,
        )
        .map_err(|_| EventDestinationConfigError)?;
        let policy = EventDestinationPolicy::new_with_dns_family(
            logical_id,
            &self.origin,
            self.network_profile.select(&self.origin)?,
            &self.allowed_private_cidrs,
            self.dns_family.platform(),
        )
        .map_err(|_| EventDestinationConfigError)?;
        policy
            .validate_request_template(&template)
            .map_err(|_| EventDestinationConfigError)?;
        Ok(policy)
    }

    fn activate(
        &self,
        logical_id: &str,
        maximum_payload_bytes: u32,
        secrets: &SecretResolver,
        keys: DeliveryKeys,
        mut policy: EventDestinationPolicy,
    ) -> Result<UrlDestination> {
        if let Some(tls) = &self.tls {
            let ca_bundle = tls
                .ca_bundle_ref
                .as_ref()
                .map(|reference| secrets.resolve_public_document_reference(reference))
                .transpose()?;
            let client_identity = tls
                .client_identity_ref
                .as_ref()
                .map(|reference| secrets.resolve_reference(reference))
                .transpose()?;
            let material = DestinationTlsMaterial::from_pem(
                ca_bundle.as_ref().map(ProtectedSecret::expose_secret),
                client_identity.as_ref().map(ProtectedSecret::expose_secret),
            )
            .map_err(|_| EventDestinationActivationError::InvalidTlsMaterial)?;
            policy = policy.require_configured_tls();
            policy
                .install_configured_tls(material)
                .map_err(|_| EventDestinationActivationError::InvalidTlsMaterial)?;
        }

        let maximum_payload_bytes = usize::try_from(maximum_payload_bytes)
            .map_err(|_| EventDestinationActivationError::InvalidBinding)?;
        let destination = self.digest_value(logical_id);
        UrlDestination::new(UrlDestinationParts {
            binding_digest: destination_binding_digest(&destination)?,
            request_target: self.path.clone(),
            policy,
            maximum_payload_bytes,
            keys,
            attempt_timeout: Duration::from_millis(u64::from(
                self.delivery_ceilings.attempt_timeout_milliseconds,
            )),
            maximum_attempts: self.delivery_ceilings.maximum_attempts,
        })
        // The recipient of a retained delivery is every other member of this
        // binding, so a changed timeout or attempt count keeps it.
        .and_then(|activated| {
            activated.with_digest_for_budget(move |timeout_ms, attempts| {
                let mut destination = destination.clone();
                destination["deliveryCeilings"] = delivery_ceilings_value(timeout_ms, attempts);
                destination_binding_digest(&destination).ok()
            })
        })
        .map_err(|_| EventDestinationActivationError::InvalidBinding)
    }

    fn digest_value(&self, logical_id: &str) -> Value {
        let tls = self.tls.as_ref().map(|tls| {
            json!({
                "caBundleRef": tls.ca_bundle_ref.as_ref().map(SecretReference::as_str),
                "clientIdentityRef": tls.client_identity_ref.as_ref().map(SecretReference::as_str),
            })
        });
        json!({
            "logicalId": logical_id,
            "origin": self.origin,
            "path": self.path,
            "networkProfile": self.network_profile.as_str(),
            "dnsFamily": self.dns_family.as_str(),
            "allowedPrivateCidrs": self.allowed_private_cidrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "hmacSha256KeyRef": self.hmac_sha256_key_ref.as_str(),
            "classificationCeiling": self.classification_ceiling,
            "tls": tls,
            "deliveryCeilings": delivery_ceilings_value(
                self.delivery_ceilings.attempt_timeout_milliseconds,
                self.delivery_ceilings.maximum_attempts,
            ),
        })
    }
}

fn delivery_ceilings_value(attempt_timeout_milliseconds: u32, maximum_attempts: u8) -> Value {
    json!({
        "attemptTimeoutMilliseconds": attempt_timeout_milliseconds,
        "maximumAttempts": maximum_attempts,
    })
}

fn destination_binding_digest(destination: &Value) -> Result<String> {
    canonical_binding_digest(&json!({
        "schemaVersion": DESTINATION_BINDING_SCHEMA_VERSION,
        "destination": destination,
    }))
}

#[derive(Clone)]
struct EventDestinationTlsConfig {
    ca_bundle_ref: Option<SecretReference>,
    client_identity_ref: Option<SecretReference>,
}

impl EventDestinationTlsConfig {
    fn from_raw(raw: RawEventDestinationTlsConfig) -> ConfigResult<Self> {
        let ca_bundle_ref = raw.ca_bundle_ref;
        let client_identity_ref = raw.client_identity_ref;
        if ca_bundle_ref.is_none() && client_identity_ref.is_none() {
            return Err(EventDestinationConfigError);
        }
        Ok(Self {
            ca_bundle_ref,
            client_identity_ref,
        })
    }
}

#[derive(Clone, Copy)]
struct EventDestinationDeliveryCeilings {
    attempt_timeout_milliseconds: u32,
    maximum_attempts: u8,
}

impl EventDestinationDeliveryCeilings {
    fn from_raw(raw: RawEventDestinationDeliveryCeilings) -> ConfigResult<Self> {
        Ok(Self {
            attempt_timeout_milliseconds: raw.attempt_timeout_milliseconds,
            maximum_attempts: raw.maximum_attempts,
        })
    }
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Copy)]
#[cfg_attr(feature = "schema", serde(rename_all = "kebab-case"))]
enum EventDestinationNetworkProfile {
    ProductionHttps,
    LoopbackHttp,
    #[cfg(feature = "postgres-test")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    PinnedLoopbackHttpsTest,
}

impl<'de> Deserialize<'de> for EventDestinationNetworkProfile {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use serde::de::Error as _;
        let profile = String::deserialize(deserializer)?;
        match profile.as_str() {
            "production-https" => Ok(Self::ProductionHttps),
            "loopback-http" => Ok(Self::LoopbackHttp),
            #[cfg(feature = "postgres-test")]
            "pinned-loopback-https-test" => Ok(Self::PinnedLoopbackHttpsTest),
            "loopback-development-http" => Err(registry_platform_yaml::Invalid::expected(
                "the current loopback network profile",
                "Write loopback-http in networkProfile.",
            )
            .into_error()),
            other => Err(D::Error::unknown_variant(
                other,
                &["production-https", "loopback-http"],
            )),
        }
    }
}

impl EventDestinationNetworkProfile {
    fn select(self, origin: &str) -> ConfigResult<DestinationProfile> {
        let transport = match self {
            Self::ProductionHttps => TransportClass::VerifiedTls,
            Self::LoopbackHttp => TransportClass::LoopbackPlaintext,
            #[cfg(feature = "postgres-test")]
            Self::PinnedLoopbackHttpsTest => {
                return Ok(DestinationProfile::PinnedLoopbackHttpsTest)
            }
        };
        if origin.len() > MAX_DESTINATION_ORIGIN_URL_BYTES {
            return Err(EventDestinationConfigError);
        }
        let url = url::Url::parse(origin).map_err(|_| EventDestinationConfigError)?;
        // The fixed policy keeps the authored origin and its existing DNS
        // address-family and range constraints.
        select_destination(&url, Some(transport), &[])
            .map(|selected| selected.profile())
            .map_err(|_| EventDestinationConfigError)
    }

    /// The word the binding digest is computed over. The digest is stored
    /// with every delivery the binding queued, so this word is independent
    /// of the spelling the runtime file writes.
    fn as_str(self) -> &'static str {
        match self {
            Self::ProductionHttps => "productionHttps",
            // Keep this digest input so retained loopback deliveries stay bound.
            Self::LoopbackHttp => "loopbackDevelopmentHttp",
            #[cfg(feature = "postgres-test")]
            Self::PinnedLoopbackHttpsTest => "pinnedLoopbackHttpsTest",
        }
    }
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum EventDestinationDnsFamily {
    DualStackStrict,
    Ipv4Only,
}

impl EventDestinationDnsFamily {
    fn platform(self) -> DestinationDnsFamily {
        match self {
            Self::DualStackStrict => DestinationDnsFamily::DualStackStrict,
            Self::Ipv4Only => DestinationDnsFamily::Ipv4Only,
        }
    }

    /// The word the binding digest is computed over. The digest is stored
    /// with every delivery the binding queued, so this word is independent
    /// of the spelling the runtime file writes.
    fn as_str(self) -> &'static str {
        match self {
            Self::DualStackStrict => "dualStackStrict",
            Self::Ipv4Only => "ipv4Only",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EventDestinationConfigError;

type ConfigResult<T> = std::result::Result<T, EventDestinationConfigError>;

pub(crate) type RawEventDestinationConfigs = BTreeMap<String, RawEventDestinationConfig>;

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RawEventDestinationConfig {
    /// Receiver origin without a path or query, such as `https://receiver.example.com`.
    origin: String,
    /// Absolute request path on the configured origin, such as `/events`.
    path: String,
    /// Verified HTTPS or HTTP confined to loopback addresses.
    network_profile: EventDestinationNetworkProfile,
    /// Address families to validate when resolving the destination.
    dns_family: EventDestinationDnsFamily,
    /// Explicitly allowed private network ranges in canonical CIDR notation.
    allowed_private_cidrs: Vec<String>,
    /// Runtime secret reference for the receiver's 32 to 64 exact HMAC-SHA-256 key bytes.
    hmac_sha256_key_ref: SecretReference,
    /// Optional previous signing key during rotation.
    #[serde(
        default,
        deserialize_with = "present_hook_key_reference",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    previous_hmac_sha256_key_ref: Option<SecretReference>,
    /// Highest permitted classification, including fields used only in event conditions.
    classification_ceiling: Classification,
    /// Optional private CA and client identity secret references for HTTPS.
    #[serde(default)]
    tls: Option<RawEventDestinationTlsConfig>,
    /// Per-destination limits that may tighten, but never increase, the compiled delivery limits.
    delivery_ceilings: RawEventDestinationDeliveryCeilings,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEventDestinationTlsConfig {
    /// PEM CA bundle secret reference, when the receiver uses a private
    /// certificate authority. Omitted, the platform's trusted roots verify
    /// the receiver. At least one of `caBundleRef` and `clientIdentityRef`
    /// is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca_bundle_ref: Option<SecretReference>,
    /// PEM client identity secret reference for mutual TLS. Omitted, the
    /// registry presents no client certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_identity_ref: Option<SecretReference>,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEventDestinationDeliveryCeilings {
    /// Maximum time allowed for one attempt, in milliseconds.
    #[serde(
        deserialize_with = "crate::contract::bounded_u32::<_, MIN_HOOK_ATTEMPT_TIMEOUT_MS, MAX_HOOK_ATTEMPT_TIMEOUT_MS>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::BoundedU32<MIN_HOOK_ATTEMPT_TIMEOUT_MS, MAX_HOOK_ATTEMPT_TIMEOUT_MS>"
        )
    )]
    attempt_timeout_milliseconds: u32,
    /// Maximum total attempts in one delivery generation, including the first
    /// attempt. Omitted, it is 100: the waits double from one second to one
    /// hour, so the last attempt comes 88 hours after the first.
    #[serde(
        default = "default_maximum_attempts",
        deserialize_with = "crate::contract::bounded_u8::<_, 1, { MAX_HOOK_ATTEMPTS as u32 }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, { MAX_HOOK_ATTEMPTS as u32 }>")
    )]
    maximum_attempts: u8,
}

const fn default_maximum_attempts() -> u8 {
    MAX_HOOK_ATTEMPTS
}

fn parse_private_cidrs(raw: Vec<String>) -> ConfigResult<Vec<IpNet>> {
    if raw.len() > MAX_DESTINATION_PRIVATE_CIDRS {
        return Err(EventDestinationConfigError);
    }
    let mut parsed = Vec::with_capacity(raw.len());
    for value in raw {
        let cidr = value
            .parse::<IpNet>()
            .map_err(|_| EventDestinationConfigError)?;
        if cidr.trunc() != cidr || cidr.to_string() != value {
            return Err(EventDestinationConfigError);
        }
        if parsed.last().is_some_and(|prior| prior >= &cidr) {
            return Err(EventDestinationConfigError);
        }
        parsed.push(cidr);
    }
    Ok(parsed)
}

fn valid_logical_destination_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn canonical_binding_digest(value: &Value) -> Result<String> {
    let canonical =
        canonicalize_json(value).map_err(|_| EventDestinationActivationError::InvalidBinding)?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(canonical))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured_policy(
        origin: &str,
        profile: &str,
        dns_family: &str,
        cidrs: &[&str],
    ) -> ConfigResult<EventDestinationPolicy> {
        let binding = serde_json::from_value(json!({
            "origin": origin,
            "path": "/events",
            "networkProfile": profile,
            "dnsFamily": dns_family,
            "allowedPrivateCidrs": cidrs,
            "hmacSha256KeyRef": "secret:file/hook-key",
            "classificationCeiling": "internal",
            "deliveryCeilings": {
                "attemptTimeoutMilliseconds": 2500,
                "maximumAttempts": 3,
            },
        }))
        .expect("a well-formed authored binding");
        EventDestinationConfig::from_raw("events", binding)?.platform_binding("events")
    }

    #[test]
    fn event_bindings_keep_their_configured_dns_family() {
        let private_https = configured_policy(
            "https://events.example/",
            "production-https",
            "ipv4-only",
            &["10.42.0.0/24"],
        )
        .expect("private HTTPS receiver with IPv4-only DNS");
        assert_eq!(private_https.dns_family(), DestinationDnsFamily::Ipv4Only);

        let loopback = configured_policy(
            "http://[::1]:8100/",
            "loopback-http",
            "dual-stack-strict",
            &[],
        )
        .expect("loopback HTTP receiver");
        assert_eq!(loopback.dns_family(), DestinationDnsFamily::DualStackStrict);
    }

    #[test]
    fn event_bindings_refuse_mismatched_profiles_and_invalid_origins() {
        for (origin, profile) in [
            ("http://10.42.0.2/", "loopback-http"),
            ("http://127.0.0.1/", "production-https"),
            ("https://127.0.0.1/", "loopback-http"),
            ("https://localhost/", "production-https"),
            ("https://events.example/unexpected", "production-https"),
        ] {
            assert!(
                configured_policy(origin, profile, "dual-stack-strict", &["10.42.0.0/24"]).is_err(),
                "{origin} using {profile}"
            );
        }
        assert!(configured_policy(
            "https://events.example/",
            "production-https",
            "ipv4-only",
            &["fd00::/8"],
        )
        .is_err());
    }

    #[cfg(feature = "postgres-test")]
    #[test]
    fn pinned_test_profile_still_accepts_local_https() {
        configured_policy(
            "https://localhost:8100/",
            "pinned-loopback-https-test",
            "dual-stack-strict",
            &[],
        )
        .expect("native pinned TLS fixture binding");
    }

    fn base_destination() -> EventDestinationConfig {
        let binding = serde_json::from_value(json!({
            "origin": "https://events.example/",
            "path": "/events",
            "networkProfile": "production-https",
            "dnsFamily": "dual-stack-strict",
            "allowedPrivateCidrs": [],
            "hmacSha256KeyRef": "secret:file/hook-key",
            "classificationCeiling": "internal",
            "deliveryCeilings": {
                "attemptTimeoutMilliseconds": 2500,
                "maximumAttempts": 3,
            },
        }))
        .expect("a well-formed authored binding");
        EventDestinationConfig::from_raw("events", binding).expect("a valid destination")
    }

    /// The deployment's one destination, `events`, as activation sees it.
    fn base_inventory() -> EventDestinationCompatibilityInventory {
        let config = base_destination();
        let destination = config
            .activate(
                "events",
                1024,
                &SecretResolver::disabled(),
                DeliveryKeys::new(DeliveryKey::new(&[0x51; 32]).unwrap(), None).unwrap(),
                config.platform_binding("events").unwrap(),
            )
            .expect("the destination activates");
        EventDestinationCompatibilityInventory {
            destinations: BTreeMap::from([(
                "events".to_owned(),
                SharedUrlDestination(Arc::new(destination)),
            )]),
        }
    }

    /// Whether the deployment still sends an event that was captured while
    /// its destination `logical_id` was configured as `config`.
    fn accepts_event_of(logical_id: &str, config: &EventDestinationConfig) -> bool {
        base_inventory().accepts(&CapturedBinding {
            handler_kind: Some(HookHandlerKind::Url),
            logical_destination_id: Some(logical_id),
            compiled_delivery_id: "events.case.created.webhook",
            package_revision: "captured",
            binding_digest: &destination_binding_digest(&config.digest_value(logical_id)).unwrap(),
            attempt_timeout_ms: i64::from(config.delivery_ceilings.attempt_timeout_milliseconds),
            maximum_attempts: i16::from(config.delivery_ceilings.maximum_attempts),
        })
    }

    #[test]
    fn a_waiting_event_may_differ_from_its_destination_only_in_its_attempt_budget() {
        let base = base_destination();
        assert!(accepts_event_of("events", &base));
        for (attempt_timeout_milliseconds, maximum_attempts) in [(2500, 100), (1000, 3), (900, 1)] {
            let budget = EventDestinationConfig {
                delivery_ceilings: EventDestinationDeliveryCeilings {
                    attempt_timeout_milliseconds,
                    maximum_attempts,
                },
                ..base.clone()
            };
            assert!(accepts_event_of("events", &budget));
        }

        let reference = |value: &str| SecretReference::parse(value).unwrap();
        let changed = [
            (
                "origin",
                EventDestinationConfig {
                    origin: "https://other.example/".to_owned(),
                    ..base.clone()
                },
            ),
            (
                "path",
                EventDestinationConfig {
                    path: "/other".to_owned(),
                    ..base.clone()
                },
            ),
            (
                "networkProfile",
                EventDestinationConfig {
                    network_profile: EventDestinationNetworkProfile::LoopbackHttp,
                    ..base.clone()
                },
            ),
            (
                "dnsFamily",
                EventDestinationConfig {
                    dns_family: EventDestinationDnsFamily::Ipv4Only,
                    ..base.clone()
                },
            ),
            (
                "allowedPrivateCidrs",
                EventDestinationConfig {
                    allowed_private_cidrs: vec!["10.42.0.0/24".parse().unwrap()],
                    ..base.clone()
                },
            ),
            (
                "hmacSha256KeyRef",
                EventDestinationConfig {
                    hmac_sha256_key_ref: reference("secret:file/other-key"),
                    ..base.clone()
                },
            ),
            (
                "classificationCeiling",
                EventDestinationConfig {
                    classification_ceiling: Classification::Restricted,
                    ..base.clone()
                },
            ),
            (
                "tls",
                EventDestinationConfig {
                    tls: Some(EventDestinationTlsConfig {
                        ca_bundle_ref: Some(reference("secret:file/ca")),
                        client_identity_ref: None,
                    }),
                    ..base.clone()
                },
            ),
        ];
        for (member, config) in &changed {
            assert!(!accepts_event_of("events", config), "{member} stays pinned");
        }
        assert!(
            !accepts_event_of("removed", &base),
            "logicalId stays pinned"
        );

        // Both TLS references count, also beside each other.
        let with_tls = |ca_bundle: &str, client_identity: &str| EventDestinationConfig {
            tls: Some(EventDestinationTlsConfig {
                ca_bundle_ref: Some(reference(ca_bundle)),
                client_identity_ref: Some(reference(client_identity)),
            }),
            ..base.clone()
        };
        let tls = with_tls("secret:file/ca", "secret:file/client");
        for (member, config) in [
            (
                "caBundleRef",
                with_tls("secret:file/other-ca", "secret:file/client"),
            ),
            (
                "clientIdentityRef",
                with_tls("secret:file/ca", "secret:file/other-client"),
            ),
        ] {
            assert_ne!(
                destination_binding_digest(&config.digest_value("events")).unwrap(),
                destination_binding_digest(&tls.digest_value("events")).unwrap(),
                "tls.{member} stays pinned"
            );
        }

        // A member added to the binding must be added to this test.
        let members = base.digest_value("events");
        assert_eq!(
            members
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            changed
                .iter()
                .map(|(member, _)| *member)
                .chain(["logicalId", "deliveryCeilings"])
                .collect()
        );
        assert_eq!(members["deliveryCeilings"].as_object().unwrap().len(), 2);
        assert_eq!(
            tls.digest_value("events")["tls"].as_object().unwrap().len(),
            2
        );
    }

    #[test]
    fn a_captured_event_needs_its_own_budget_and_destination() {
        let digest =
            destination_binding_digest(&base_destination().digest_value("events")).unwrap();
        let captured = CapturedBinding {
            handler_kind: Some(HookHandlerKind::Url),
            logical_destination_id: Some("events"),
            compiled_delivery_id: "events.case.created.webhook",
            package_revision: "captured",
            binding_digest: &digest,
            attempt_timeout_ms: 2500,
            maximum_attempts: 3,
        };
        let inventory = base_inventory();
        assert!(inventory.accepts(&captured));
        for refused in [
            // The stored digest was not made from the stored budget.
            CapturedBinding {
                maximum_attempts: 4,
                ..captured
            },
            CapturedBinding {
                attempt_timeout_ms: 2000,
                ..captured
            },
            CapturedBinding {
                logical_destination_id: Some("removed"),
                ..captured
            },
            CapturedBinding {
                logical_destination_id: None,
                ..captured
            },
        ] {
            assert!(!inventory.accepts(&refused), "{refused:?}");
        }
        assert!(!EventDestinationCompatibilityInventory::default().accepts(&captured));
        assert_eq!(
            format!("{inventory:?}"),
            "EventDestinationCompatibilityInventory { binding_count: 1 }"
        );
    }
}

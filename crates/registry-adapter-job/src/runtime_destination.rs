// SPDX-License-Identifier: Apache-2.0

//! Host-side activation of the one destination selected by an authored job.
//! Product clients and signing material stay here, outside the route engine.

use std::collections::BTreeMap;
#[cfg(any(feature = "direct-breg", feature = "signed-coordinator-event"))]
use std::sync::Arc;
#[cfg(any(feature = "direct-breg", feature = "signed-coordinator-event"))]
use std::time::Duration;

#[cfg(any(feature = "direct-breg", feature = "signed-coordinator-event"))]
use registry_adapter_core::AdapterEndpointBindings;
#[cfg(feature = "direct-breg")]
use registry_adapter_core::DirectBregMode;
#[cfg(feature = "signed-coordinator-event")]
use registry_adapter_core::EndpointBinding;
use registry_adapter_core::{AdapterJob, JobDestination};
use registry_adapter_engine::job::JobProgram;
use registry_adapter_engine::job_sources::JobRuntimeConfig;
use registry_platform_config::{SecretReference as DeliveryKeyReference, SecretResolver};
#[cfg(feature = "signed-coordinator-event")]
use registry_platform_crypto::delivery_signature::DeliveryKeys;
#[cfg(any(feature = "direct-breg", feature = "signed-coordinator-event"))]
use registry_platform_crypto::delivery_signature::{distinct_delivery_keys, DeliveryKey};
#[cfg(feature = "signed-coordinator-event")]
use registry_platform_httputil::{
    destination::{DestinationPolicyError, EventDestinationPolicy},
    select::{select_destination, DestinationSelectionError, TransportClass},
};
#[cfg(feature = "signed-coordinator-event")]
use registry_platform_yaml::ExternalId;
use registry_platform_yaml::{BoundedU64, LocalId, SecretReference, Url};
use serde::Deserialize;

use crate::destination::JobDestination as DestinationSeam;

/// Refuse an authored destination when its explicit release feature is not
/// present. No destination falls back to fixtures or another destination.
pub fn require_compiled_destination(destination: &JobDestination) -> Result<(), &'static str> {
    match destination {
        JobDestination::DirectBreg { .. } if !cfg!(feature = "direct-breg") => {
            Err("adapter.job.destination-direct-breg-not-compiled")
        }
        JobDestination::SignedCoordinatorEvent { .. }
            if !cfg!(feature = "signed-coordinator-event") =>
        {
            Err("adapter.job.destination-signed-coordinator-event-not-compiled")
        }
        _ => Ok(()),
    }
}

/// Runtime-only connection and credential bindings, keyed by the authored
/// destination's `binding` id. Authored workflow and BReg operation authority
/// never move into this environment document.
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum RuntimeDestinationBinding {
    DirectBreg {
        base_url: Url,
        token_endpoint: Url,
        client_id: String,
        private_key_ref: SecretReference,
        /// The authorization server's issuer identifier, the sole client
        /// assertion audience RFC 10070 section 4 allows.
        client_assertion_audience: String,
        scopes: Vec<String>,
        resource: String,
        attempt_timeout_milliseconds: BoundedU64<1, 10_000>,
        #[serde(default)]
        data_tls_trust_profile: Option<LocalId>,
        #[serde(default)]
        token_tls_trust_profile: Option<LocalId>,
    },
    SignedCoordinatorEvent {
        base_url: Url,
        hmac_sha256_key_ref: DeliveryKeyReference,
        #[serde(default)]
        previous_hmac_sha256_key_ref: Option<DeliveryKeyReference>,
        #[serde(default)]
        revised_receiver: Option<RevisedReceiverBinding>,
        attempt_timeout_milliseconds: BoundedU64<1, 10_000>,
        #[serde(default)]
        tls_trust_profile: Option<LocalId>,
    },
}

#[cfg_attr(not(feature = "signed-coordinator-event"), allow(dead_code))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevisedReceiverBinding {
    hmac_sha256_key_ref: DeliveryKeyReference,
    #[serde(default)]
    previous_hmac_sha256_key_ref: Option<DeliveryKeyReference>,
}

/// Activate the one authored destination from its exact runtime binding.
/// Missing features, bindings, secrets, trust material, and kind mismatches
/// refuse startup. The fixture destination is never an operational fallback.
pub async fn activate_destination<'a>(
    program: &'a JobProgram,
    runtime: &JobRuntimeConfig,
    resolver: &SecretResolver,
) -> Result<Box<dyn DestinationSeam + 'a>, String> {
    require_compiled_destination(&program.job.destination).map_err(not_compiled_message)?;
    let bindings = load_runtime_bindings(runtime)?;
    match &program.job.destination {
        JobDestination::DirectBreg { binding, .. } => {
            #[cfg(feature = "direct-breg")]
            drop(resolve_destination_keys(resolver, &bindings)?);
            let configured = bindings
                .get(binding)
                .ok_or_else(|| missing_binding(binding))?;
            #[cfg(feature = "direct-breg")]
            {
                activate_direct(
                    program,
                    configured,
                    &runtime.core,
                    resolver,
                    runtime.posture.posture(),
                )
                .await
            }
            #[cfg(not(feature = "direct-breg"))]
            {
                let _ = (configured, &runtime.core, resolver);
                unreachable!("the feature guard returned before activation")
            }
        }
        JobDestination::SignedCoordinatorEvent { binding, .. } => {
            let configured = bindings
                .get(binding)
                .ok_or_else(|| missing_binding(binding))?;
            #[cfg(feature = "signed-coordinator-event")]
            {
                activate_signed(
                    program,
                    configured,
                    &runtime.core,
                    resolver,
                    &bindings,
                    runtime.posture.posture(),
                )
            }
            #[cfg(not(feature = "signed-coordinator-event"))]
            {
                let _ = (configured, &runtime.core, resolver);
                unreachable!("the feature guard returned before activation")
            }
        }
    }
}

/// Check the destination feature, runtime binding and signed event transport
/// without resolving a secret or opening a network connection.
pub fn check_destination_runtime(
    job: &AdapterJob,
    runtime: &JobRuntimeConfig,
) -> Result<(), String> {
    require_compiled_destination(&job.destination).map_err(not_compiled_message)?;
    let bindings = load_runtime_bindings(runtime)?;
    let binding = match &job.destination {
        JobDestination::DirectBreg { binding, .. }
        | JobDestination::SignedCoordinatorEvent { binding, .. } => binding,
    };
    let configured = bindings
        .get(binding)
        .ok_or_else(|| missing_binding(binding))?;
    match (&job.destination, configured) {
        (JobDestination::DirectBreg { .. }, RuntimeDestinationBinding::DirectBreg { .. }) => Ok(()),
        (
            JobDestination::SignedCoordinatorEvent {
                revised_receiver, ..
            },
            RuntimeDestinationBinding::SignedCoordinatorEvent {
                #[cfg(feature = "signed-coordinator-event")]
                base_url,
                revised_receiver: configured_revised,
                #[cfg(feature = "signed-coordinator-event")]
                tls_trust_profile,
                ..
            },
        ) => {
            check_revised_receiver(
                binding,
                revised_receiver.is_some(),
                configured_revised.is_some(),
            )?;
            #[cfg(feature = "signed-coordinator-event")]
            signed_destination_policy(
                binding,
                base_url,
                &runtime.core,
                tls_trust_profile.is_some(),
            )?;
            Ok(())
        }
        _ => Err("the runtime destination kind does not match the job destination".to_string()),
    }
}

fn check_revised_receiver(
    binding: &LocalId,
    authored: bool,
    configured: bool,
) -> Result<(), String> {
    match (authored, configured) {
        (true, false) => Err(format!(
            "add `destinations.{binding}.revisedReceiver.hmacSha256KeyRef` for the authored revised receiver"
        )),
        (false, true) => Err(format!(
            "remove `destinations.{binding}.revisedReceiver` because the job declares no revised receiver"
        )),
        _ => Ok(()),
    }
}

fn load_runtime_bindings(
    runtime: &JobRuntimeConfig,
) -> Result<BTreeMap<LocalId, RuntimeDestinationBinding>, String> {
    let bindings = runtime
        .destinations
        .as_ref()
        .ok_or_else(|| "the runtime config carries no destinations block".to_string())?;
    parse_runtime_bindings(bindings)
}

fn parse_runtime_bindings(
    bindings: &serde_json::Value,
) -> Result<BTreeMap<LocalId, RuntimeDestinationBinding>, String> {
    if let Some(destinations) = bindings.as_object() {
        for (id, binding) in destinations {
            if binding.get("type").and_then(serde_json::Value::as_str)
                != Some("signed-coordinator-event")
            {
                continue;
            }
            for (path, entry) in [
                (format!("destinations.{id}"), Some(binding)),
                (
                    format!("destinations.{id}.revisedReceiver"),
                    binding.get("revisedReceiver"),
                ),
            ] {
                if entry.is_some_and(|entry| entry.get("signingKeyRef").is_some()) {
                    return Err(format!(
                        "replace `{path}.signingKeyRef` with `{path}.hmacSha256KeyRef`"
                    ));
                }
            }
        }
    }
    serde_json::from_value(bindings.clone()).map_err(|error| {
        // A missing member is named, because its name is the fix.
        // Other serde diagnostics can echo refused values.
        let text = error.to_string();
        if text.starts_with("missing field ") {
            format!("the runtime destinations block was refused: {text}")
        } else {
            signed_destination_url_refusal(bindings)
                .unwrap_or_else(|| "the runtime destinations block was refused".to_string())
        }
    })
}

// The shared URL type rejects invalid URLs before transport selection can
// explain the rule. Diagnose only refused signed-event URLs here.
fn signed_destination_url_refusal(bindings: &serde_json::Value) -> Option<String> {
    bindings.as_object()?.iter().find_map(|(id, entry)| {
        if entry.get("type")?.as_str()? != "signed-coordinator-event" {
            return None;
        }
        let binding = LocalId::new(id).ok()?;
        let url = entry.get("baseUrl")?.as_str()?;
        if Url::new(url).is_ok() {
            return None;
        }
        if url.split_once(':').is_some_and(|(scheme, _)| {
            scheme.starts_with(|character: char| character.is_ascii_alphabetic())
                && scheme.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
                })
                && !scheme.eq_ignore_ascii_case("https")
                && !scheme.eq_ignore_ascii_case("http")
        }) {
            return Some(signed_origin_scheme_refusal(&binding));
        }
        Some(signed_destination_refusal(
            "origin",
            &format!("/destinations/{binding}/baseUrl"),
            "the signed-event destination URL is invalid",
            "Use an HTTPS origin or an explicit loopback HTTP origin with a valid host and port. Remove any user information.",
        ))
    })
}

fn signed_destination_refusal(rule: &str, pointer: &str, reason: &str, remedy: &str) -> String {
    registry_platform_yaml::Diagnostic::error(
        format!("adapter.job.destination-{rule}"),
        pointer,
        format!(
            "{}: {reason}",
            registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND
        ),
        remedy,
    )
    .render_human()
}

fn signed_origin_scheme_refusal(binding: &LocalId) -> String {
    signed_destination_refusal(
        "origin-scheme",
        &format!("/destinations/{binding}/baseUrl"),
        "signed-event destinations require HTTPS or explicit loopback HTTP",
        "Use HTTPS for the destination or use HTTP with an explicit loopback host.",
    )
}

fn missing_binding(binding: &LocalId) -> String {
    format!(
        "the job's destination binding `{binding}` is not in the runtime `destinations` block; add `destinations.{binding}` or change the job's `destination.binding`"
    )
}

/// The refusal text for a destination whose release feature is absent: the
/// code stays first for scripts, the sentence names the fix.
fn not_compiled_message(code: &str) -> String {
    let feature = if code.contains("signed-coordinator-event") {
        "signed-coordinator-event"
    } else {
        "direct-breg"
    };
    format!("{code}: this adapter-job build lacks the `{feature}` feature; use a build that includes it or change the job's destination type")
}

#[cfg(feature = "direct-breg")]
async fn activate_direct<'a>(
    program: &'a JobProgram,
    configured: &RuntimeDestinationBinding,
    core: &AdapterEndpointBindings,
    resolver: &SecretResolver,
    posture: registry_platform_config::Posture,
) -> Result<Box<dyn DestinationSeam + 'a>, String> {
    use crate::direct_breg::{
        DirectBregDestination, DirectBregMappingRefused, DirectBregOperation,
    };
    use registry_adapter_connectors::breg::{BregConnector, BregConnectorConfig};
    use registry_platform_config::Posture;
    use registry_platform_crypto::PrivateJwk;
    use registry_platform_httputil::client::{PrivateKeyJwt, PrivateKeyJwtConfig};
    use registry_platform_httputil::{FetchUrlPolicy, PeerPolicy};

    let JobDestination::DirectBreg {
        binding,
        access_profile,
        action,
        mode,
        mapping,
        ..
    } = &program.job.destination
    else {
        unreachable!("the authored destination selects direct BReg")
    };
    let RuntimeDestinationBinding::DirectBreg {
        base_url,
        token_endpoint,
        client_id,
        private_key_ref,
        client_assertion_audience,
        scopes,
        resource,
        attempt_timeout_milliseconds,
        data_tls_trust_profile,
        token_tls_trust_profile,
    } = configured
    else {
        return Err("the runtime destination kind does not match the job destination".to_string());
    };
    let key = resolver
        .resolve(private_key_ref.as_str())
        .map_err(|_| "the direct BReg private key could not be resolved".to_string())?;
    let key = std::str::from_utf8(key.expose_secret())
        .ok()
        .and_then(|json| PrivateJwk::parse(json).ok())
        .ok_or_else(|| "the direct BReg private key was refused".to_string())?;
    let mut token_config = PrivateKeyJwtConfig::new(token_endpoint.to_url(), client_id, key)
        .with_audience(client_assertion_audience)
        .with_scopes(scopes.iter().cloned())
        .with_resource(resource)
        .with_attempt_timeout(Duration::from_millis(attempt_timeout_milliseconds.get()))
        .with_fetch_url_policy(if token_endpoint.is_https() {
            FetchUrlPolicy::strict()
        } else {
            FetchUrlPolicy::https_or_loopback()
        });
    if let Some(profile) = token_tls_trust_profile {
        let roots = registry_adapter_engine::auth::capture_ca_bundle(core, profile.as_str())
            .map_err(|_| "the direct BReg token TLS material was refused".to_string())?;
        token_config = token_config.with_trusted_root_certificates(roots.as_bytes().to_vec());
    }
    let tokens = Arc::new(
        PrivateKeyJwt::new(token_config)
            .map_err(|_| "the direct BReg credential configuration was refused".to_string())?,
    );
    let mut connector_config =
        BregConnectorConfig::for_action(base_url.as_str(), tokens, access_profile, action)
            .with_attempt_timeout(Duration::from_millis(attempt_timeout_milliseconds.get()));
    connector_config.peer_policy = match posture {
        Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
        Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
    };
    if let Some(profile) = data_tls_trust_profile {
        let roots = registry_adapter_engine::auth::capture_ca_bundle(core, profile.as_str())
            .map_err(|_| "the direct BReg data TLS material was refused".to_string())?;
        connector_config =
            connector_config.with_trusted_root_certificates(roots.as_bytes().to_vec());
    }
    let connector = Arc::new(
        BregConnector::connect(connector_config)
            .await
            .map_err(|fault| direct_breg_bind_refusal(binding, &fault, action, access_profile))?,
    );
    let expected_mode = match mode {
        DirectBregMode::Immediate => "immediate",
        DirectBregMode::Proposal => "proposal",
    };
    if connector.action_mode_name() != expected_mode {
        return Err(
            "the direct BReg Action mode does not match the authored destination".to_string(),
        );
    }
    if connector.action_requires_target_conditions() {
        return Err(direct_breg_guarded_action_refusal(action));
    }
    if *mode == DirectBregMode::Proposal
        && !connector.catalog().iter().any(|descriptor| {
            descriptor.name == registry_adapter_connectors::breg::proposal::START.name
        })
    {
        return Err(direct_breg_proposal_get_refusal(action, access_profile));
    }
    let mapper = move |item: &crate::destination::DeliverableItem| {
        let exchange = serde_json::json!({
            "body": item.projected,
            "headers": {},
            "properties": {}
        });
        let mapped = program
            .map_destination(mapping, &exchange)
            .map_err(|_| DirectBregMappingRefused)?;
        match mode {
            DirectBregMode::Immediate => Ok(DirectBregOperation::ImmediateAction { input: mapped }),
            DirectBregMode::Proposal => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase", deny_unknown_fields)]
                struct ProposalMapping {
                    start_input: serde_json::Value,
                    submit_body: serde_json::Value,
                }
                let mapped = serde_json::from_value::<ProposalMapping>(mapped)
                    .map_err(|_| DirectBregMappingRefused)?;
                Ok(DirectBregOperation::Proposal {
                    start_input: mapped.start_input,
                    submit_body: mapped.submit_body,
                })
            }
        }
    };
    let receiver = crate::direct_breg::receiver_identity(
        &crate::direct_breg::DirectBregReceiverDigestContext {
            binding: binding.as_str(),
            base_url: base_url.as_str(),
            token_endpoint: token_endpoint.as_str(),
            client_id,
            client_assertion_audience,
            data_tls_trust_profile: data_tls_trust_profile.as_ref().map(LocalId::as_str),
            access_profile,
            action,
            mode: expected_mode,
        },
    );
    Ok(Box::new(DirectBregDestination::new(
        connector, mapper, receiver,
    )))
}

/// One direct BReg bind failure as its closed code, the field to check,
/// and the fix. The Action and profile are authored selectors, not secrets.
#[cfg(feature = "direct-breg")]
fn direct_breg_bind_refusal(
    binding: &LocalId,
    fault: &registry_adapter_connectors::operation::ConnectorFault,
    action: &str,
    profile: &str,
) -> String {
    use registry_adapter_connectors::breg::TOKEN_UNAVAILABLE;
    use registry_adapter_connectors::operation::ConnectorFault;
    match fault {
        ConnectorFault::AuthorityAbsent => format!(
            "adapter.job.breg-action-not-granted: BReg does not disclose Action `{action}` to access profile `{profile}`; check the job's action and accessProfile, and grant the Action to that profile in BReg"
        ),
        ConnectorFault::Native { code: Some(code) } if code.starts_with("transport.") => {
            format!("adapter.job.breg-unreachable: BReg did not answer the metadata read; check `destinations.{binding}` baseUrl and dataTlsTrustProfile, and that BReg is running")
        }
        ConnectorFault::Native { code: Some(code) }
            if code == TOKEN_UNAVAILABLE || code == "authentication.refused" =>
        {
            format!("adapter.job.breg-credential-refused: no bearer credential BReg accepts was obtained; check `destinations.{binding}` tokenEndpoint, clientAssertionAudience, clientId, privateKeyRef, scopes and resource, and that BReg trusts the issuer")
        }
        _ => format!(
            "adapter.job.breg-metadata-refused: BReg's metadata could not be read under access profile `{profile}`; check that `destinations.{binding}` baseUrl names a BReg deployment of a compatible version"
        ),
    }
}

/// An Action that declares target-condition keys: its request depends on a
/// conditions read that its own application changes, so a lost response
/// cannot be recovered by sending the same request again.
#[cfg(feature = "direct-breg")]
fn direct_breg_guarded_action_refusal(action: &str) -> String {
    format!(
        "adapter.job.breg-action-guarded: Action `{action}` declares target-condition keys, so a lost response cannot be recovered on the direct path; use the signed-coordinator-event destination, which resolves the target, or an Action without target-condition keys"
    )
}

/// A Proposal-mode Action whose profile lacks the Proposal get grant: the
/// job cannot read a started draft back to submit it.
#[cfg(feature = "direct-breg")]
fn direct_breg_proposal_get_refusal(action: &str, profile: &str) -> String {
    format!(
        "adapter.job.breg-proposal-get-not-granted: BReg does not grant Proposal get for Action `{action}` to access profile `{profile}`; grant Proposal get and submit to that profile in BReg"
    )
}

#[cfg(any(feature = "direct-breg", feature = "signed-coordinator-event"))]
fn resolve_delivery_key(
    resolver: &SecretResolver,
    path: &str,
    reference: &DeliveryKeyReference,
) -> Result<DeliveryKey, String> {
    let secret = resolver
        .resolve_binary_reference(reference)
        .map_err(|error| {
            format!(
                "could not resolve {path}: {error}. {}",
                error.suggested_action()
            )
        })?;
    let bytes = secret.expose_secret();
    DeliveryKey::new(bytes).map_err(|error| {
        let newline = if bytes.ends_with(b"\n") {
            ", ending in a newline"
        } else {
            ""
        };
        format!(
            "invalid delivery key at `{path}` ({} bytes{newline}): {error}",
            bytes.len()
        )
    })
}

#[cfg(any(feature = "direct-breg", feature = "signed-coordinator-event"))]
fn resolve_destination_keys(
    resolver: &SecretResolver,
    bindings: &BTreeMap<LocalId, RuntimeDestinationBinding>,
) -> Result<BTreeMap<String, DeliveryKey>, String> {
    let mut keys = BTreeMap::new();
    for (id, binding) in bindings {
        let RuntimeDestinationBinding::SignedCoordinatorEvent {
            hmac_sha256_key_ref,
            previous_hmac_sha256_key_ref,
            revised_receiver,
            ..
        } = binding
        else {
            continue;
        };
        let path = format!("destinations.{id}");
        let primary = (
            path.clone(),
            hmac_sha256_key_ref,
            previous_hmac_sha256_key_ref,
        );
        let revised = revised_receiver.as_ref().map(|receiver| {
            (
                format!("{path}.revisedReceiver"),
                &receiver.hmac_sha256_key_ref,
                &receiver.previous_hmac_sha256_key_ref,
            )
        });
        for (path, current, previous) in std::iter::once(primary).chain(revised) {
            for (member, reference) in [
                ("hmacSha256KeyRef", Some(current)),
                ("previousHmacSha256KeyRef", previous.as_ref()),
            ] {
                if let Some(reference) = reference {
                    let path = format!("{path}.{member}");
                    let key = resolve_delivery_key(resolver, &path, reference)?;
                    keys.insert(path, key);
                }
            }
        }
    }
    distinct_delivery_keys(keys.iter().map(|(path, key)| (path.as_str(), key))).map_err(|error| {
        let (first, second) = (error.first(), error.second());
        if second
            .strip_suffix(".previousHmacSha256KeyRef")
            .is_some_and(|receiver| first.strip_suffix(".hmacSha256KeyRef") == Some(receiver))
        {
            return format!("{second} holds the same bytes as {first}. To rotate, write 32 new random bytes to the secret {first} references and keep the old bytes behind {second}.");
        }
        format!("{first} and {second} resolve to the same key bytes. Give {second} its own key by writing 32 new random bytes to another secret and referencing it there.")
    })?;
    Ok(keys)
}

#[cfg(feature = "signed-coordinator-event")]
fn take_receiver_keys(keys: &mut BTreeMap<String, DeliveryKey>, path: &str) -> DeliveryKeys {
    let current = keys
        .remove(&format!("{path}.hmacSha256KeyRef"))
        .expect("the inventory resolved the configured current key");
    let previous = keys.remove(&format!("{path}.previousHmacSha256KeyRef"));
    DeliveryKeys::new(current, previous).expect("the inventory validated distinct key bytes")
}

#[cfg(feature = "signed-coordinator-event")]
fn signed_destination_policy(
    binding: &LocalId,
    base_url: &Url,
    core: &AdapterEndpointBindings,
    configured_tls: bool,
) -> Result<EventDestinationPolicy, String> {
    let pointer = format!("/destinations/{binding}/baseUrl");
    // Transport inference admits HTTPS and loopback HTTP. Source CIDRs keep
    // their existing role in the fixed event policy's address checks.
    let selected =
        select_destination(&base_url.to_url(), None, &[]).map_err(|error| match error {
            DestinationSelectionError::UnsupportedScheme
            | DestinationSelectionError::PrivateNetworkNotDeclared => {
                signed_origin_scheme_refusal(binding)
            }
            _ => signed_destination_refusal(
                "origin",
                &pointer,
                &error.to_string(),
                "Use an HTTPS origin or an explicit loopback HTTP origin without user information.",
            ),
        })?;
    let private_cidrs = core
        .allowed_private_cidrs
        .iter()
        .map(registry_adapter_core::Cidr::network)
        .collect::<Vec<_>>();
    // The original URL must be a bare origin, and HTTPS retains its existing
    // profile and DNS policy.
    let policy = EventDestinationPolicy::new(
        binding.as_str(),
        base_url.as_str(),
        selected.profile(),
        &private_cidrs,
    )
    .map_err(|error| {
        if error == DestinationPolicyError::InvalidOriginId {
            return signed_destination_refusal(
                "origin-id",
                &format!("/destinations/{binding}"),
                &error.to_string(),
                "Use a binding key ending in a letter or digit and update destination.binding in the job.",
            );
        }
        let (rule, path, remedy) = match error {
            DestinationPolicyError::OriginHasResourceComponents => (
                "origin-path",
                pointer.as_str(),
                "Drop the path, query and fragment. Keep only the origin.",
            ),
            DestinationPolicyError::PrivateCidrDenied
            | DestinationPolicyError::PrivateCidrNotCanonical
            | DestinationPolicyError::TooManyPrivateCidrs => (
                "private-range",
                "/allowedPrivateCidrs",
                "Remove ineligible ranges and use only eligible, canonical private networks, with at most 16 entries.",
            ),
            DestinationPolicyError::LocalhostNamespaceDenied => (
                "private-range",
                pointer.as_str(),
                "Use a public or explicitly allowed private HTTPS origin. Use HTTP for an explicit loopback host.",
            ),
            DestinationPolicyError::ProductionRequiresHttps
            | DestinationPolicyError::DevelopmentRequiresHttp
            | DestinationPolicyError::DevelopmentRequiresLoopbackHost => {
                return signed_origin_scheme_refusal(binding);
            }
            DestinationPolicyError::OriginUrlTooLong => (
                "origin",
                pointer.as_str(),
                "Shorten the origin URL to at most 2048 bytes.",
            ),
            _ => (
                "origin",
                pointer.as_str(),
                "Use an HTTPS origin or an explicit loopback HTTP origin with a valid host and nonzero port.",
            ),
        };
        signed_destination_refusal(rule, path, &error.to_string(), remedy)
    })?;
    if configured_tls && selected.transport() != TransportClass::VerifiedTls {
        return Err(signed_destination_refusal(
            "tls-transport",
            &format!("/destinations/{binding}/tlsTrustProfile"),
            "a signed-event TLS trust profile requires verified HTTPS",
            "Use HTTPS for the destination. For a loopback HTTP receiver, remove tlsTrustProfile.",
        ));
    }
    Ok(policy)
}

#[cfg(feature = "signed-coordinator-event")]
fn activate_signed<'a>(
    program: &'a JobProgram,
    configured: &RuntimeDestinationBinding,
    core: &AdapterEndpointBindings,
    resolver: &SecretResolver,
    bindings: &BTreeMap<LocalId, RuntimeDestinationBinding>,
    posture: registry_platform_config::Posture,
) -> Result<Box<dyn DestinationSeam + 'a>, String> {
    use registry_adapter_connectors::coordinator_event::{
        CoordinatorEventConnector, CoordinatorEventReceiver,
    };

    let JobDestination::SignedCoordinatorEvent {
        binding,
        workflow,
        trigger,
        source,
        event_type,
        data_schema,
        revised_receiver,
    } = &program.job.destination
    else {
        unreachable!("the authored destination selects signed events")
    };
    let RuntimeDestinationBinding::SignedCoordinatorEvent {
        base_url,
        revised_receiver: configured_revised,
        attempt_timeout_milliseconds,
        tls_trust_profile,
        ..
    } = configured
    else {
        return Err("the runtime destination kind does not match the job destination".to_string());
    };
    check_revised_receiver(
        binding,
        revised_receiver.is_some(),
        configured_revised.is_some(),
    )?;
    let mut policy =
        signed_destination_policy(binding, base_url, core, tls_trust_profile.is_some())?
            .with_peer_policy(registry_platform_httputil::PeerPolicy::from_posture(
                posture,
            ));
    let mut keys = resolve_destination_keys(resolver, bindings)?;
    let path = format!("destinations.{binding}");
    let primary_keys = take_receiver_keys(&mut keys, &path);
    let revised_keys = configured_revised
        .as_ref()
        .map(|_| take_receiver_keys(&mut keys, &format!("{path}.revisedReceiver")));
    drop(keys);
    if tls_trust_profile.is_some() {
        let endpoint = tls_endpoint(binding, base_url, tls_trust_profile.clone())?;
        let materials =
            registry_adapter_engine::auth::EndpointTls::resolve(&endpoint, core, resolver)
                .map_err(|_| "the signed-event destination TLS material was refused".to_string())?
                .into_materials();
        let material = materials.data.ok_or_else(|| {
            "the signed-event destination TLS profile produced no material".to_string()
        })?;
        policy = policy.require_configured_tls();
        policy
            .install_configured_tls(material)
            .map_err(|_| "the signed-event destination TLS material was refused".to_string())?;
    }
    let connector = Arc::new(
        CoordinatorEventConnector::new(
            Arc::new(policy),
            source,
            Duration::from_millis(attempt_timeout_milliseconds.get()),
        )
        .map_err(|_| "the signed-event destination configuration was refused".to_string())?,
    );
    let selected = |selected_trigger: &str,
                    selected_type: &str,
                    selected_schema: &str,
                    keys: DeliveryKeys|
     -> Result<
        crate::signed_coordinator_event::SignedCoordinatorEventReceiver,
        String,
    > {
        let receiver = CoordinatorEventReceiver::new(
            workflow.as_str(),
            selected_trigger,
            selected_type,
            selected_schema,
            keys,
        )
        .map_err(|_| "the signed-event receiver configuration was refused".to_string())?;
        let identity = crate::signed_coordinator_event::receiver_identity(
            &crate::signed_coordinator_event::CoordinatorReceiverDigestContext {
                binding: binding.as_str(),
                base_url: base_url.as_str(),
                tls_trust_profile: tls_trust_profile.as_ref().map(LocalId::as_str),
                workflow: workflow.as_str(),
                trigger: selected_trigger,
                source,
                event_type: selected_type,
                data_schema: selected_schema,
            },
        );
        Ok(
            crate::signed_coordinator_event::SignedCoordinatorEventReceiver::new(
                receiver, identity,
            ),
        )
    };
    let primary = selected(trigger.as_str(), event_type, data_schema, primary_keys)?;
    let revised = revised_receiver
        .as_ref()
        .zip(revised_keys)
        .map(|(receiver, keys)| {
            selected(
                receiver.trigger.as_str(),
                &receiver.event_type,
                &receiver.data_schema,
                keys,
            )
        })
        .transpose()?;
    Ok(Box::new(
        crate::signed_coordinator_event::SignedCoordinatorEventDestination::new(
            connector, primary, revised,
        ),
    ))
}

#[cfg(feature = "signed-coordinator-event")]
fn tls_endpoint(
    binding: &LocalId,
    base_url: &Url,
    tls_trust_profile: Option<LocalId>,
) -> Result<EndpointBinding, String> {
    Ok(EndpointBinding {
        endpoint: ExternalId::new(binding.as_str())
            .map_err(|_| "the destination id was refused")?,
        base_url: base_url.clone(),
        credential: None,
        anonymous_https: None,
        attempt_timeout_milliseconds: None,
        maximum_response_bytes: None,
        maximum_concurrency: BoundedU64::new(8).expect("8 is inside the bound"),
        tls_trust_profile,
        mtls_identity: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each bind failure names its own closed code, the authored or
    /// runtime field to check, and the fix.
    #[cfg(feature = "direct-breg")]
    #[test]
    fn a_direct_breg_bind_failure_names_its_cause_and_fix() {
        use registry_adapter_connectors::breg::TOKEN_UNAVAILABLE;
        use registry_adapter_connectors::operation::ConnectorFault;
        let native = |code: &str| ConnectorFault::Native {
            code: Some(code.to_owned()),
        };
        let cases = [
            (
                ConnectorFault::AuthorityAbsent,
                "adapter.job.breg-action-not-granted: BReg does not disclose Action `register-household` to access profile `writer`",
            ),
            (native("transport.connect"), "adapter.job.breg-unreachable: "),
            (native("transport.timeout"), "adapter.job.breg-unreachable: "),
            (
                native(TOKEN_UNAVAILABLE),
                "adapter.job.breg-credential-refused: ",
            ),
            (
                native("authentication.refused"),
                "adapter.job.breg-credential-refused: ",
            ),
            (
                ConnectorFault::Native { code: None },
                "adapter.job.breg-metadata-refused: ",
            ),
            (
                ConnectorFault::InvalidInput,
                "adapter.job.breg-metadata-refused: ",
            ),
        ];
        for (fault, start) in cases {
            let binding = LocalId::new("household-registry").expect("a local id");
            let message =
                direct_breg_bind_refusal(&binding, &fault, "register-household", "writer");
            assert!(message.starts_with(start), "{fault:?}: {message}");
        }
        let guarded = direct_breg_guarded_action_refusal("update-household");
        assert!(
            guarded.starts_with(
                "adapter.job.breg-action-guarded: Action `update-household` declares target-condition keys"
            ),
            "{guarded}"
        );
        assert!(guarded.contains("signed-coordinator-event"), "{guarded}");
        assert!(
            direct_breg_proposal_get_refusal("register-household", "writer").starts_with(
                "adapter.job.breg-proposal-get-not-granted: BReg does not grant Proposal get for Action `register-household` to access profile `writer`"
            )
        );
    }
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    #[cfg(any(
        not(feature = "direct-breg"),
        not(feature = "signed-coordinator-event")
    ))]
    fn destination(value: serde_json::Value) -> JobDestination {
        serde_json::from_value(value).expect("a destination")
    }

    #[cfg(any(
        not(feature = "direct-breg"),
        not(feature = "signed-coordinator-event")
    ))]
    #[test]
    fn an_uncompiled_destination_refuses_without_fallback() {
        #[cfg(not(feature = "direct-breg"))]
        assert_eq!(
            require_compiled_destination(&destination(serde_json::json!({
                "type": "direct-breg",
                "binding": "breg-main",
                "accessProfile": "writer",
                "action": "register-household",
                "mode": "proposal",
                "mapping": {"file": "map.rhai", "entrypoint": "map_item", "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111"},
                "receiptRetentionDays": 7
            }))),
            Err("adapter.job.destination-direct-breg-not-compiled")
        );
        #[cfg(not(feature = "signed-coordinator-event"))]
        assert_eq!(
            require_compiled_destination(&destination(serde_json::json!({
                "type": "signed-coordinator-event",
                "binding": "coordinator-main",
                "workflow": "case-ingestion",
                "trigger": "submitted",
                "source": "urn:registry-adapter:job:case-daily",
                "eventType": "org.example.case-submitted.v1",
                "dataSchema": "urn:example:schema:case-submitted:v1"
            }))),
            Err("adapter.job.destination-signed-coordinator-event-not-compiled")
        );
    }

    #[test]
    fn a_missing_binding_names_the_binding_and_both_fixes() {
        let binding = LocalId::new("household-registry").expect("a local id");
        let message = missing_binding(&binding);
        assert!(message.contains("`household-registry`"), "{message}");
        assert!(
            message.contains("`destinations.household-registry`"),
            "{message}"
        );
        assert!(message.contains("destination.binding"), "{message}");
    }

    #[test]
    fn the_not_compiled_refusal_keeps_the_code_and_names_the_feature() {
        let message = not_compiled_message("adapter.job.destination-direct-breg-not-compiled");
        assert!(
            message.starts_with("adapter.job.destination-direct-breg-not-compiled: "),
            "{message}"
        );
        assert!(message.contains("`direct-breg` feature"), "{message}");
        let message =
            not_compiled_message("adapter.job.destination-signed-coordinator-event-not-compiled");
        assert!(
            message.contains("`signed-coordinator-event` feature"),
            "{message}"
        );
    }

    #[cfg(feature = "direct-breg")]
    #[test]
    fn a_failed_bind_names_the_binding_a_closed_cause_and_the_next_step() {
        use registry_adapter_connectors::operation::ConnectorFault;
        let binding = LocalId::new("household-registry").expect("a local id");
        let connect = direct_breg_bind_refusal(
            &binding,
            &ConnectorFault::Native {
                code: Some("transport.connect".to_string()),
            },
            "register-household",
            "writer",
        );
        assert!(
            connect.starts_with("adapter.job.breg-unreachable: "),
            "{connect}"
        );
        assert!(
            connect.contains("`destinations.household-registry`"),
            "{connect}"
        );
        assert!(!connect.contains("bind metadata"), "{connect}");
        let token = direct_breg_bind_refusal(
            &binding,
            &ConnectorFault::Native {
                code: Some("authentication.refused".to_string()),
            },
            "register-household",
            "writer",
        );
        assert!(
            token.contains("`destinations.household-registry` tokenEndpoint"),
            "{token}"
        );
    }

    #[test]
    fn runtime_destination_bindings_are_explicit_and_closed() {
        let signed = serde_json::json!({
            "coordinator-main": {
                "type": "signed-coordinator-event",
                "baseUrl": "https://coordinator.example/",
                "hmacSha256KeyRef": "secret:env/COORDINATOR_EVENT_KEY",
                "attemptTimeoutMilliseconds": 3000,
                "tlsTrustProfile": "institution-ca"
            }
        });
        let parsed = serde_json::from_value::<BTreeMap<LocalId, RuntimeDestinationBinding>>(signed);
        assert!(parsed.is_ok(), "a complete signed binding parses");

        let missing_timeout = serde_json::json!({
            "coordinator-main": {
                "type": "signed-coordinator-event",
                "baseUrl": "https://coordinator.example/",
                "hmacSha256KeyRef": "secret:env/COORDINATOR_EVENT_KEY"
            }
        });
        assert!(
            serde_json::from_value::<BTreeMap<LocalId, RuntimeDestinationBinding>>(missing_timeout)
                .is_err(),
            "timeout never receives a silent default"
        );

        let unknown = serde_json::json!({
            "coordinator-main": {
                "type": "signed-coordinator-event",
                "baseUrl": "https://coordinator.example/",
                "hmacSha256KeyRef": "secret:env/COORDINATOR_EVENT_KEY",
                "attemptTimeoutMilliseconds": 3000,
                "fallbackUrl": "https://other.example/"
            }
        });
        assert!(
            serde_json::from_value::<BTreeMap<LocalId, RuntimeDestinationBinding>>(unknown)
                .is_err(),
            "unknown and fallback fields are refused"
        );
    }

    #[test]
    fn a_removed_signing_key_member_names_its_replacement() {
        let value = serde_json::json!({
            "type": "signed-coordinator-event",
            "baseUrl": "https://coordinator.example/",
            "signingKeyRef": "secret:file/old-key",
            "attemptTimeoutMilliseconds": 1000
        });
        for id in ["coordinator-main", "INVALID"] {
            let message = parse_runtime_bindings(&serde_json::json!({(id): value}))
                .expect_err("the retired member is refused");
            assert_eq!(
                message,
                format!("replace `destinations.{id}.signingKeyRef` with `destinations.{id}.hmacSha256KeyRef`")
            );
        }
    }

    #[cfg(feature = "signed-coordinator-event")]
    #[test]
    fn key_resolution_reports_missing_and_empty_files() {
        use registry_platform_config::{SecretError, SecretProvider};
        let directory = tempfile::tempdir().unwrap();
        let empty = directory.path().join("empty-key");
        std::fs::write(&empty, []).unwrap();
        std::fs::set_permissions(empty, std::fs::Permissions::from_mode(0o600)).unwrap();
        let resolver = SecretResolver::new([SecretProvider::File], directory.path()).unwrap();
        let path = "destinations.coordinator-main";
        for (name, error) in [
            ("missing-key", SecretError::Unavailable),
            ("empty-key", SecretError::InvalidValue),
        ] {
            let reference =
                serde_json::from_value(serde_json::json!(format!("secret:file/{name}"))).unwrap();
            assert_eq!(
                resolve_delivery_key(&resolver, &format!("{path}.hmacSha256KeyRef"), &reference)
                    .err()
                    .unwrap(),
                format!(
                    "could not resolve {path}.hmacSha256KeyRef: {error}. {}",
                    error.suggested_action()
                )
            );
        }
    }

    #[test]
    fn signed_destination_url_parse_refusals_are_value_free() {
        for (url, rule, remedy) in [
            ("ftp://origin-canary.invalid", "origin-scheme", "Use HTTPS"),
            (
                "https://userinfo-canary@origin-canary.invalid",
                "origin",
                "Remove any user information",
            ),
        ] {
            let bindings = serde_json::json!({
                "coordinator-test": {
                    "type": "signed-coordinator-event",
                    "baseUrl": url,
                    "hmacSha256KeyRef": "secret:file/key-canary",
                    "attemptTimeoutMilliseconds": 1000,
                }
            });
            let refusal = parse_runtime_bindings(&bindings).unwrap_err();
            assert!(refusal.contains(&format!("error[adapter.job.destination-{rule}]")));
            assert!(refusal.contains("/destinations/coordinator-test/baseUrl"));
            assert!(refusal.contains("AdapterJobRuntimeConfig"));
            assert!(refusal.contains(remedy));
            for canary in ["origin-canary", "userinfo-canary", "key-canary"] {
                assert!(!refusal.contains(canary));
            }
        }
    }

    #[cfg(feature = "signed-coordinator-event")]
    #[test]
    fn signed_destination_origin_id_refusal_names_the_binding_key() {
        let binding = LocalId::new("coordinator-").unwrap();
        let base_url = Url::new("https://origin-canary.invalid").unwrap();
        let core = serde_json::from_value(serde_json::json!({
            "id": "test-runtime",
            "endpoints": [],
        }))
        .unwrap();
        let Err(refusal) = signed_destination_policy(&binding, &base_url, &core, false) else {
            panic!("the origin id policy refuses a trailing separator");
        };
        assert!(refusal.contains("error[adapter.job.destination-origin-id]"));
        assert!(refusal.contains("/destinations/coordinator-"));
        assert!(refusal.contains("update destination.binding"));
        assert!(!refusal.contains("origin-canary"));
    }

    #[cfg(feature = "signed-coordinator-event")]
    #[tokio::test]
    async fn duplicate_keys_refuse_every_job_using_the_runtime() {
        let adapter = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/adapter");
        let example = adapter.join("examples/kobotoolbox-job");
        let runtime_path = example.join("job-runtime.coordinator.example.yaml");
        let mut runtime = JobRuntimeConfig::load(&runtime_path).unwrap();
        let directory = tempfile::tempdir().unwrap();
        for (name, value) in [
            ("active", 1),
            ("previous", 2),
            ("revised", 3),
            ("duplicate", 2),
            ("second-revised", 4),
            ("kobo-token", b'x'),
        ] {
            let path = directory.path().join(name);
            std::fs::write(&path, [value; 32]).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let resolver = Arc::new(
            SecretResolver::new(
                [registry_platform_config::SecretProvider::File],
                directory.path(),
            )
            .unwrap(),
        );
        runtime.core.endpoints = serde_json::from_value(serde_json::json!([{
            "endpoint": "kobo-api",
            "baseUrl": "https://kobo.example.invalid/api/v2/assets/aFixtureUid0000000000000000000001/data",
            "credential": {"type": "static-authorization", "tokenRef": "secret:file/kobo-token"},
        }]))
        .unwrap();
        let mut program = registry_adapter_engine::job::compile_job_with_runtime(
            &adapter.join("packs/kobotoolbox/pack.yaml"),
            &example.join("job.coordinator.yaml"),
            &runtime,
            Arc::clone(&resolver),
            &example.join("profile.yaml"),
            &example.join("project.yaml"),
        )
        .expect("compile the signed job example");
        let destination = |key, previous| {
            serde_json::json!({
                "type": "signed-coordinator-event",
                "baseUrl": "http://127.0.0.1:41001",
                "hmacSha256KeyRef": format!("secret:file/{key}"),
                "previousHmacSha256KeyRef": previous,
                "revisedReceiver": {"hmacSha256KeyRef": "secret:file/revised"},
                "attemptTimeoutMilliseconds": 1000,
            })
        };
        let mut second = destination("duplicate", None);
        second["revisedReceiver"]["hmacSha256KeyRef"] =
            serde_json::json!("secret:file/second-revised");
        runtime.destinations = Some(serde_json::json!({
            "coordinator-first": destination("active", Some("secret:file/previous")),
            "coordinator-second": second,
        }));
        let expected = "destinations.coordinator-first.previousHmacSha256KeyRef and destinations.coordinator-second.hmacSha256KeyRef resolve to the same key bytes. Give destinations.coordinator-second.hmacSha256KeyRef its own key by writing 32 new random bytes to another secret and referencing it there.";
        for id in ["coordinator-first", "coordinator-second"] {
            let JobDestination::SignedCoordinatorEvent { binding, .. } =
                &mut program.job.destination
            else {
                panic!("the example selects a signed destination");
            };
            *binding = LocalId::new(id).unwrap();
            assert_eq!(
                activate_destination(&program, &runtime, &resolver)
                    .await
                    .err()
                    .as_deref(),
                Some(expected)
            );
        }
    }

    #[cfg(feature = "signed-coordinator-event")]
    #[test]
    fn revised_receiver_configuration_matches_the_authored_job() {
        let binding = LocalId::new("coordinator-main").unwrap();
        let missing = check_revised_receiver(&binding, true, false).unwrap_err();
        assert!(missing
            .contains("add `destinations.coordinator-main.revisedReceiver.hmacSha256KeyRef`"));
        let unexpected = check_revised_receiver(&binding, false, true).unwrap_err();
        assert!(unexpected.contains("remove `destinations.coordinator-main.revisedReceiver`"));
    }

    #[cfg(feature = "signed-coordinator-event")]
    #[test]
    fn trigger_keys_use_exact_bytes_and_name_invalid_or_reused_key_paths() {
        let directory = tempfile::tempdir().unwrap();
        let resolver = SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            directory.path(),
        )
        .unwrap();
        let path = "destinations.coordinator-main";
        let reference = |name: &str, bytes: &[u8]| {
            let file = directory.path().join(name);
            std::fs::write(&file, bytes).unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
            serde_json::from_value::<DeliveryKeyReference>(serde_json::json!(format!(
                "secret:file/{name}"
            )))
            .unwrap()
        };
        let binary = reference("binary", &[0; 32]);
        assert!(
            resolve_delivery_key(&resolver, &format!("{path}.hmacSha256KeyRef"), &binary).is_ok()
        );
        let bindings = parse_runtime_bindings(&serde_json::json!({
            "coordinator-main": {
                "type": "signed-coordinator-event",
                "baseUrl": "http://127.0.0.1:41001",
                "hmacSha256KeyRef": "secret:file/binary",
                "revisedReceiver": {"hmacSha256KeyRef": "secret:file/same-bytes"},
                "attemptTimeoutMilliseconds": 1000
            }
        }))
        .unwrap();
        reference("same-bytes", &[0; 32]);
        let message = resolve_destination_keys(&resolver, &bindings)
            .err()
            .unwrap();
        assert!(message.contains("destinations.coordinator-main.hmacSha256KeyRef"));
        assert!(message.contains("destinations.coordinator-main.revisedReceiver.hmacSha256KeyRef"));

        let mut with_newline = vec![b'a'; 64];
        with_newline.push(b'\n');
        let revised_path = "destinations.coordinator-main.revisedReceiver";
        let too_long = reference("newline", &with_newline);
        let message = resolve_delivery_key(
            &resolver,
            &format!("{revised_path}.hmacSha256KeyRef"),
            &too_long,
        )
        .err()
        .unwrap();
        assert!(message.contains("destinations.coordinator-main.revisedReceiver.hmacSha256KeyRef"));
        assert!(message.contains("65 bytes") && message.contains("newline"));
        let secret_text = reference("secret-text", b"whsec_synthetic-canary-not-key-bytes");
        let message = resolve_delivery_key(
            &resolver,
            &format!("{path}.previousHmacSha256KeyRef"),
            &secret_text,
        )
        .err()
        .unwrap();
        assert!(message.contains("destinations.coordinator-main.previousHmacSha256KeyRef"));
        assert!(message.contains("whsec_") && message.contains("bytes"));
        assert!(!message.contains("synthetic-canary"));
    }

    #[cfg(feature = "signed-coordinator-event")]
    #[test]
    fn a_previous_key_equal_to_its_current_key_explains_rotation() {
        let directory = tempfile::tempdir().unwrap();
        let resolver = SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            directory.path(),
        )
        .unwrap();
        for (name, value) in [("primary", 1), ("revised", 2)] {
            let file = directory.path().join(name);
            std::fs::write(&file, [value; 32]).unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        for receiver in ["primary", "revised"] {
            let mut destination = serde_json::json!({
                "type": "signed-coordinator-event",
                "baseUrl": "http://127.0.0.1:41001",
                "hmacSha256KeyRef": "secret:file/primary",
                "revisedReceiver": {"hmacSha256KeyRef": "secret:file/revised"},
                "attemptTimeoutMilliseconds": 1000
            });
            let mut path = "destinations.coordinator-main".to_owned();
            let binding = if receiver == "primary" {
                &mut destination
            } else {
                path.push_str(".revisedReceiver");
                &mut destination["revisedReceiver"]
            };
            binding["previousHmacSha256KeyRef"] =
                serde_json::json!(format!("secret:file/{receiver}"));
            let bindings =
                parse_runtime_bindings(&serde_json::json!({"coordinator-main": destination}))
                    .unwrap();
            let previous = format!("{path}.previousHmacSha256KeyRef");
            let current = format!("{path}.hmacSha256KeyRef");
            assert_eq!(
                resolve_destination_keys(&resolver, &bindings).unwrap_err(),
                format!("{previous} holds the same bytes as {current}. To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}.")
            );
        }
    }

    /// A direct BReg binding states its client assertion audience, the
    /// authorization server's issuer identifier RFC 10070 section 4 makes
    /// its sole value, and the refusal of one that does not names the member.
    #[test]
    fn a_direct_breg_binding_states_its_assertion_audience() {
        let directory = tempfile::tempdir().expect("a runtime directory");
        let runtime_path = directory.path().join("runtime.json");
        std::fs::write(
            &runtime_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "apiVersion": registry_adapter_core::ADAPTER_JOB_RUNTIME_API_VERSION,
                "kind": registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND,
                "id": "audience-test",
                "endpoints": [],
                "destinations": {
                    "breg-main": {
                        "type": "direct-breg",
                        "baseUrl": "https://breg.example/",
                        "tokenEndpoint": "https://identity.example/token",
                        "clientId": "adapter-job",
                        "privateKeyRef": "secret:env/BREG_CLIENT_KEY",
                        "scopes": ["registry.write"],
                        "resource": "https://breg.example/",
                        "attemptTimeoutMilliseconds": 3000
                    }
                }
            }))
            .expect("serialize the runtime"),
        )
        .expect("write the runtime");
        let runtime = registry_adapter_engine::job_sources::JobRuntimeConfig::load(&runtime_path)
            .expect("the runtime document loads");
        let message = load_runtime_bindings(&runtime)
            .expect_err("a direct BReg binding without an assertion audience is refused");
        assert!(message.contains("clientAssertionAudience"), "{message}");
    }

    #[test]
    fn parsed_runtime_keeps_destination_reference_and_resolver_from_one_snapshot() {
        let directory = tempfile::tempdir().expect("a runtime directory");
        let old_root = directory.path().join("old-secrets");
        let new_root = directory.path().join("new-secrets");
        std::fs::create_dir(&old_root).expect("create the old secret root");
        std::fs::create_dir(&new_root).expect("create the new secret root");
        for (root, name, value) in [
            (&old_root, "old-key", b"old-snapshot-secret".as_slice()),
            (&new_root, "new-key", b"new-snapshot-secret".as_slice()),
        ] {
            let path = root.join(name);
            std::fs::write(&path, value).expect("write a synthetic destination secret");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("confine the synthetic destination secret");
        }
        let document = |root: &Path, base_url: &str, key: &str| {
            serde_json::json!({
                "apiVersion": registry_adapter_core::ADAPTER_JOB_RUNTIME_API_VERSION,
                "kind": registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND,
                "id": "snapshot-test",
                "secretProviders": {"file": {"root": root}},
                "endpoints": [],
                "destinations": {
                    "coordinator-main": {
                        "type": "signed-coordinator-event",
                        "baseUrl": base_url,
                        "hmacSha256KeyRef": format!("secret:file/{key}"),
                        "attemptTimeoutMilliseconds": 1000
                    }
                }
            })
        };
        let runtime_path = directory.path().join("runtime.json");
        std::fs::write(
            &runtime_path,
            serde_json::to_vec_pretty(&document(&old_root, "http://127.0.0.1:41001", "old-key"))
                .unwrap(),
        )
        .expect("write snapshot A");
        let runtime = registry_adapter_engine::job_sources::JobRuntimeConfig::load(&runtime_path)
            .expect("load snapshot A once");
        let resolver = runtime
            .secret_resolver()
            .expect("derive snapshot A resolver");

        let replacement = directory.path().join("replacement.json");
        std::fs::write(
            &replacement,
            serde_json::to_vec_pretty(&document(&new_root, "http://127.0.0.1:41002", "new-key"))
                .unwrap(),
        )
        .expect("write snapshot B");
        std::fs::rename(&replacement, &runtime_path).expect("atomically replace the runtime file");

        let bindings = load_runtime_bindings(&runtime).expect("read only the parsed snapshot");
        let configured = bindings
            .get(&LocalId::new("coordinator-main").expect("a local id"))
            .expect("the snapshot destination binding");
        let RuntimeDestinationBinding::SignedCoordinatorEvent {
            base_url,
            hmac_sha256_key_ref,
            ..
        } = configured
        else {
            panic!("the snapshot selects signed coordinator events")
        };
        assert_eq!(base_url.as_str(), "http://127.0.0.1:41001");
        assert_eq!(hmac_sha256_key_ref.as_str(), "secret:file/old-key");
        let secret = resolver
            .resolve_binary_reference(hmac_sha256_key_ref)
            .expect("snapshot A resolves its own key");
        assert_eq!(secret.expose_secret(), b"old-snapshot-secret");
    }
}

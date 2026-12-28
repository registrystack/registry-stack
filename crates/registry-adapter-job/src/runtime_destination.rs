// SPDX-License-Identifier: Apache-2.0

//! Host-side activation of the one destination selected by an authored job.
//! Product clients and signing material stay here, outside the route engine.

use std::collections::BTreeMap;
#[cfg(feature = "direct-breg")]
use std::sync::Arc;
#[cfg(feature = "direct-breg")]
use std::time::Duration;

#[cfg(feature = "direct-breg")]
use registry_adapter_core::AdapterEndpointBindings;
#[cfg(feature = "direct-breg")]
use registry_adapter_core::DirectBregMode;
use registry_adapter_core::{AdapterJob, JobDestination};
use registry_adapter_engine::job::JobProgram;
use registry_adapter_engine::job_sources::JobRuntimeConfig;
use registry_platform_config::SecretResolver;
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
        _ => Ok(()),
    }
}

/// Runtime-only connection and credential bindings, keyed by the authored
/// destination's `binding` id. Authored BReg operation authority
/// never moves into this environment document.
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
    let JobDestination::DirectBreg { binding, .. } = &program.job.destination;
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

/// Check the destination feature and runtime binding
/// without resolving a secret or opening a network connection.
pub fn check_destination_runtime(
    job: &AdapterJob,
    runtime: &JobRuntimeConfig,
) -> Result<(), String> {
    require_compiled_destination(&job.destination).map_err(not_compiled_message)?;
    let bindings = load_runtime_bindings(runtime)?;
    let JobDestination::DirectBreg { binding, .. } = &job.destination;
    bindings
        .get(binding)
        .ok_or_else(|| missing_binding(binding))?;
    Ok(())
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
    serde_json::from_value(bindings.clone()).map_err(|error| {
        // A missing member is named, because its name is the fix.
        // Other serde diagnostics can echo refused values.
        let text = error.to_string();
        if text.starts_with("missing field ") {
            format!("the runtime destinations block was refused: {text}")
        } else {
            "the runtime destinations block was refused".to_string()
        }
    })
}
fn missing_binding(binding: &LocalId) -> String {
    format!(
        "the job's destination binding `{binding}` is not in the runtime `destinations` block; add `destinations.{binding}` or change the job's `destination.binding`"
    )
}

/// The refusal text for a destination whose release feature is absent: the
/// code stays first for scripts, the sentence names the fix.
fn not_compiled_message(code: &str) -> String {
    format!("{code}: this adapter-job build lacks the `direct-breg` feature. Use a build that includes it.")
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
    } = &program.job.destination;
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
    } = configured;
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
        "adapter.job.breg-action-guarded: Action `{action}` declares target-condition keys, so a lost response cannot be recovered on the direct path; use an Action without target-condition keys"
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
        assert!(
            guarded.contains("an Action without target-condition keys"),
            "{guarded}"
        );
        assert!(
            direct_breg_proposal_get_refusal("register-household", "writer").starts_with(
                "adapter.job.breg-proposal-get-not-granted: BReg does not grant Proposal get for Action `register-household` to access profile `writer`"
            )
        );
    }
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    #[cfg(not(feature = "direct-breg"))]
    fn destination(value: serde_json::Value) -> JobDestination {
        serde_json::from_value(value).expect("a destination")
    }

    #[cfg(not(feature = "direct-breg"))]
    #[test]
    fn an_uncompiled_destination_refuses_without_fallback() {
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
    fn retired_destination_binding_is_refused_without_echoing_its_values() {
        let retired = serde_json::json!({
            "events": {
                "type": "signed-coordinator-event",
                "baseUrl": "https://events.example/",
                "hmacSha256KeyRef": "secret:env/PRIVATE_KEY_REFERENCE",
                "attemptTimeoutMilliseconds": 1000
            }
        });
        assert_eq!(
            parse_runtime_bindings(&retired).unwrap_err(),
            "the runtime destinations block was refused"
        );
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
                    "registry": {
                        "type": "direct-breg",
                        "baseUrl": base_url,
                        "tokenEndpoint":"https://identity.example/token",
                        "clientId":"adapter-job",
                        "clientAssertionAudience":"https://identity.example/",
                        "privateKeyRef":format!("secret:file/{key}"),
                        "scopes":["registry.write"],
                        "resource":"https://breg.example/",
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
            .get(&LocalId::new("registry").expect("a local id"))
            .expect("the snapshot destination binding");
        let RuntimeDestinationBinding::DirectBreg {
            base_url,
            private_key_ref,
            ..
        } = configured;
        assert_eq!(base_url.as_str(), "http://127.0.0.1:41001");
        assert_eq!(private_key_ref.as_str(), "secret:file/old-key");
        let secret = resolver
            .resolve(private_key_ref.as_str())
            .expect("snapshot A resolves its own key");
        assert_eq!(secret.expose_secret(), b"old-snapshot-secret");
    }
}

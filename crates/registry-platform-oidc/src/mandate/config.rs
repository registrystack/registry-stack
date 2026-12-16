// SPDX-License-Identifier: Apache-2.0
//! Operator-pinned register destinations and service credentials.
use super::{MandateCheckClient, MANDATE_CHECK_PATH};
use registry_platform_config::{
    describe_secret_failure, MandateCheckConfig, SecretReference, SecretResolver,
};
use registry_platform_httputil::{
    client::{
        build_client, validate_requested_scopes, OutboundOptions, PrivateKeyJwt,
        PrivateKeyJwtConfig, ServiceBaseUrl, TokenError,
    },
    valid_resource_uri, PeerPolicy,
};
use registry_platform_yaml::LocalId;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum InvalidMandateCheckConfig {
    #[error("mandate check configuration is invalid")]
    Configuration,
    #[error("{0}")]
    Secret(String),
}

use InvalidMandateCheckConfig::Configuration;

pub struct MandateCheckRegistry {
    clients: BTreeMap<String, MandateCheckClient>,
}

impl MandateCheckRegistry {
    /// Check all bindings before reading any key or contacting either endpoint.
    pub fn validate_configuration(
        configs: &BTreeMap<LocalId, MandateCheckConfig>,
    ) -> Result<(), InvalidMandateCheckConfig> {
        if configs.len() > 32 {
            return Err(Configuration);
        }
        let mut audiences = BTreeSet::new();
        for config in configs.values() {
            if !valid_resource_uri(&config.audience)
                || !audiences.insert(config.audience.as_str())
                || validate_requested_scopes(&[config.scope.as_str().to_owned()]).is_err()
            {
                return Err(Configuration);
            }
            register_url(config)?;
            PrivateKeyJwtConfig::check_identity(
                &token_url(config)?,
                &config.client_id,
                &config.client_assertion_audience,
            )
            .map_err(|_| Configuration)?;
        }
        Ok(())
    }

    pub fn activate(
        configs: &BTreeMap<LocalId, MandateCheckConfig>,
        secrets: &SecretResolver,
        peer_policy: PeerPolicy,
    ) -> Result<Self, InvalidMandateCheckConfig> {
        Self::validate_configuration(configs)?;
        let mut clients = BTreeMap::new();
        let cache = Arc::default();
        for (id, config) in configs {
            let unresolved = |field: &str, reference: &SecretReference, error| {
                InvalidMandateCheckConfig::Secret(describe_secret_failure(
                    &format!("mandateChecks.{id}.{field}"),
                    reference.as_str(),
                    &error,
                ))
            };
            let unusable = |field: &str, reason: &'static str| {
                InvalidMandateCheckConfig::Secret(format!(
                    "the secret reference configured at mandateChecks.{id}.{field} could not be resolved: {reason}"
                ))
            };
            let invalid_key = || unusable("privateKeyRef", "a private JWK is required");
            let secret = secrets
                .resolve_reference(&config.private_key_ref)
                .map_err(|error| unresolved("privateKeyRef", &config.private_key_ref, error))?;
            let json = registry_platform_crypto::parse_json_strict(secret.expose_secret())
                .map_err(|_| invalid_key())?;
            let key = serde_json::from_value(json).map_err(|_| invalid_key())?;
            let ca = config
                .ca_bundle_ref
                .as_ref()
                .map(|reference| {
                    secrets
                        .resolve_public_document_reference(reference)
                        .map_err(|error| unresolved("caBundleRef", reference, error))
                })
                .transpose()?;
            let mut token =
                PrivateKeyJwtConfig::new(token_url(config)?, config.client_id.as_str(), key)
                    .with_audience(config.client_assertion_audience.as_str())
                    .with_resource(config.audience.as_str())
                    .with_scopes([config.scope.as_str()])
                    .with_attempt_timeout(REQUEST_TIMEOUT)
                    .with_connect_timeout(CONNECT_TIMEOUT);
            if let Some(ca) = &ca {
                token = token.with_trusted_root_certificates(ca.expose_secret().to_vec());
            }
            let http = build_client(OutboundOptions {
                request_timeout: REQUEST_TIMEOUT,
                connect_timeout: CONNECT_TIMEOUT,
                user_agent: Some("registry-mandate-check"),
                trusted_root_certificates: ca.as_ref().map(|value| value.expose_secret()),
            })
            .map_err(|reason| match ca {
                Some(_) => unusable("caBundleRef", reason),
                None => Configuration,
            })?;
            // Both clients use the same roots. The HTTP client above has
            // already checked them before the token provider probes the key.
            let token = PrivateKeyJwt::new(token).map_err(|error| match error {
                TokenError::Configuration { reason } => unusable("privateKeyRef", reason),
                _ => Configuration,
            })?;
            let client = MandateCheckClient {
                register_id: id.clone(),
                url: register_url(config)?,
                token,
                http,
                peer_policy,
                cache: Arc::clone(&cache),
            };
            clients.insert(config.audience.as_str().to_owned(), client);
        }
        Ok(Self { clients })
    }

    /// Select only by an exact register audience from a verified context.
    pub fn by_audience(&self, audience: &str) -> Option<&MandateCheckClient> {
        self.clients.get(audience)
    }
}

fn register_url(config: &MandateCheckConfig) -> Result<reqwest::Url, InvalidMandateCheckConfig> {
    let base = config
        .base_url
        .as_str()
        .parse()
        .map_err(|_| Configuration)?;
    ServiceBaseUrl::new(base)
        .map_err(|_| Configuration)?
        .join(MANDATE_CHECK_PATH.trim_start_matches('/'))
        .map_err(|_| Configuration)
}

fn token_url(config: &MandateCheckConfig) -> Result<reqwest::Url, InvalidMandateCheckConfig> {
    config
        .token_endpoint
        .as_str()
        .parse()
        .map_err(|_| Configuration)
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_config::SecretProvider;
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn assert_unusable_reference(field: &str, reason: &str) {
        let root = tempfile::tempdir().unwrap();
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        let mut jwk = json!(key);
        jwk["d"] = json!(key.d);
        let key_path = root.path().join("client-key");
        let mut binding = json!({
            "audience": "urn:register:synthetic",
            "baseUrl": "https://register.example.test",
            "tokenEndpoint": "https://identity.example.test/token",
            "clientAssertionAudience": "urn:synthetic:identity",
            "clientId": "synthetic-client",
            "privateKeyRef": "secret:file/client-key"
        });
        if field == "caBundleRef" {
            std::fs::write(root.path().join("roots"), "invalid-pem-canary").unwrap();
            binding["caBundleRef"] = json!("secret:file/roots");
        } else {
            jwk["kid"] = json!(null);
        }
        std::fs::write(&key_path, jwk.to_string()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let configs = BTreeMap::from([(
            LocalId::new("regional").unwrap(),
            serde_json::from_value(binding).unwrap(),
        )]);
        let Err(error) =
            MandateCheckRegistry::activate(&configs, &secrets, PeerPolicy::RefuseDevelopmentPeer)
        else {
            panic!("expected {field} to be refused");
        };
        assert!(error
            .to_string()
            .contains(&format!("mandateChecks.regional.{field}")));
        assert!(error.to_string().contains(reason));
        let diagnostic = format!("{error} {error:?}");
        assert!(!diagnostic.contains("secret:file/"));
        assert!(!diagnostic.contains(root.path().to_str().unwrap()));
        assert!(!diagnostic.contains(key.d.as_deref().unwrap()));
        assert!(!diagnostic.contains("invalid-pem-canary"));
    }

    #[test]
    fn activation_names_the_private_key_when_the_client_requires_a_key_id() {
        assert_unusable_reference("privateKeyRef", "key identifier");
    }

    #[test]
    fn activation_names_the_ca_bundle_when_it_contains_no_certificates() {
        assert_unusable_reference("caBundleRef", "no certificate");
    }
}

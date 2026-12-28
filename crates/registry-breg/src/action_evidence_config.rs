// SPDX-License-Identifier: Apache-2.0
//! Deployment-owned, explicitly pinned Evidence provider bindings.
use crate::{
    action_evidence::ActionEvidenceEvaluator,
    action_evidence_client::{EvidenceActionClient, EvidenceProviderBinding},
    model::CompiledRegistry,
};
use registry_platform_config::{SecretReference, SecretResolver};
use registry_platform_yaml::Url;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EvidenceProviderConfig {
    /// The Evidence service's base URL. It is `https`; `http` is accepted
    /// only for a loopback host, for local development.
    pub base_url: Url,
    pub trust_binding_id: String,
    /// Compatibility path for a pre-issued token. Long-running providers
    /// should configure `privateKeyJwt` so expiry triggers a fresh exchange.
    /// Exactly one of `tokenRef` and `privateKeyJwt` is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_ref: Option<SecretReference>,
    /// The refreshing credential: a private-key JWT client exchange.
    /// Exactly one of `tokenRef` and `privateKeyJwt` is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_jwt: Option<EvidencePrivateKeyJwtConfig>,
    pub trusted_jwks_ref: SecretReference,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    /// PEM CA bundle for the Evidence service and its token endpoint.
    /// Omitted, the platform's trusted roots verify them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle_ref: Option<SecretReference>,
}

#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EvidencePrivateKeyJwtConfig {
    pub token_endpoint: String,
    pub client_id: String,
    pub private_key_ref: SecretReference,
    /// The authorization server's issuer identifier, exactly as its metadata
    /// publishes it. The client assertion names it as its only audience
    /// (RFC 10070 section 4).
    pub assertion_audience: String,
    pub resource: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl std::fmt::Debug for EvidencePrivateKeyJwtConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EvidencePrivateKeyJwtConfig([protected])")
    }
}
impl std::fmt::Debug for EvidenceProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EvidenceProviderConfig([protected])")
    }
}

/// A provider binding rule that needs no secret: the member, and the cause.
type ProviderBindingFault = (&'static str, String);

impl EvidenceProviderConfig {
    /// The rules on the written values of the entry `id`. Activation builds the
    /// clients from the same values and refuses what this refuses.
    pub(crate) fn check(&self, id: &str) -> Result<(), crate::runtime_config::RuntimeConfigError> {
        self.fault().map_err(|(member, reason)| {
            let mut path = format!(
                "/evidenceProviders/{}",
                crate::runtime_config::pointer_token(id)
            );
            if !member.is_empty() {
                path = format!("{path}/{member}");
            }
            crate::runtime_config::RuntimeConfigError::InvalidServiceBinding { path, reason }
        })
    }

    fn fault(&self) -> Result<(), ProviderBindingFault> {
        if self.trust_binding_id.is_empty() || self.trust_binding_id.len() > 128 {
            return Err((
                "trustBindingId",
                "trustBindingId must have 1 to 128 bytes".to_owned(),
            ));
        }
        if registry_evidence_verifier::verifier::revoked_key_ids_are_usable(&self.revoked_key_ids)
            .is_err()
        {
            return Err((
                "revokedKeyIds",
                "revokedKeyIds must be distinct RFC 7638 thumbprints within the verifier bound"
                    .to_owned(),
            ));
        }
        let base_url = self
            .base_url
            .as_str()
            .parse()
            .map_err(|cause| ("baseUrl", format!("baseUrl is not a URL: {cause}")))?;
        registry_platform_httputil::ServiceBaseUrl::new(base_url)
            .map_err(|cause| ("baseUrl", cause.to_string()))?;
        match (&self.token_ref, &self.private_key_jwt) {
            (Some(_), None) => Ok(()),
            (None, Some(oauth)) => oauth.check().map_err(|reason| ("privateKeyJwt", reason)),
            _ => Err((
                "",
                "exactly one of tokenRef and privateKeyJwt must be written".to_owned(),
            )),
        }
    }
}

impl EvidencePrivateKeyJwtConfig {
    fn check(&self) -> Result<(), String> {
        use registry_platform_httputil::PrivateKeyJwtConfig;
        let endpoint = self
            .token_endpoint
            .parse()
            .map_err(|cause| format!("tokenEndpoint is not a URL: {cause}"))?;
        PrivateKeyJwtConfig::check_identity(&endpoint, &self.client_id, &self.assertion_audience)
            .map_err(|cause| cause.to_string())?;
        if let Some(resource) = &self.resource {
            if !registry_platform_httputil::valid_resource_uri(resource) {
                return Err(
                    "resource must be one absolute URI without a fragment or userinfo".to_owned(),
                );
            }
        }
        if !self.scopes.is_empty() {
            registry_platform_httputil::validate_requested_scopes(&self.scopes)
                .map_err(|cause| cause.to_string())?;
        }
        Ok(())
    }
}

/// The bound providers that no Action of the registry asks. Startup refuses
/// one: its credential would have no use.
pub(crate) fn unused_provider_ids<'a>(
    registry: &CompiledRegistry,
    bindings: &'a BTreeMap<String, EvidenceProviderConfig>,
) -> impl Iterator<Item = &'a str> {
    let required = required_provider_ids(registry);
    bindings
        .keys()
        .filter(move |id| !required.contains(*id))
        .map(String::as_str)
}

pub fn activate(
    registry: &CompiledRegistry,
    bindings: &BTreeMap<String, EvidenceProviderConfig>,
    secrets: &SecretResolver,
    peer_policy: registry_platform_httputil::PeerPolicy,
) -> Result<Option<Arc<ActionEvidenceEvaluator>>, crate::runtime_config::RuntimeConfigError> {
    use crate::runtime_config::RuntimeConfigError as Error;
    if unused_provider_ids(registry, bindings).next().is_some() {
        return Err(Error::InvalidBinding);
    }
    if bindings.is_empty() {
        return Ok(None);
    }
    let mut activated = BTreeMap::new();
    for (id, binding) in bindings {
        binding.check(id)?;
        // Keep both clients on the same trust snapshot if the secret rotates
        // while the remaining provider inputs are being activated.
        let ca_bundle = binding
            .ca_bundle_ref
            .as_ref()
            .map(|reference| {
                secrets
                    .resolve_public_document_reference(reference)
                    .map(|secret| secret.expose_secret().to_vec())
                    .map_err(|_| Error::Secret)
            })
            .transpose()?;
        let token_provider = token_provider(binding, secrets, ca_bundle.as_deref())?;
        let keys = secrets
            .resolve_public_document_reference(&binding.trusted_jwks_ref)
            .map_err(|_| Error::Secret)?;
        // The key set may be readable by everyone, so it must hold public keys
        // only: a private or symmetric member is refused, not loaded.
        let jwks = registry_platform_oidc::public_jwks_document(keys.expose_secret())
            .map_err(|_| Error::InvalidBinding)?;
        let jwks = serde_json::from_value(jwks).map_err(|_| Error::InvalidBinding)?;
        let mut config = registry_evidence_client::EvidenceClientConfig::new(
            binding
                .base_url
                .as_str()
                .parse()
                .map_err(|_| Error::InvalidBinding)?,
            token_provider,
            jwks,
            binding.revoked_key_ids.clone(),
            peer_policy,
        );
        if let Some(ca_bundle) = ca_bundle {
            config = config.with_trusted_root_certificates(ca_bundle);
        }
        let provider = EvidenceProviderBinding::new(binding.trust_binding_id.clone(), config)
            .map_err(|_| Error::InvalidBinding)?;
        activated.insert(id.clone(), provider);
    }
    Ok(Some(Arc::new(ActionEvidenceEvaluator::new(Arc::new(
        EvidenceActionClient::new(activated),
    )))))
}

fn required_provider_ids(registry: &CompiledRegistry) -> BTreeSet<String> {
    let immediate = registry.actions().actions.iter().flat_map(|action| {
        action
            .evidence
            .iter()
            .map(|capability| capability.provider.clone())
    });
    let commit_guards = registry
        .actions()
        .actions
        .iter()
        .flat_map(|action| action.commit_evidence.iter())
        .map(|guard| guard.capability.provider.clone());
    immediate.chain(commit_guards).collect()
}

fn token_provider(
    binding: &EvidenceProviderConfig,
    secrets: &SecretResolver,
    ca_bundle: Option<&[u8]>,
) -> Result<
    Arc<dyn registry_evidence_client::TokenProvider>,
    crate::runtime_config::RuntimeConfigError,
> {
    use crate::runtime_config::RuntimeConfigError as Error;
    if binding.token_ref.is_some() == binding.private_key_jwt.is_some() {
        return Err(Error::InvalidBinding);
    }
    let provider: Arc<dyn registry_evidence_client::TokenProvider> =
        if let Some(reference) = &binding.token_ref {
            let token = secrets
                .resolve_reference(reference)
                .map_err(|_| Error::Secret)?;
            let token = std::str::from_utf8(token.expose_secret()).map_err(|_| Error::Secret)?;
            Arc::new(
                registry_evidence_client::StaticToken::new(token.to_owned())
                    .map_err(|_| Error::InvalidBinding)?,
            )
        } else {
            let source = binding
                .private_key_jwt
                .as_ref()
                .ok_or(Error::InvalidBinding)?;
            let endpoint = source
                .token_endpoint
                .parse()
                .map_err(|_| Error::InvalidBinding)?;
            let key = secrets
                .resolve_reference(&source.private_key_ref)
                .map_err(|_| Error::Secret)?;
            let key = std::str::from_utf8(key.expose_secret()).map_err(|_| Error::Secret)?;
            let key = registry_platform_crypto::PrivateJwk::parse(key)
                .map_err(|_| Error::InvalidBinding)?;
            let mut token_config = registry_evidence_client::PrivateKeyJwtConfig::new(
                endpoint,
                source.client_id.clone(),
                key,
            )
            .with_audience(source.assertion_audience.clone());
            if let Some(resource) = &source.resource {
                token_config = token_config.with_resource(resource.clone());
            }
            if !source.scopes.is_empty() {
                token_config = token_config.with_scopes(source.scopes.clone());
            }
            if let Some(ca_bundle) = ca_bundle {
                token_config = token_config.with_trusted_root_certificates(ca_bundle.to_vec());
            }
            Arc::new(
                registry_evidence_client::PrivateKeyJwt::new(token_config)
                    .map_err(|_| Error::InvalidBinding)?,
            )
        };
    Ok(provider)
}

#[cfg(test)]
use crate::action_evidence_fixture as evidence_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn an_action_declaring_no_evidence_activates_no_evaluator_and_extra_bindings_fail_closed() {
        let compiled = super::evidence_fixture::registry(false);
        assert!(compiled
            .actions()
            .actions
            .iter()
            .any(|action| action.handler.is_some()));
        assert!(compiled
            .actions()
            .actions
            .iter()
            .all(|action| action.evidence.is_empty() && action.commit_evidence.is_empty()));
        let secrets = SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            "/private/tmp",
        )
        .unwrap();
        assert!(activate(
            &compiled,
            &BTreeMap::new(),
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer
        )
        .unwrap()
        .is_none());
        let binding = EvidenceProviderConfig {
            base_url: Url::new("https://invalid.example").unwrap(),
            trust_binding_id: "unused".into(),
            token_ref: Some(SecretReference::parse("secret:file/missing").unwrap()),
            private_key_jwt: None,
            trusted_jwks_ref: SecretReference::parse("secret:file/missing").unwrap(),
            revoked_key_ids: vec![],
            ca_bundle_ref: None,
        };
        assert!(matches!(
            activate(
                &compiled,
                &BTreeMap::from([("unused".into(), binding)]),
                &secrets,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            ),
            Err(crate::runtime_config::RuntimeConfigError::InvalidBinding)
        ));
    }

    #[test]
    fn credential_binding_selects_exactly_one_provider_without_a_token_request() {
        let directory = tempfile::tempdir().unwrap();
        let write_secret = |name: &str, value: &str| {
            let path = directory.path().join(name);
            std::fs::write(&path, value).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write_secret("token", "synthetic-token");
        // Published synthetic platform test key. No issuer or Evidence service
        // is running: constructing either provider must remain offline.
        let mut key = serde_json::json!({
            "kty":"EC", "crv":"P-256", "alg":"ES256",
            "d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4",
            "x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
            "y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
        });
        let parsed = registry_platform_crypto::PrivateJwk::parse(&key.to_string()).unwrap();
        key["kid"] = serde_json::json!(parsed.public().jkt().unwrap());
        write_secret("key", &key.to_string());
        let secrets = SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            directory.path(),
        )
        .unwrap();
        let mut binding = EvidenceProviderConfig {
            base_url: Url::new("https://evidence.example.org").unwrap(),
            trust_binding_id: "reviewed".into(),
            token_ref: Some(SecretReference::parse("secret:file/token").unwrap()),
            private_key_jwt: None,
            trusted_jwks_ref: SecretReference::parse("secret:file/unused").unwrap(),
            revoked_key_ids: vec![],
            ca_bundle_ref: None,
        };
        assert!(token_provider(&binding, &secrets, None).is_ok());
        binding.private_key_jwt = Some(EvidencePrivateKeyJwtConfig {
            token_endpoint: "https://issuer.example.org/token".into(),
            client_id: "action-client".into(),
            private_key_ref: SecretReference::parse("secret:file/key").unwrap(),
            assertion_audience: "https://issuer.example.org".into(),
            resource: Some("https://evidence.example.org".into()),
            scopes: vec!["evidence.read".into()],
        });
        assert!(matches!(
            token_provider(&binding, &secrets, None),
            Err(crate::runtime_config::RuntimeConfigError::InvalidBinding)
        ));
        binding.token_ref = None;
        assert!(token_provider(&binding, &secrets, None).is_ok());
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let ca = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                certificate.cert.der().as_ref()
            )
        );
        write_secret("ca", &ca);
        binding.ca_bundle_ref = Some(SecretReference::parse("secret:file/ca").unwrap());
        let retained_ca = secrets.resolve("secret:file/ca").unwrap();
        write_secret("ca", "invalid replacement certificate");
        // A later file replacement must not change the already resolved bundle.
        assert!(token_provider(&binding, &secrets, Some(retained_ca.expose_secret())).is_ok());
        assert!(matches!(
            token_provider(&binding, &secrets, Some(b"invalid certificate")),
            Err(crate::runtime_config::RuntimeConfigError::InvalidBinding)
        ));
        binding.private_key_jwt.as_mut().unwrap().resource = Some("not-an-uri".into());
        assert!(matches!(
            token_provider(&binding, &secrets, None),
            Err(crate::runtime_config::RuntimeConfigError::InvalidBinding)
        ));
        binding.private_key_jwt = None;
        assert!(matches!(
            token_provider(&binding, &secrets, None),
            Err(crate::runtime_config::RuntimeConfigError::InvalidBinding)
        ));
    }

    #[test]
    fn proposal_commit_guards_require_activation_without_plan_evidence() {
        let compiled = super::evidence_fixture::registry(true);
        assert!(compiled
            .actions()
            .actions
            .iter()
            .all(|action| action.evidence.is_empty()));
        assert!(compiled
            .actions()
            .actions
            .iter()
            .any(|action| !action.commit_evidence.is_empty()
                && matches!(
                    action.execution,
                    crate::model::CompiledActionExecution::Proposal { .. }
                )));
        assert_eq!(
            required_provider_ids(&compiled),
            BTreeSet::from(["farmer-registry".to_owned()])
        );
        let secrets = SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            "/private/tmp",
        )
        .unwrap();
        assert!(
            activate(
                &compiled,
                &BTreeMap::new(),
                &secrets,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer
            )
            .unwrap()
            .is_none(),
            "missing optional integrations defer dependent Actions without preventing startup"
        );
        let binding = EvidenceProviderConfig {
            base_url: Url::new("https://evidence.example").unwrap(),
            trust_binding_id: "reviewed".into(),
            token_ref: Some(SecretReference::parse("secret:file/missing").unwrap()),
            private_key_jwt: None,
            trusted_jwks_ref: SecretReference::parse("secret:file/missing").unwrap(),
            revoked_key_ids: vec![],
            ca_bundle_ref: None,
        };
        assert!(matches!(
            activate(
                &compiled,
                &BTreeMap::from([("farmer-registry".into(), binding.clone())]),
                &secrets,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            ),
            Err(crate::runtime_config::RuntimeConfigError::Secret)
        ));
        let directory = tempfile::tempdir().unwrap();
        for (name, contents) in [
            ("token", "synthetic-token".to_owned()),
            (
                "jwks",
                std::fs::read_to_string(
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../registry-evidence-client-node/tests/fixtures/jwks.json"),
                )
                .unwrap(),
            ),
        ] {
            let path = directory.path().join(name);
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let secrets = SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            directory.path(),
        )
        .unwrap();
        let binding = EvidenceProviderConfig {
            token_ref: Some(SecretReference::parse("secret:file/token").unwrap()),
            trusted_jwks_ref: SecretReference::parse("secret:file/jwks").unwrap(),
            ..binding
        };
        assert!(activate(
            &compiled,
            &BTreeMap::from([("farmer-registry".into(), binding.clone())]),
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .unwrap()
        .is_some());

        // The same key set with a private member staged by mistake.
        let public = std::fs::read_to_string(directory.path().join("jwks")).unwrap();
        let private = public.replacen(
            "\"kty\": \"EC\",",
            "\"kty\": \"EC\",\n      \"d\": \"AAAA\",",
            1,
        );
        assert_ne!(private, public, "the private member is written");
        let path = directory.path().join("private-jwks");
        std::fs::write(&path, private).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let binding = EvidenceProviderConfig {
            trusted_jwks_ref: SecretReference::parse("secret:file/private-jwks").unwrap(),
            ..binding
        };
        assert!(matches!(
            activate(
                &compiled,
                &BTreeMap::from([("farmer-registry".into(), binding)]),
                &secrets,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            ),
            Err(crate::runtime_config::RuntimeConfigError::InvalidBinding)
        ));
    }
}

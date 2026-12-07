// SPDX-License-Identifier: Apache-2.0

//! Service credentials stay separate from the person-session store.

use std::{collections::HashMap, sync::Arc, time::Duration};

use registry_platform_config::SecretResolver;
use registry_platform_httputil::{
    client::{PrivateKeyJwt, PrivateKeyJwtConfig, TokenError, TokenProvider},
    BearerToken, PeerPolicy,
};
use registry_platform_oidc::IssuerNetworkPolicy;
use sha2::{Digest, Sha256};
use tokio::{
    sync::Mutex,
    time::{timeout_at, Instant},
};

use crate::{
    config::RuntimeConfig,
    issuer::{access_token_accepted, dedicated_key, jwt_claims},
    journal::Journal,
    runtime::RuntimeError,
};

pub(crate) struct ServiceTokens {
    roles: HashMap<String, HashMap<String, Credential>>,
    peer: PeerPolicy,
}

struct Credential {
    audience: String,
    open: Box<dyn Fn() -> Result<PrivateKeyJwt, TokenError> + Send + Sync>,
    // Acquisition and acceptance share a lock so no waiter can reuse a
    // provider with a rejected credential in its cache.
    state: Mutex<CredentialState>,
}

struct CredentialState {
    provider: Option<PrivateKeyJwt>,
    last_seen: Option<[u8; 32]>,
}

impl ServiceTokens {
    pub(crate) fn load(
        config: &RuntimeConfig,
        secrets: &SecretResolver,
        peer: PeerPolicy,
        sign_in_keys: &HashMap<String, String>,
    ) -> Result<Self, RuntimeError> {
        let Some(block) = config
            .functions
            .as_ref()
            .filter(|block| !block.service_identities.is_empty())
        else {
            return Ok(Self {
                roles: HashMap::new(),
                peer,
            });
        };
        let issuer = config.issuer.id.as_str();
        let policy = IssuerNetworkPolicy::new(issuer, false)
            .map_err(|error| RuntimeError::Issuer(error.to_string()))?
            .declared_jwks_fetch_policy();
        let endpoint = config.issuer.token.to_url();
        let mut roles = HashMap::new();
        for (index, identity) in block.service_identities.iter().enumerate() {
            let base = format!("functions.serviceIdentities.{index}");
            let role_field = format!("{base}.signingKeyRef");
            let mut owners = sign_in_keys.clone();
            let role_key = identity
                .product_signing_keys
                .is_empty()
                .then(|| {
                    dedicated_key(
                        secrets,
                        &role_field,
                        identity.signing_key_ref.as_str(),
                        &mut owners,
                    )
                })
                .transpose()?;
            let client = identity.client_id.as_str();
            let mut credentials = HashMap::new();
            for pair in block
                .entries
                .iter()
                .filter_map(|function| function.as_service.as_ref())
                .filter(|authority| authority.role == identity.role)
                .flat_map(|authority| &authority.products)
            {
                if credentials.contains_key(pair.product.as_str()) {
                    continue;
                }
                let (field, key) = match &role_key {
                    Some(key) => (role_field.clone(), key.clone()),
                    None => {
                        let field =
                            format!("{base}.productSigningKeys.{}.signingKeyRef", pair.product);
                        let reference = identity
                            .product_signing_keys
                            .get(&pair.product)
                            .ok_or_else(|| {
                                RuntimeError::Secret(format!(
                                    "{field} is required for the preview product"
                                ))
                            })?;
                        let key = dedicated_key(
                            secrets,
                            &field,
                            reference.signing_key_ref.as_str(),
                            &mut owners,
                        )?;
                        (field, key)
                    }
                };
                let audience = config
                    .modules
                    .iter()
                    .find(|module| module.id == pair.module)
                    .and_then(|module| config.module_audience(module))
                    .ok_or_else(|| {
                        RuntimeError::Issuer(
                            "a service authority has no module audience".to_owned(),
                        )
                    })?;
                let open = {
                    let endpoint = endpoint.clone();
                    let client = client.to_owned();
                    let role = identity.role.as_str().to_owned();
                    let scopes = identity.required_scopes.get(&pair.product).cloned();
                    let issuer = issuer.to_owned();
                    let audience = audience.to_owned();
                    let timeout = Duration::from_millis(config.issuer.timeout_milliseconds.get());
                    let policy = policy.clone();
                    move || {
                        let mut config =
                            PrivateKeyJwtConfig::new(endpoint.clone(), &client, key.clone())
                                .with_audience(&issuer)
                                .with_resource(&audience)
                                .with_attempt_timeout(timeout)
                                .with_fetch_url_policy(policy.clone());
                        if let Some(scopes) = &scopes {
                            let role = role.clone();
                            let audience = audience.clone();
                            config = config.with_scopes(scopes.iter().cloned())
                                .with_client_credentials_scope_check(
                                    move |missing| tracing::warn!(
                                        service_role = %role, %audience, missing_scopes = ?missing,
                                        "the service identity received a token without its required scopes"
                                    ),
                                );
                        }
                        PrivateKeyJwt::new(config)
                    }
                };
                let provider = open().map_err(|_| {
                    RuntimeError::Secret(format!("{field} cannot configure private_key_jwt"))
                })?;
                credentials.insert(
                    pair.product.as_str().to_owned(),
                    Credential {
                        audience: audience.to_owned(),
                        open: Box::new(open),
                        state: Mutex::new(CredentialState {
                            provider: Some(provider),
                            last_seen: None,
                        }),
                    },
                );
            }
            roles.insert(identity.role.as_str().to_owned(), credentials);
        }
        Ok(Self { roles, peer })
    }

    pub(crate) async fn token(
        &self,
        role: &str,
        product: &str,
        audience: &str,
        journal: &Arc<Journal>,
        deadline: Instant,
    ) -> Option<BearerToken> {
        let Some(credential) = self
            .roles
            .get(role)
            .and_then(|tokens| tokens.get(product))
            .filter(|credential| credential.audience == audience)
        else {
            tracing::warn!(service_role = %role, %audience, "no service credential is configured");
            return None;
        };
        let acquire = async {
            let mut state = credential.state.lock().await;
            let provider = match state.provider.as_ref() {
                Some(provider) => provider,
                None => state.provider.insert((credential.open)()?),
            };
            let token = provider.bearer_token().await?;
            if !access_token_accepted(&token, audience, self.peer, true) {
                tracing::warn!(service_role = %role, %audience, "the service identity received an unusable token");
                state.provider = None;
                return Ok(None);
            }
            let authorization = token.authorization_header_value();
            let expires_at = authorization
                .to_str()
                .ok()
                .and_then(|header| header.strip_prefix("Bearer "))
                .and_then(jwt_claims)
                .and_then(|claims| claims.get("exp").and_then(serde_json::Value::as_i64))
                .filter(|expiry| *expiry > 0)
                .and_then(|expiry| time::OffsetDateTime::from_unix_timestamp(expiry).ok());
            let Some(expires_at) = expires_at else {
                tracing::warn!(service_role = %role, %audience, "the service identity received a token without a usable expiry");
                state.provider = None;
                return Ok(None);
            };
            // Compare only in memory. A cache hit and a byte-identical
            // reissue need no new journal entry.
            let digest = Sha256::digest(authorization.as_bytes()).into();
            let first = state.last_seen.replace(digest) != Some(digest);
            Ok::<_, TokenError>(Some((token, first, expires_at)))
        };
        let (token, first, expires_at) = match timeout_at(deadline, acquire).await {
            Ok(Ok(accepted)) => accepted?,
            Ok(Err(TokenError::ScopeNarrowed)) => return None,
            Ok(Err(error)) => {
                // TokenError displays only bounded, provider-defined diagnostics.
                tracing::warn!(service_role = %role, %audience, %error, "the service identity could not acquire its token");
                return None;
            }
            Err(error) => {
                tracing::warn!(service_role = %role, %audience, %error, "the service identity could not acquire its token");
                return None;
            }
        };
        if first {
            let journal = journal.clone();
            let role = role.to_owned();
            let audience = audience.to_owned();
            tokio::spawn(async move {
                if let Err(error) = journal
                    .record_service_token(&role, &audience, expires_at)
                    .await
                {
                    tracing::error!(service_role = %role, %audience, %error, "a service token acquisition could not be audited");
                }
            });
        }
        Some(token)
    }
}

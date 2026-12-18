// SPDX-License-Identifier: Apache-2.0

use std::{fmt, sync::Arc, time::Duration};

use async_trait::async_trait;
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::client::{
    ExchangeAuthorization, ExchangeContext, PrivateKeyJwt, PrivateKeyJwtConfig, SubjectTokenType,
    TokenError, TokenProvider, UpstreamSubjectToken,
};
use url::Url;

use crate::VerifiedCaller;

/// Opaque downstream authorization. It exposes only the maintained token-provider contract.
#[derive(Clone)]
pub struct ProviderAuthorization(Arc<dyn TokenProvider>);

impl ProviderAuthorization {
    fn new(provider: Arc<dyn TokenProvider>) -> Self {
        Self(provider)
    }
}

impl fmt::Debug for ProviderAuthorization {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderAuthorization")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl TokenProvider for ProviderAuthorization {
    async fn bearer_token(
        &self,
    ) -> Result<registry_platform_httputil::client::BearerToken, TokenError> {
        self.0.bearer_token().await
    }
}

/// Creates the authorization for exactly one invocation of one provider binding.
pub trait AuthorizationFactory: Send + Sync {
    fn authorization(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<ProviderAuthorization, AuthorizationError>;
}

/// Value-free failure to create a provider authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AuthorizationError {
    #[error("provider authorization is unavailable")]
    Unavailable,
    #[error("provider authorization is not configured correctly")]
    Configuration,
}

impl From<TokenError> for AuthorizationError {
    fn from(error: TokenError) -> Self {
        match error {
            TokenError::Configuration { .. } => Self::Configuration,
            _ => Self::Unavailable,
        }
    }
}

/// A non-personal provider binding whose configured token provider is independent of the caller.
pub struct FixedAuthorizationFactory {
    provider: Arc<dyn TokenProvider>,
}

impl FixedAuthorizationFactory {
    #[must_use]
    pub fn new(provider: Arc<dyn TokenProvider>) -> Self {
        Self { provider }
    }
}

impl fmt::Debug for FixedAuthorizationFactory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FixedAuthorizationFactory")
            .finish_non_exhaustive()
    }
}

impl AuthorizationFactory for FixedAuthorizationFactory {
    fn authorization(
        &self,
        _caller: &VerifiedCaller,
    ) -> Result<ProviderAuthorization, AuthorizationError> {
        Ok(ProviderAuthorization::new(Arc::clone(&self.provider)))
    }
}

/// Configuration for per-call RFC 8693 delegation.
pub struct DelegationOptions {
    pub token_endpoint: Url,
    pub client_id: String,
    pub private_key: PrivateJwk,
    /// The authorization server's issuer identifier: the client assertion's
    /// sole audience.
    pub assertion_audience: String,
    pub gateway_resource: String,
    pub downstream_resource: String,
    pub downstream_scopes: Vec<String>,
    pub attempt_timeout: Duration,
    pub generation: String,
}

struct DelegationConfig {
    gateway_resource: String,
    downstream_scopes: usize,
    attempt_timeout: Duration,
    generation: String,
    /// The exchanging client, built once per binding. Every call shares its
    /// key probe and HTTP connection pool to the token endpoint, and still
    /// performs its own exchange: an exchange never reads or replaces this
    /// client's token cache.
    exchange: Arc<PrivateKeyJwt>,
    actor: Arc<PrivateKeyJwt>,
}

impl DelegationConfig {
    fn upstream_authorization(
        &self,
        caller: &VerifiedCaller,
        actor: Arc<PrivateKeyJwt>,
    ) -> Result<ProviderAuthorization, AuthorizationError> {
        let (context, subject) = self.exchange_inputs(caller)?;
        let authorization = ExchangeAuthorization::upstream(
            Arc::clone(&self.exchange),
            context,
            subject,
            Some(actor),
        )?;
        Ok(ProviderAuthorization::new(Arc::new(authorization)))
    }

    fn exchange_inputs(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<(ExchangeContext, UpstreamSubjectToken), AuthorizationError> {
        let context = ExchangeContext::first_party(
            caller.issuer(),
            caller.subject(),
            self.gateway_resource.clone(),
            self.generation.clone(),
            caller.expires_at(),
        )?;
        let subject = UpstreamSubjectToken::new(
            caller.token(),
            SubjectTokenType::AccessToken,
            caller.expires_at(),
        )?;
        Ok((context, subject))
    }
}

/// Per-binding delegation from the verified inbound caller to one downstream resource.
///
/// Each call gets its own exchange context, which performs no exchange until
/// a tool requests a downstream bearer token and then exchanges once for that
/// call. Calls share one exchanging client, so they skip its key probe and
/// reuse its connections to the token endpoint.
pub struct Delegation {
    config: DelegationConfig,
}

impl Delegation {
    pub fn new(options: DelegationOptions) -> Result<Self, AuthorizationError> {
        if options.client_id.is_empty()
            || options.gateway_resource.is_empty()
            || options.downstream_resource.is_empty()
            || options.downstream_scopes.is_empty()
            || options.generation.is_empty()
            || options.attempt_timeout.is_zero()
        {
            return Err(AuthorizationError::Configuration);
        }
        let actor = PrivateKeyJwt::new(
            client_config(
                &options.token_endpoint,
                &options.client_id,
                &options.assertion_audience,
                &options.private_key,
                options.attempt_timeout,
            )
            .with_resource(options.gateway_resource.clone()),
        )
        .map_err(AuthorizationError::from)?;
        let exchange = PrivateKeyJwt::new(
            client_config(
                &options.token_endpoint,
                &options.client_id,
                &options.assertion_audience,
                &options.private_key,
                options.attempt_timeout,
            )
            .with_resource(options.downstream_resource)
            .with_scopes(options.downstream_scopes.iter().cloned()),
        )
        .map_err(AuthorizationError::from)?;
        Ok(Self {
            config: DelegationConfig {
                gateway_resource: options.gateway_resource,
                downstream_scopes: options.downstream_scopes.len(),
                attempt_timeout: options.attempt_timeout,
                generation: options.generation,
                exchange: Arc::new(exchange),
                actor: Arc::new(actor),
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn actor_for_test(&self) -> Arc<PrivateKeyJwt> {
        Arc::clone(&self.config.actor)
    }

    #[cfg(test)]
    pub(crate) fn exchange_for_test(&self) -> Arc<PrivateKeyJwt> {
        Arc::clone(&self.config.exchange)
    }

    #[cfg(test)]
    pub(crate) fn authorization_with_actor_for_test(
        &self,
        caller: &VerifiedCaller,
        actor: Arc<PrivateKeyJwt>,
    ) -> Result<ProviderAuthorization, AuthorizationError> {
        self.config.upstream_authorization(caller, actor)
    }
}

impl fmt::Debug for Delegation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Delegation")
            .field("downstream_scopes", &self.config.downstream_scopes)
            .field("attempt_timeout", &self.config.attempt_timeout)
            .finish_non_exhaustive()
    }
}

impl AuthorizationFactory for Delegation {
    fn authorization(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<ProviderAuthorization, AuthorizationError> {
        self.config
            .upstream_authorization(caller, Arc::clone(&self.config.actor))
    }
}

fn client_config(
    token_endpoint: &Url,
    client_id: &str,
    assertion_audience: &str,
    key: &PrivateJwk,
    timeout: Duration,
) -> PrivateKeyJwtConfig {
    PrivateKeyJwtConfig::new(token_endpoint.clone(), client_id, key.clone())
        .with_attempt_timeout(timeout)
        .with_audience(assertion_audience)
}

// SPDX-License-Identifier: Apache-2.0

use std::{
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::client::{
    BearerToken, ExchangeAuthorization, ExchangeContext, PrivateKeyJwt, PrivateKeyJwtConfig,
    SubjectTokenType, TokenError, TokenProvider, UpstreamSubjectToken,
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
    token_endpoint: Url,
    client_id: String,
    key: PrivateJwk,
    assertion_audience: String,
    gateway_resource: String,
    downstream_resource: String,
    downstream_scopes: Vec<String>,
    attempt_timeout: Duration,
    generation: String,
    actor: Arc<PrivateKeyJwt>,
}

impl DelegationConfig {
    fn exchange_provider(&self) -> Result<PrivateKeyJwt, TokenError> {
        PrivateKeyJwt::new(
            client_config(
                &self.token_endpoint,
                &self.client_id,
                &self.assertion_audience,
                &self.key,
                self.attempt_timeout,
            )
            .with_resource(self.downstream_resource.clone())
            .with_scopes(self.downstream_scopes.iter().cloned()),
        )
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

enum LazyExchangeState {
    Pending {
        context: ExchangeContext,
        subject: UpstreamSubjectToken,
    },
    Ready(Arc<ExchangeAuthorization>),
    Failed,
}

/// Defers `PrivateKeyJwt` key-probe and HTTP-client construction until a tool
/// actually requests a downstream bearer token. Tools that never call a
/// downstream service (such as static listings or locally refused arguments)
/// pay zero exchange-client setup cost while keeping per-call RFC 8693 exchange
/// semantics intact for every call that does.
struct LazyUpstreamAuthorization {
    config: Arc<DelegationConfig>,
    state: Mutex<LazyExchangeState>,
}

impl LazyUpstreamAuthorization {
    fn new(
        config: Arc<DelegationConfig>,
        context: ExchangeContext,
        subject: UpstreamSubjectToken,
    ) -> Self {
        Self {
            config,
            state: Mutex::new(LazyExchangeState::Pending { context, subject }),
        }
    }

    fn resolve(&self) -> Result<Arc<ExchangeAuthorization>, TokenError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*state {
            LazyExchangeState::Ready(authorization) => return Ok(Arc::clone(authorization)),
            LazyExchangeState::Failed => return Err(TokenError::Unavailable),
            LazyExchangeState::Pending { .. } => {}
        }
        let LazyExchangeState::Pending { context, subject } =
            std::mem::replace(&mut *state, LazyExchangeState::Failed)
        else {
            unreachable!("checked Pending above");
        };
        let exchange = self.config.exchange_provider()?;
        let authorization = Arc::new(ExchangeAuthorization::upstream(
            exchange,
            context,
            subject,
            Some(Arc::clone(&self.config.actor)),
        )?);
        *state = LazyExchangeState::Ready(Arc::clone(&authorization));
        Ok(authorization)
    }
}

#[async_trait]
impl TokenProvider for LazyUpstreamAuthorization {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        let authorization = self.resolve()?;
        authorization.bearer_token().await
    }
}

/// Per-binding delegation from the verified inbound caller to one downstream resource.
pub struct Delegation {
    config: Arc<DelegationConfig>,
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
        let config = Arc::new(DelegationConfig {
            token_endpoint: options.token_endpoint,
            client_id: options.client_id,
            key: options.private_key,
            assertion_audience: options.assertion_audience,
            gateway_resource: options.gateway_resource,
            downstream_resource: options.downstream_resource,
            downstream_scopes: options.downstream_scopes,
            attempt_timeout: options.attempt_timeout,
            generation: options.generation,
            actor: Arc::new(actor),
        });
        config
            .exchange_provider()
            .map_err(AuthorizationError::from)?;
        Ok(Self { config })
    }

    #[cfg(test)]
    fn authorization_with_actor(
        &self,
        caller: &VerifiedCaller,
        actor: Arc<PrivateKeyJwt>,
    ) -> Result<ProviderAuthorization, AuthorizationError> {
        let (context, subject) = self.config.exchange_inputs(caller)?;
        let authorization = ExchangeAuthorization::upstream(
            self.config
                .exchange_provider()
                .map_err(AuthorizationError::from)?,
            context,
            subject,
            Some(actor),
        )?;
        Ok(ProviderAuthorization::new(Arc::new(authorization)))
    }

    #[cfg(test)]
    pub(crate) fn actor_for_test(&self) -> Arc<PrivateKeyJwt> {
        Arc::clone(&self.config.actor)
    }

    #[cfg(test)]
    pub(crate) fn authorization_with_actor_for_test(
        &self,
        caller: &VerifiedCaller,
        actor: Arc<PrivateKeyJwt>,
    ) -> Result<ProviderAuthorization, AuthorizationError> {
        self.authorization_with_actor(caller, actor)
    }
}

impl fmt::Debug for Delegation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Delegation")
            .field("downstream_scopes", &self.config.downstream_scopes.len())
            .field("attempt_timeout", &self.config.attempt_timeout)
            .finish_non_exhaustive()
    }
}

impl AuthorizationFactory for Delegation {
    fn authorization(
        &self,
        caller: &VerifiedCaller,
    ) -> Result<ProviderAuthorization, AuthorizationError> {
        let (context, subject) = self.config.exchange_inputs(caller)?;
        Ok(ProviderAuthorization::new(Arc::new(
            LazyUpstreamAuthorization::new(Arc::clone(&self.config), context, subject),
        )))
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

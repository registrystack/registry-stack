// SPDX-License-Identifier: Apache-2.0
//! A token that the host asks the sign-in service for with the key of its own
//! client. All steps that sign in with the same client share one token and one
//! request for the next one.

use crate::installation::PrivateKeyJwtClient;
use async_trait::async_trait;
use registry_platform_config::{SecretReference, SecretResolver};
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::client::{
    BearerToken, PrivateKeyJwt, PrivateKeyJwtConfig, TokenError, TokenProvider,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

#[cfg(test)]
pub(super) mod tests;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// After a failure nobody asks again for this long. Every waiting step gets
/// the same answer instead of its own request.
const PAUSE: Duration = Duration::from_secs(5);
/// A token that an owner refuses is replaced at most this often.
const RENEWAL: Duration = Duration::from_secs(30);

/// The clients of one installation and of the earlier ones that it serves.
#[derive(Clone, Default)]
pub(super) struct Accounts(Arc<Mutex<BTreeMap<PrivateKeyJwtClient, Account>>>);

impl Accounts {
    pub(super) fn get(
        &self,
        client: &PrivateKeyJwtClient,
        resolver: &Arc<SecretResolver>,
    ) -> Account {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(client.clone())
            .or_insert_with(|| {
                Account(Arc::new(Client {
                    settings: client.clone(),
                    resolver: resolver.clone(),
                    state: Default::default(),
                }))
            })
            .clone()
    }
}

#[derive(Clone)]
pub(super) struct Account(Arc<Client>);

struct Client {
    settings: PrivateKeyJwtClient,
    resolver: Arc<SecretResolver>,
    /// Held during the request, so there is never a second one beside it.
    state: tokio::sync::Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Keeps the token. Absent after a failure, so the next request reads the
    /// client identifier and the key again.
    provider: Option<PrivateKeyJwt>,
    paused_until: Option<Instant>,
    renewed: Option<Instant>,
    reported: Option<TokenError>,
    /// Why the last request failed.
    failed: Option<TokenError>,
}

impl State {
    fn paused(&self) -> bool {
        self.paused_until
            .is_some_and(|until| Instant::now() < until)
    }
}

impl Account {
    /// Why there is no token, for the operator at the command line.
    pub(super) async fn failure(&self) -> Option<TokenError> {
        self.bearer_token().await.err()?;
        self.0.state.lock().await.failed
    }

    /// Replace a token that an owner refused in an attempt that began at
    /// `since`. The answer says whether another attempt can bring anything new.
    /// Without a fresh token the present one stays, because the other owners
    /// may still accept it.
    pub(super) async fn renew(&self, since: Instant) -> Result<bool, TokenError> {
        let client = self.0.clone();
        tokio::spawn(async move { client.renew(since).await })
            .await
            .map_err(|_interrupted_request| TokenError::Unavailable)?
    }
}

#[async_trait]
impl TokenProvider for Account {
    /// Every failure is an absence. Nothing was sent, and the steps go on by
    /// themselves once the sign-in service gives a token again.
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        let client = self.0.clone();
        // A step that gives up does not take the request away from the others.
        tokio::spawn(async move { client.token().await })
            .await
            .map_err(|_interrupted_request| TokenError::Unavailable)?
    }
}

impl Client {
    async fn renew(&self, since: Instant) -> Result<bool, TokenError> {
        let mut state = self.state.lock().await;
        match state.renewed {
            // Another step has replaced it in the meantime.
            Some(at) if at >= since => return Ok(true),
            Some(at) if at.elapsed() < RENEWAL => return Ok(false),
            _ => {}
        }
        if state.paused() {
            return Err(TokenError::Unavailable);
        }
        let _fresh = self.fetch(&mut state, None).await?;
        state.renewed = Some(Instant::now());
        Ok(true)
    }

    async fn token(&self) -> Result<BearerToken, TokenError> {
        let mut state = self.state.lock().await;
        let provider = state.provider.take();
        if provider.is_none() && state.paused() {
            return Err(TokenError::Unavailable);
        }
        self.fetch(&mut state, provider).await
    }

    /// The token that `provider` keeps, or the first one of a new sign-in.
    async fn fetch(
        &self,
        state: &mut State,
        provider: Option<PrivateKeyJwt>,
    ) -> Result<BearerToken, TokenError> {
        let signs_in = provider.is_none();
        let provider = match provider {
            Some(provider) => Ok(provider),
            None => self.sign_in(),
        };
        let answer = match provider {
            Ok(provider) => match provider.bearer_token().await {
                Ok(token) => Ok((provider, token)),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        match answer {
            Ok((provider, token)) => {
                state.provider = Some(provider);
                // A token kept from before says nothing about the service now.
                if signs_in {
                    state.paused_until = None;
                    state.reported = None;
                }
                Ok(token)
            }
            Err(error) => {
                state.paused_until = Some(Instant::now() + PAUSE);
                state.failed = Some(error);
                // An absence ends by itself. Anything else needs a person, who
                // is told once for each cause.
                if crate::no_token(error) == registry_flow::Error::Denied
                    && state.reported != Some(error)
                {
                    tracing::warn!(
                        token_endpoint = self.settings.token_endpoint.as_str(),
                        cause = %error,
                        "Flow gets no token. Check its client, key and scopes at the sign-in service. The steps wait and go on by themselves."
                    );
                    state.reported = Some(error);
                }
                Err(TokenError::Unavailable)
            }
        }
    }

    fn sign_in(&self) -> Result<PrivateKeyJwt, TokenError> {
        let settings = &self.settings;
        let read = |reference: &SecretReference| {
            self.resolver
                .resolve_reference(reference)
                .map_err(|_private_reference| TokenError::Configuration {
                    reason: "the client identifier or the client key cannot be read",
                })
        };
        let client = read(&settings.client_id_ref)?;
        let client = std::str::from_utf8(client.expose_secret())
            .ok()
            .filter(|id| (1..=512).contains(&id.len()))
            .ok_or(TokenError::Configuration {
                reason: "the client identifier must have 1 to 512 bytes of text",
            })?;
        let key = read(&settings.client_assertion_key_ref)?;
        let key = std::str::from_utf8(key.expose_secret())
            .ok()
            .and_then(|key| PrivateJwk::parse(key).ok())
            .ok_or(TokenError::Configuration {
                reason: "the client key must be a private JSON Web Key",
            })?;
        let mut config = PrivateKeyJwtConfig::new(settings.token_endpoint.to_url(), client, key)
            .with_audience(settings.client_assertion_audience.as_str())
            .with_attempt_timeout(REQUEST_TIMEOUT)
            .with_connect_timeout(CONNECT_TIMEOUT);
        if let Some(resource) = &settings.resource {
            config = config.with_resource(resource);
        }
        if let Some(scopes) = &settings.scopes {
            config = config.with_scopes(scopes);
        }
        PrivateKeyJwt::new(config)
    }
}

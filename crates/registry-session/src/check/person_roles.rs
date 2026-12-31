// SPDX-License-Identifier: Apache-2.0

//! External sign-ins confer only the roles assigned to that sign-in.
//! Native sign-ins prove roles by permission at the configured resource,
//! in the access token signed for this person and sign-in client.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use registry_platform_httputil::{BearerToken, PeerPolicy};
use registry_platform_oidc::{Audience, JwksFetcher, TokenVerifier, TokenVerifierConfig};
use tokio::time::{timeout_at, Instant};

use super::{Checker, Decision, Freshness, Grant, Grants, SessionKey, View};
use crate::issuer::{jwt_claims, ID_TOKEN_ALGORITHMS};

#[derive(Clone)]
pub(crate) struct PersonVerifier {
    jwks: Arc<JwksFetcher>,
    peer: PeerPolicy,
}

impl PersonVerifier {
    pub(crate) fn new(jwks: Arc<JwksFetcher>, peer: PeerPolicy) -> Self {
        Self { jwks, peer }
    }

    async fn scopes(
        &self,
        token: &BearerToken,
        audience: &str,
        client: &str,
        live: &View,
    ) -> Option<Vec<String>> {
        let header = token.authorization_header_value();
        let jwt = header.to_str().ok()?.strip_prefix("Bearer ")?;
        if jsonwebtoken::decode_header(jwt).ok()?.typ.as_deref() != Some("at+jwt") {
            return None;
        }
        let profile = TokenVerifierConfig::access_token_profile(
            &live.issuer,
            vec![audience.to_owned()],
            ID_TOKEN_ALGORITHMS.to_vec(),
            vec!["at+jwt".to_owned()],
        )
        .with_allowed_clients(vec![client.to_owned()])
        .with_max_token_lifetime(Some(Duration::from_secs(330)))
        .with_leeway(Duration::from_secs(30));
        let verified = TokenVerifier::new(profile, self.jwks.clone())
            .verify_with_peer_policy(jwt, self.peer)
            .await
            .ok()?;
        let claims = &verified.claims;
        let exact = match claims.aud.as_ref()? {
            Audience::One(value) => value == audience,
            Audience::Many(values) => matches!(values.as_slice(), [value] if value == audience),
        };
        let raw = jwt_claims(jwt)?;
        if !exact
            || claims.sub.as_deref() != Some(live.subject.as_str())
            || verified.matched_client_id().ok()?? != client
            || ["client_id", "azp"]
                .iter()
                .any(|name| raw.get(*name).is_some_and(|id| id != client))
            || claims
                .extra
                .keys()
                .any(|name| name.starts_with("registry_grant_"))
            || claims
                .extra
                .get("registry_actor_kind")
                .is_some_and(|kind| kind != "human")
        {
            return None;
        }
        Some(verified.scopes)
    }
}

impl<G: Grants> Checker<G> {
    /// Recheck the session after a wait outside the process. A change of
    /// chosen party must not change who this request acts for.
    pub(super) async fn current_person(
        &self,
        key: &SessionKey,
        live: &View,
    ) -> Result<View, Decision> {
        let current = self
            .inner
            .store
            .read(key, false)
            .await
            .map_err(|_session_read_failure| Decision::Unavailable)?
            .ok_or(Decision::Expired)?;
        if current.issuer != live.issuer
            || current.subject != live.subject
            || current.kind != live.kind
            || current.external != live.external
            || current.acting_for != live.acting_for
        {
            return Err(Decision::Refused);
        }
        Ok(current)
    }

    /// One proved role is enough. An inaccessible audience cannot stand
    /// in for a sign-in kind that actually requested its permissions.
    pub(super) async fn admits_page_roles(
        &self,
        function: &super::FunctionConfig,
        key: &SessionKey,
        live: &View,
        deadline: Instant,
    ) -> Result<bool, Decision> {
        let page = function.callers.page.as_ref().ok_or(Decision::Refused)?;
        if page.roles.is_empty() {
            return Ok(true);
        }
        let config = &self.inner.config;
        if let Some(roles) = self.external_roles(live)? {
            return Ok(page.roles.iter().any(|name| roles.contains(name.as_str())));
        }
        let reachable = config.audience_set(&live.kind);
        let mut audiences = BTreeSet::new();
        for role in &page.roles {
            let Some(proof) = config.person_roles.get(role) else {
                // A role assigned only to an external sign-in has no native permission.
                continue;
            };
            let audience = proof.audience.as_str();
            if reachable.contains(&audience) {
                audiences.insert(audience);
            }
        }
        for audience in audiences {
            let roles = self.person_roles(key, live, audience, deadline).await?;
            if page.roles.iter().any(|name| roles.contains(name.as_str())) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // Only the office assigns these roles. Never take them from an external
    // provider's claims, or from the exchange client's product permissions.
    fn external_roles(&self, live: &View) -> Result<Option<BTreeSet<String>>, Decision> {
        let config = &self.inner.config;
        let kind = config.sign_in(&live.kind).ok_or(Decision::Unavailable)?;
        if live.external != kind.identity_provider.is_some()
            || live.issuer != kind.issuer_id(&config.issuer)
        {
            return Err(Decision::Unavailable);
        }
        Ok(live.external.then(|| {
            kind.roles
                .iter()
                .flatten()
                .map(ToString::to_string)
                .collect()
        }))
    }

    pub(super) async fn person_roles(
        &self,
        key: &SessionKey,
        live: &View,
        audience: &str,
        deadline: Instant,
    ) -> Result<BTreeSet<String>, Decision> {
        let config = &self.inner.config;
        if let Some(roles) = self.external_roles(live)? {
            return Ok(roles);
        }
        let kind = config.sign_in(&live.kind).ok_or(Decision::Unavailable)?;
        let bindings: Vec<_> = config
            .person_roles
            .iter()
            .filter(|(_, binding)| binding.audience.as_str() == audience)
            .collect();
        if bindings.is_empty() {
            return Ok(BTreeSet::new());
        }
        let Grant::Held(access) = live.grant(audience) else {
            return Err(Decision::Unavailable);
        };
        let renewed;
        let current = match self.freshen(key, live, audience, &access, deadline).await {
            Freshness::Failed => return Err(Decision::Unavailable),
            Freshness::Current => live,
            Freshness::Reread => {
                renewed = self.current_person(key, live).await?;
                &renewed
            }
        };
        let Grant::Held(access) = current.grant(audience) else {
            return Err(Decision::Unavailable);
        };
        if access.expires_at <= current.now {
            return Err(Decision::Unavailable);
        }
        let verifier = self.inner.people.as_ref().ok_or(Decision::Unavailable)?;
        let scopes = timeout_at(
            deadline,
            verifier.scopes(&access.token, audience, kind.client_id.as_str(), current),
        )
        .await
        .ok()
        .flatten()
        .ok_or(Decision::Unavailable)?;
        let latest = self.current_person(key, current).await?;
        // Never authorize from a token that expired or was replaced during
        // verification, including while the issuer's keys were being read.
        if !matches!(latest.grant(audience), Grant::Held(last) if last.expires_at > latest.now
            && last.token.authorization_header_value() == access.token.authorization_header_value())
        {
            return Err(Decision::Unavailable);
        }
        Ok(bindings
            .into_iter()
            .filter(|(_, role)| scopes.iter().any(|scope| scope == role.scope.as_str()))
            .map(|(name, _)| name.to_string())
            .collect())
    }
}

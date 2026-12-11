//! The authorization boundary of the adopter-facing offer endpoint.
//!
//! This is the resource-server half of the process. It verifies an access token
//! from the configured issuer through `registry-platform-oidc`, on the strict
//! profile Evidence's own authenticator builds: an exact issuer, a closed
//! audience list, a closed algorithm list, a closed access-token `typ` list, a
//! ceiling on token lifetime, and keys resolved only through the configured key
//! set.
//!
//! The client half of the process, which authenticates to the configured token
//! endpoint with this service's own private key, is [`crate::issuer`]. The two
//! never share a code path: nothing here reads the client key, nothing here is
//! derived from the client identity, and the two are configured by separate
//! documents. A deployment whose client key is unusable still authorizes
//! offers, and a deployment whose offer issuer is unreachable still requests
//! credentials.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use registry_platform_authcommon::{
    validate_compact_access_token, DeclaredScope, FailedCheck, RefusalNote,
};
use registry_platform_config::{Admitted, ClientRule, Posture};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{
    grant_claims, refuses_development_assertion, ClaimNames, DeclaredKinds, IssuerEntry,
    IssuerNetworkPolicy, IssuerSet, JwksFetcher, JwksFetcherConfig, OidcError, PeerPolicy,
    TokenVerifier, TokenVerifierConfig,
};

use crate::config::OfferAuthorizationConfig;

/// What a verified offer token established.
///
/// Only what an audit record needs. Nothing derived from it reaches a wallet,
/// and the token itself is never retained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizedOffer {
    /// The client identifier the issuer vouched for, when the token carried
    /// one.
    pub client: Option<String>,
    /// The token subject, when the token carried one.
    pub subject: Option<String>,
}

/// Why an offer was not authorized.
///
/// The two cases are kept apart because they point at different people: a
/// refused token is the caller's to fix, and an unreachable key set is the
/// operator's. Neither carries any part of the token.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthorizationError {
    #[error("the request carried no bearer credential")]
    Missing,
    /// The credential was refused, under the check that refused it.
    #[error("the presented credential was refused")]
    Refused(FailedCheck),
    #[error("the presented credential was refused")]
    Caller(RefusalNote),
    #[error("the presented credential lacks a required scope")]
    Scope(DeclaredScope),
    #[error("a production runtime refuses development-marked credentials")]
    DevelopmentAssertion,
    #[error("the offer key set is unavailable")]
    KeySource,
}

impl AuthorizationError {
    /// The check the request failed.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn failed_check(&self) -> FailedCheck {
        match self {
            Self::Missing => FailedCheck::CredentialMissing,
            Self::Refused(check) => *check,
            Self::Caller(note) => note.check,
            Self::Scope(_) => FailedCheck::Scope,
            Self::DevelopmentAssertion => FailedCheck::TaskGrantClaims,
            Self::KeySource => FailedCheck::KeySourceUnavailable,
        }
    }
}

/// The seam the offer endpoint authorizes through.
#[async_trait]
pub trait OfferAuthorizer: Send + Sync {
    async fn authorize(&self, credential: &str) -> Result<AuthorizedOffer, AuthorizationError>;

    /// What a scope refusal may say about the deployment, when the authorizer
    /// has a scope gate. Both values are configured, never read from a token.
    fn declared_scope(&self) -> Option<DeclaredScope> {
        None
    }
}

/// The configured issuer's access-token verifier.
#[derive(Debug)]
pub struct MintResourceServer {
    posture: Posture,
    verification: Verification,
    claims: ClaimNames,
    /// Scopes every offer token must carry. Checked against the verified
    /// token's scope set after verification, with the same closed refusal a
    /// refused client gets, before any offer is stored or Evidence contacted.
    required_scopes: Vec<String>,
    /// The claim the verifier reads scopes from.
    scope_claim: String,
}

#[derive(Debug)]
enum Verification {
    Configured {
        issuers: Box<IssuerSet>,
        scope_claims: BTreeMap<String, String>,
        client_owners: BTreeMap<String, String>,
    },
    Fixture(Arc<TokenVerifier>),
}

#[derive(Debug, thiserror::Error)]
#[error("config.invalid-value at {pointer}: {message}")]
pub struct OfferConfigurationError {
    pointer: String,
    message: String,
}

impl MintResourceServer {
    #[cfg(test)]
    pub(crate) async fn corpus_actor_kind(
        &self,
        credential: &str,
    ) -> Option<registry_platform_oidc::ActorKind> {
        let Verification::Configured { issuers, .. } = &self.verification else {
            panic!("corpus uses configured issuers");
        };
        issuers
            .verify(credential)
            .await
            .expect("admitted offer")
            .kind
            .kind()
    }

    /// Build the resource server from its own configuration document.
    ///
    /// Nothing about the outbound token-client identity is read here, on
    /// purpose: the offer boundary must be configurable,
    /// and auditable, without reference to who this service is elsewhere.
    pub fn from_config(config: &OfferAuthorizationConfig) -> Result<Self, OfferConfigurationError> {
        let mut entries = Vec::new();
        let mut scope_claims = BTreeMap::new();
        let client_owners: BTreeMap<_, _> = config
            .issuers
            .iter()
            .flat_map(|(id, entry)| {
                let clients = match entry.core.allowed_clients.admitted() {
                    Admitted::Listed(clients) => clients,
                    _ => &[],
                };
                clients
                    .iter()
                    .map(move |client| (client.clone(), id.as_str().to_owned()))
            })
            .collect();
        for (id, issuer) in config.issuers.iter() {
            let id = id.as_str();
            let core = &issuer.core;
            let at = |member, message| OfferConfigurationError {
                pointer: format!("/offers/issuers/{id}/{member}"),
                message,
            };
            let declared = DeclaredKinds::from_core(core)
                .map_err(|error| at("clientActorKinds", error.to_string()))?;
            if let DeclaredKinds::Clients(kinds) = &declared {
                if let Some(client) = kinds
                    .keys()
                    .find(|client| client_owners.get(*client).is_some_and(|owner| owner != id))
                {
                    return Err(at(
                        "clientActorKinds",
                        format!(
                            "clientActorKinds names client `{client}`, which is listed by another issuer entry"
                        ),
                    ));
                }
            }
            let jwks_uri = core.provider.jwks_source.uri().ok_or_else(|| {
                at(
                    "jwksSource",
                    "offer key sources require type uri".to_owned(),
                )
            })?;
            let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
                jwks_uri.to_owned(),
                JwksFetcherConfig::defaults(),
                IssuerNetworkPolicy::new(
                    core.provider.issuer.as_str(),
                    core.provider.allow_insecure_http,
                )
                .map(|policy| policy.declared_jwks_fetch_policy())
                .unwrap_or_else(|_| FetchUrlPolicy::strict()),
            ));
            let algorithms = issuer
                .algorithms
                .iter()
                .map(|algorithm| algorithm.to_jsonwebtoken())
                .collect();
            let profile = TokenVerifierConfig::for_caller_issuer(core, algorithms, None)
                .map_err(|error| at("audience", error.to_string()))?
                .with_max_token_lifetime(Some(Duration::from_secs(
                    issuer.maximum_token_lifetime_seconds.get(),
                )));
            if scope_claims
                .insert(id.to_owned(), profile.scope_claim.clone())
                .is_some()
            {
                return Err(at("issuer", "two issuer entries share an id".to_owned()));
            }
            entries.push(IssuerEntry::new(
                id,
                TokenVerifier::new(profile, fetcher),
                declared,
            ));
        }
        let issuers = IssuerSet::new(entries, config.claims.clone())
            .map_err(|error| OfferConfigurationError {
                pointer: "/offers/issuers".to_owned(),
                message: error.to_string(),
            })?
            .with_peer_policy(PeerPolicy::RefuseDevelopmentPeer);
        Ok(Self {
            posture: Posture::Production,
            verification: Verification::Configured {
                issuers: Box::new(issuers),
                scope_claims,
                client_owners,
            },
            required_scopes: config.required_scopes.items().to_vec(),
            scope_claim: "scope".to_owned(),
            claims: config.claims.clone(),
        })
    }

    /// Build the resource server over an already constructed verifier, for a
    /// deployment that resolved its key source another way. No scope gate is
    /// applied. Defaults to production posture.
    #[must_use]
    pub fn new(verifier: Arc<TokenVerifier>) -> Self {
        Self {
            posture: Posture::Production,
            verification: Verification::Fixture(verifier),
            required_scopes: Vec::new(),
            scope_claim: "scope".to_owned(),
            claims: ClaimNames::default(),
        }
    }

    /// Apply the delivery service's declared posture to offer authorization.
    #[must_use]
    pub fn with_posture(mut self, posture: Posture) -> Self {
        self.posture = posture;
        let peer_policy = match posture {
            Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
            Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
        };
        if let Verification::Configured { issuers, .. } = &mut self.verification {
            let updated = issuers.as_ref().clone().with_peer_policy(peer_policy);
            **issuers = updated;
        }
        self
    }

    /// Apply the issuer's contextual claim names when supplying a verifier
    /// directly. Invalid mappings are refused during authorization.
    #[must_use]
    pub fn with_claim_names(mut self, claims: ClaimNames) -> Self {
        self.claims = claims;
        self
    }

    /// State scopes every offer token must carry, for a deployment that built
    /// its verifier another way but still wants the scope gate.
    #[must_use]
    pub fn with_required_scopes(mut self, required_scopes: Vec<String>) -> Self {
        self.required_scopes = required_scopes;
        self
    }
}

#[async_trait]
impl OfferAuthorizer for MintResourceServer {
    fn declared_scope(&self) -> Option<DeclaredScope> {
        (!self.required_scopes.is_empty()).then(|| {
            DeclaredScope::new(&self.scope_claim)
                .with_required_scope(self.required_scopes.join(" "))
        })
    }

    async fn authorize(&self, credential: &str) -> Result<AuthorizedOffer, AuthorizationError> {
        if credential.is_empty() {
            return Err(AuthorizationError::Missing);
        }
        validate_compact_access_token(credential)
            .map_err(|_| AuthorizationError::Refused(FailedCheck::CredentialMalformed))?;
        let (verified, scope_claim, owner) = match &self.verification {
            Verification::Configured {
                issuers,
                scope_claims,
                client_owners,
            } => {
                let caller = issuers.verify(credential).await.map_err(caller_refusal)?;
                let scope_claim = scope_claims
                    .get(caller.issuer_id.as_ref())
                    .ok_or(AuthorizationError::Refused(FailedCheck::TokenIssuer))?;
                (
                    caller.token,
                    scope_claim.as_str(),
                    Some((caller.issuer_id, client_owners)),
                )
            }
            Verification::Fixture(verifier) => {
                let peer_policy = match self.posture {
                    Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
                    Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
                };
                let verified = verifier
                    .verify_with_peer_policy(credential, peer_policy)
                    .await
                    .map_err(|error| {
                        if matches!(error, OidcError::DevelopmentAssertion) {
                            AuthorizationError::DevelopmentAssertion
                        } else if is_key_source_failure(&error) {
                            AuthorizationError::KeySource
                        } else {
                            AuthorizationError::Refused(error.failed_check())
                        }
                    })?;
                registry_platform_oidc::refuse_delegated_token(&verified)
                    .map_err(|error| AuthorizationError::Refused(error.failed_check()))?;
                (verified, self.scope_claim.as_str(), None)
            }
        };
        {
            if self.posture == Posture::Production
                && refuses_development_assertion(&verified, PeerPolicy::RefuseDevelopmentPeer)
            {
                return Err(AuthorizationError::DevelopmentAssertion);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| AuthorizationError::Refused(FailedCheck::TokenTime))?
                .as_secs();
            if !matches!(grant_claims(&verified.claims, &self.claims, now), Ok(None))
                || !matches!(
                    grant_claims(&verified.claims, &ClaimNames::default(), now),
                    Ok(None)
                )
            {
                // A wallet offer creates a deferred bearer lifecycle whose
                // later redemption cannot recheck the task authority. No
                // complete, partial, malformed, or expired task grant under
                // either configured or reserved claim names may cross it.
                return Err(AuthorizationError::Refused(FailedCheck::TaskGrantClaims));
            }
            // The scope gate runs only on the verified token's scope set:
            // a correctly signed token for this audience whose client
            // holds static attributes but no offer scope grants nothing.
            if !self.required_scopes.is_empty() {
                let present: std::collections::HashSet<&str> =
                    verified.scopes.iter().map(String::as_str).collect();
                if !self
                    .required_scopes
                    .iter()
                    .all(|scope| present.contains(scope.as_str()))
                {
                    return if owner.is_some() {
                        Err(AuthorizationError::Scope(
                            DeclaredScope::new(scope_claim)
                                .with_required_scope(self.required_scopes.join(" ")),
                        ))
                    } else {
                        Err(AuthorizationError::Refused(FailedCheck::Scope))
                    };
                }
            }
            let client = match verified.matched_client_id() {
                Ok(Some(client)) => Some(client.to_owned()),
                Ok(None) => verified
                    .claims
                    .azp
                    .clone()
                    .filter(|client| !client.is_empty())
                    .or_else(|| {
                        verified
                            .claims
                            .client_id
                            .clone()
                            .filter(|client| !client.is_empty())
                    }),
                Err(_) => {
                    tracing::error!(
                        target: "registry_evidence_oid4vci::authorizer",
                        "the token verifier returned a malformed matched client"
                    );
                    return Err(AuthorizationError::Refused(FailedCheck::TokenClient));
                }
            };
            let client = client.filter(|client| {
                owner.as_ref().is_none_or(|(issuer_id, owners)| {
                    owners
                        .get(client)
                        .is_none_or(|owner| owner == issuer_id.as_ref())
                })
            });
            let subject = verified
                .claims
                .sub
                .clone()
                .filter(|subject| !subject.is_empty());
            if client.is_none() && subject.is_none() {
                return Err(AuthorizationError::Refused(FailedCheck::TokenClient));
            }
            let namespace = owner.is_some()
                && matches!(&self.verification, Verification::Configured { scope_claims, .. } if scope_claims.len() > 1);
            let qualify = |value: String| match verified.claims.iss.as_deref() {
                Some(issuer) if namespace => format!("{}:{issuer}{value}", issuer.len()),
                _ => value,
            };
            Ok(AuthorizedOffer {
                client: client.map(qualify),
                subject: subject.map(qualify),
            })
        }
    }
}

/// Whether a verification failure was this deployment's key source rather than
/// the caller's token. Both live outages and configuration-refused key sources
/// classify under `RefusalClass::Unavailable`.
fn is_key_source_failure(error: &OidcError) -> bool {
    error.failed_check().class() == registry_platform_authcommon::RefusalClass::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config::tests::valid_config;

    #[tokio::test]
    async fn an_empty_credential_is_missing_rather_than_refused() {
        let config = valid_config();
        let server = MintResourceServer::from_config(&config.offers).unwrap();
        assert_eq!(server.authorize("").await, Err(AuthorizationError::Missing));
    }

    #[test]
    fn the_declared_scope_is_the_configured_claim_and_scopes() {
        let mut config = valid_config();
        config.offers.required_scopes =
            crate::config::Restriction::Listed(vec!["offers:create".to_owned()]);
        let server = MintResourceServer::from_config(&config.offers).unwrap();
        let declared = server.declared_scope().expect("a scope gate is declared");
        assert_eq!(declared.scope_claim(), "scope");
        assert_eq!(declared.required_scope(), Some("offers:create"));
        assert_eq!(declared.access_profile(), None);

        config.offers.required_scopes = crate::config::Restriction::Unrestricted;
        let server = MintResourceServer::from_config(&config.offers).unwrap();
        assert_eq!(server.declared_scope(), None);
    }

    #[test]
    fn the_resource_server_is_built_from_the_offer_document_alone() {
        // The construction takes the offer boundary and the validation mode.
        // There is no parameter for the outbound token-client identity, so no
        // key or identifier belonging to the client half can reach this one.
        let config = valid_config();
        let _server = MintResourceServer::from_config(&config.offers).unwrap();
    }

    #[test]
    fn plain_http_key_sources_stay_on_loopback_without_the_opt_in() {
        let validate = |issuer: &str, jwks_uri: &str| {
            IssuerNetworkPolicy::new(issuer, false)
                .unwrap()
                .declared_jwks_fetch_policy()
                .validate_dns_pinned_for_immediate_fetch(&reqwest::Url::parse(jwks_uri).unwrap())
        };
        let issuer = "https://mint.example.org";
        validate(issuer, "http://127.0.0.1:8082/.well-known/jwks.json")
            .expect("a declared loopback key set is accepted");
        assert!(matches!(
            validate(issuer, "http://10.20.30.40:8080/.well-known/jwks.json"),
            Err(registry_platform_httputil::FetchUrlError::HttpRequiresLoopback)
        ));
        let issuer = "http://127.0.0.1:8081";
        for port in [8081, 8082] {
            validate(
                issuer,
                &format!("http://127.0.0.1:{port}/.well-known/jwks.json"),
            )
            .expect("a declared loopback key set is accepted");
        }
    }
}

fn caller_refusal(refusal: registry_platform_oidc::CallerRefusal) -> AuthorizationError {
    if matches!(refusal.error, OidcError::DevelopmentAssertion) {
        return AuthorizationError::DevelopmentAssertion;
    }
    if is_key_source_failure(&refusal.error) {
        return AuthorizationError::KeySource;
    }
    let mut note = RefusalNote::new(refusal.failed_check());
    if let Some(remedy) = refusal.remedy {
        note = note.with_remedy(remedy);
    }
    AuthorizationError::Caller(note)
}

#[cfg(test)]
mod offer_key_source_status_tests {
    use super::*;
    use registry_platform_oidc::{OidcEndpoint, OidcError, StaticJwksError};

    #[test]
    fn configuration_errors_map_to_key_source_unavailable() {
        for error in [
            OidcError::StaticKeySet(StaticJwksError::Empty),
            OidcError::ConflictingEndpointConfiguration,
            OidcError::InsecureHttpRequiresOptIn,
            OidcError::EndpointRefused {
                endpoint: OidcEndpoint::Issuer,
                remedy: "review the issuer endpoint",
            },
        ] {
            assert!(
                matches!(
                    caller_refusal(registry_platform_oidc::CallerRefusal {
                        error,
                        remedy: None
                    }),
                    AuthorizationError::KeySource
                ),
                "expected KeySource"
            );
        }
        assert!(matches!(
            caller_refusal(registry_platform_oidc::CallerRefusal {
                error: OidcError::HttpStatus(503),
                remedy: None,
            }),
            AuthorizationError::KeySource
        ));
    }
}

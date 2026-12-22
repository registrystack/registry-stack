//! Bearer-token authentication against the issuer set for each credential role.
//!
//! One [`TokenAuthenticator`] verifies applicant tokens for session creation.
//! Another verifies Evidence service credentials for reading results. Each
//! configured entry defines the exact issuer, one audience, algorithm and
//! media-type policies, token lifetime ceiling, and verification key source.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use registry_platform_authcommon::{
    parse_bearer_token, validate_compact_access_token, DeclaredScope, FailedCheck, RefusalClass,
    RefusalNote,
};
use registry_platform_config::{Admitted, ClientRule, JwksSource, Posture, SecretResolver};
use registry_platform_oidc::{
    parse_static_jwks, refuses_development_assertion, ClaimNames, DeclaredKinds, IssuerEntry,
    IssuerNetworkPolicy, IssuerSet, JwksFetcher, JwksFetcherConfig, OidcDiscoveryConfig, OidcError,
    PeerPolicy, TokenVerifier, TokenVerifierConfig,
};

use crate::{config::TokenIssuerConfig, session::Principal};

/// Why a request was not authenticated.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum AuthError {
    /// The caller's credential was refused, under the check that refused it.
    #[error("the presented credential was refused")]
    Refused(FailedCheck),
    #[error("the presented credential was refused")]
    Caller(RefusalNote),
    #[error("the presented credential lacks a required scope")]
    Scope(DeclaredScope),
    /// A development-marked token arrived at a production verifier.
    #[error("a development-marked token is not accepted in production")]
    DevelopmentAssertion,
    #[error("the issuer key set is unavailable")]
    KeySource,
}

impl AuthError {
    /// The check the request failed.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn failed_check(&self) -> FailedCheck {
        match self {
            Self::Refused(check) => *check,
            Self::Caller(note) => note.check,
            Self::Scope(_) => FailedCheck::Scope,
            Self::DevelopmentAssertion => FailedCheck::TaskGrantClaims,
            Self::KeySource => FailedCheck::KeySourceUnavailable,
        }
    }
}

/// Why an authenticator could not be built at startup.
#[derive(Debug, thiserror::Error)]
pub enum AuthSetupError {
    #[error("{source}")]
    Entry {
        id: String,
        member: &'static str,
        source: Box<AuthSetupError>,
    },
    /// The issuer was refused, with the issuer network policy's text when the
    /// policy refused it. The text names the endpoint and the remedy, never
    /// the address.
    #[error("the issuer or its key source is invalid{}", refusal_suffix(.0))]
    Issuer(Option<String>),
    #[error("{0}")]
    Configuration(String),
    /// Discovery or the key endpoint check failed, with the issuer network
    /// policy's text when the policy refused an endpoint.
    #[error("the issuer key set could not be discovered{}", refusal_suffix(.0))]
    Discovery(Option<String>),
    #[error("the static key set secret could not be read")]
    StaticKeySecret,
    /// The validator's account of the rule the document broke. It names a key
    /// position and a member, never a value.
    #[error("the static key set is not a valid JWKS: {0}")]
    StaticKeySet(String),
}

fn refusal_suffix(refusal: &Option<String>) -> String {
    refusal
        .as_deref()
        .map_or_else(String::new, |text| format!(": {text}"))
}

/// Verifies bearer tokens for one role and extracts the caller.
#[derive(Debug)]
pub struct TokenAuthenticator {
    posture: Posture,
    issuers: IssuerSet,
    required_scope: String,
    scope_claims: BTreeMap<String, String>,
    client_owners: BTreeMap<String, String>,
}

impl TokenAuthenticator {
    /// Build from the role settings, resolving each issuer entry's key source.
    pub async fn build<C: ClientRule>(
        config: &TokenIssuerConfig<C>,
        secrets: &SecretResolver,
        posture: Posture,
    ) -> Result<Self, AuthSetupError> {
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
        for (id, entry) in config.issuers.iter() {
            let id = id.as_str();
            let core = &entry.core;
            let at = |member, source| AuthSetupError::Entry {
                id: id.to_owned(),
                member,
                source: Box::new(source),
            };
            let declared = DeclaredKinds::from_core(core).map_err(|error| {
                at(
                    "clientActorKinds",
                    AuthSetupError::Configuration(error.to_string()),
                )
            })?;
            if let DeclaredKinds::Clients(kinds) = &declared {
                if let Some(client) = kinds
                    .keys()
                    .find(|client| client_owners.get(*client).is_some_and(|owner| owner != id))
                {
                    return Err(at(
                        "clientActorKinds",
                        AuthSetupError::Configuration(format!(
                            "clientActorKinds names client `{client}`, which is listed by another issuer entry"
                        )),
                    ));
                }
            }
            let algorithms = entry
                .algorithms
                .iter()
                .map(|algorithm| algorithm.to_jsonwebtoken())
                .collect();
            let profile = TokenVerifierConfig::for_caller_issuer(core, algorithms, None)
                .map_err(|error| at("audience", AuthSetupError::Configuration(error.to_string())))?
                .with_max_token_lifetime(Some(Duration::from_secs(
                    entry.maximum_token_lifetime_seconds.get(),
                )));
            if scope_claims
                .insert(id.to_owned(), profile.scope_claim.clone())
                .is_some()
            {
                return Err(AuthSetupError::Configuration(format!(
                    "two issuer entries share the id {id}"
                )));
            }
            let fetcher = Self::build_key_source(&core.provider, secrets)
                .await
                .map_err(|error| {
                    let member = match error {
                        AuthSetupError::Issuer(_) => "issuer",
                        AuthSetupError::StaticKeySecret | AuthSetupError::StaticKeySet(_) => {
                            "jwksSource/documentRef"
                        }
                        AuthSetupError::Discovery(_) => "jwksSource",
                        _ => "jwksSource",
                    };
                    at(member, error)
                })?;
            entries.push(IssuerEntry::new(
                id,
                TokenVerifier::new(profile, Arc::new(fetcher)),
                declared,
            ));
        }
        let peer_policy = match posture {
            Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
            Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
        };
        let issuers = IssuerSet::new(entries, ClaimNames::default())
            .map_err(|error| AuthSetupError::Configuration(error.to_string()))?
            .with_peer_policy(peer_policy);
        Ok(Self {
            posture,
            issuers,
            required_scope: config.required_scope.clone(),
            scope_claims,
            client_owners,
        })
    }

    async fn build_key_source(
        provider: &registry_platform_config::OidcIssuerConfig,
        secrets: &SecretResolver,
    ) -> Result<JwksFetcher, AuthSetupError> {
        let issuer = provider.issuer.to_string();
        IssuerNetworkPolicy::new(&issuer, provider.allow_insecure_http)
            .map_err(|error| AuthSetupError::Issuer(error.policy_refusal()))?;
        let fetcher = match &provider.jwks_source {
            source @ (JwksSource::Uri { .. } | JwksSource::Discovery {}) => {
                // A declared key endpoint is checked against the issuer network
                // policy now, as a discovered one is.
                let discovery = OidcDiscoveryConfig {
                    issuer: issuer.clone(),
                    jwks_uri_override: source.uri().map(ToOwned::to_owned),
                    discovery_timeout: Duration::from_secs(5),
                    max_doc_bytes: 1024 * 1024,
                };
                let (document, policy) = registry_platform_oidc::fetch_discovery_for_issuer(
                    &discovery,
                    provider.allow_insecure_http,
                )
                .await
                .map_err(|error| AuthSetupError::Discovery(error.policy_refusal()))?;
                JwksFetcher::new_with_fetch_url_policy(
                    document.jwks_uri,
                    JwksFetcherConfig::defaults(),
                    policy,
                )
            }
            JwksSource::Static { document_ref } | JwksSource::TestIssuer { document_ref } => {
                let document = secrets
                    .resolve_public_document(document_ref)
                    .map_err(|_| AuthSetupError::StaticKeySecret)?;
                let jwks = parse_static_jwks(document.expose_secret())
                    .map_err(|error| AuthSetupError::StaticKeySet(error.to_string()))?;
                JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults())
            }
        };
        Ok(fetcher)
    }

    pub(crate) fn has_multiple_issuers(&self) -> bool {
        self.scope_claims.len() > 1
    }

    /// Authenticate the value of an `Authorization` header.
    pub async fn authenticate(&self, authorization: Option<&str>) -> Result<Principal, AuthError> {
        let header = authorization.ok_or(AuthError::Refused(FailedCheck::CredentialMissing))?;
        let token =
            parse_bearer_token(header).map_err(|error| AuthError::Refused(error.failed_check()))?;
        validate_compact_access_token(token)
            .map_err(|_| AuthError::Refused(FailedCheck::CredentialMalformed))?;
        let caller = self.issuers.verify(token).await.map_err(caller_refusal)?;
        let scope_claim = self
            .scope_claims
            .get(caller.issuer_id.as_ref())
            .ok_or(AuthError::Refused(FailedCheck::TokenIssuer))?;
        let verified = caller.token;
        if self.posture == Posture::Production
            && refuses_development_assertion(&verified, PeerPolicy::RefuseDevelopmentPeer)
        {
            return Err(AuthError::DevelopmentAssertion);
        }
        // The scope gate runs on the verified token's scope set: a correctly
        // signed token for this audience without the scope grants nothing.
        if !verified
            .scopes
            .iter()
            .any(|scope| scope == &self.required_scope)
        {
            return Err(AuthError::Scope(
                DeclaredScope::new(scope_claim).with_required_scope(&self.required_scope),
            ));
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
            Err(_) => return Err(AuthError::Refused(FailedCheck::TokenClient)),
        }
        .filter(|client| {
            self.client_owners
                .get(client)
                .is_none_or(|owner| owner == caller.issuer_id.as_ref())
        });
        let subject = verified.claims.sub.clone().filter(|sub| !sub.is_empty());
        if client.is_none() && subject.is_none() {
            return Err(AuthError::Refused(FailedCheck::TokenClient));
        }
        Ok(Principal {
            issuer: verified
                .claims
                .iss
                .ok_or(AuthError::Refused(FailedCheck::TokenIssuer))?,
            subject,
            client,
        })
    }
}

fn caller_refusal(refusal: registry_platform_oidc::CallerRefusal) -> AuthError {
    if matches!(refusal.error, OidcError::DevelopmentAssertion) {
        return AuthError::DevelopmentAssertion;
    }
    if refusal.failed_check().class() == RefusalClass::Unavailable {
        return AuthError::KeySource;
    }
    let mut note = RefusalNote::new(refusal.failed_check());
    if let Some(remedy) = refusal.remedy {
        note = note.with_remedy(remedy);
    }
    AuthError::Caller(note)
}

#[cfg(test)]
mod verifier_key_source_status_tests {
    use super::*;
    use registry_platform_oidc::{OidcEndpoint, StaticJwksError};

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
                    AuthError::KeySource
                ),
                "expected KeySource"
            );
        }
        assert!(matches!(
            caller_refusal(registry_platform_oidc::CallerRefusal {
                error: OidcError::HttpStatus(503),
                remedy: None,
            }),
            AuthError::KeySource
        ));
    }

    #[tokio::test]
    async fn a_delegated_token_is_refused() {
        // This service has no assertionIssuers setting, so an exchanged token
        // that names its assertion authority is refused beside the others.
        use registry_platform_testing::{access_token_test_key, sign_compact_jwt_with_key};
        use serde_json::json;

        let alg = registry_platform_oidc::AccessTokenAlgorithm::ES256.to_jsonwebtoken();
        let key = access_token_test_key(alg);
        let jwks = serde_json::from_value(json!({"keys": [key.public()]})).unwrap();
        let keys = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
        let issuer = "https://issuer.example.test";
        let audience = "urn:example:oid4vp";
        let profile = TokenVerifierConfig::access_token_profile(
            issuer.to_owned(),
            vec![audience.to_owned()],
            vec![alg],
            vec!["at+jwt".to_owned()],
        )
        .with_allowed_clients(vec!["portal".to_owned()]);
        let issuers = IssuerSet::new(
            vec![IssuerEntry::new(
                "primary",
                TokenVerifier::new(profile, keys),
                DeclaredKinds::None,
            )],
            ClaimNames::default(),
        )
        .unwrap()
        .with_peer_policy(PeerPolicy::RefuseDevelopmentPeer);
        let auth = TokenAuthenticator {
            posture: Posture::Production,
            issuers,
            required_scope: "oid4vp:session".to_owned(),
            scope_claims: BTreeMap::from([("primary".to_owned(), "scope".to_owned())]),
            client_owners: BTreeMap::from([("portal".to_owned(), "primary".to_owned())]),
        };

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let sign = |extra: serde_json::Value| {
            let mut claims = json!({
                "iss": issuer,
                "aud": audience,
                "sub": "user-1",
                "client_id": "portal",
                "scope": "oid4vp:session",
                "iat": now,
                "exp": now + 300,
            });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let kid = key.kid.as_deref().unwrap();
            format!(
                "Bearer {}",
                sign_compact_jwt_with_key(&key, "at+jwt", kid, claims)
            )
        };

        auth.authenticate(Some(&sign(json!({}))))
            .await
            .expect("a direct token is admitted");

        for (claim, value, expected) in [
            (
                "act",
                json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "may_act",
                json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "cnf",
                json!({"jkt": "thumbprint"}),
                FailedCheck::SenderConstraint,
            ),
            (
                registry_platform_oidc::ASSERTION_ISSUER_CLAIM,
                json!("https://people.example.test"),
                FailedCheck::TokenAssertionIssuer,
            ),
        ] {
            let error = auth
                .authenticate(Some(&sign(json!({ claim: value }))))
                .await
                .unwrap_err();
            assert_eq!(error.failed_check(), expected, "{claim}");
        }
    }
}

#[cfg(test)]
mod token_characterisation;

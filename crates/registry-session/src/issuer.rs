// SPDX-License-Identifier: Apache-2.0

//! The real issuer: one confidential client per kind of sign-in, redeeming
//! codes, renewing and revoking over HTTP, and verifying ID tokens against the
//! issuer's published keys.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::Algorithm;
use registry_platform_config::SecretResolver;
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::client::{
    scope_claim_tokens, ClientSecretClient, ClientSecretConfig, IssuedTokenParts, OAuthErrorCode,
    PrivateKeyJwt, PrivateKeyJwtConfig, TokenError,
};
use registry_platform_httputil::{BearerToken, PeerPolicy};
use registry_platform_oidc::{
    refuses_development_assertion, refuses_development_claim, IssuerNetworkPolicy, JwksFetcher,
    JwksFetcherConfig, OidcError, TokenVerifier, TokenVerifierConfig, POSTURE_CLAIM,
};
use serde_json::{Map, Value};
use url::Url;
use zeroize::Zeroizing;

use crate::config::{describe_secret_failure, RuntimeConfig};
use crate::grants::{
    ExternalIdentity, GrantError, Grants, Redeemed, Redeemer, Redemption, RefreshToken, Renewed,
};
use crate::revoker::EndedSessions;
use crate::runtime::RuntimeError;

pub(crate) use registry_platform_httputil::client::unverified_jwt_claims as jwt_claims;

/// Clock skew tolerated on an ID token's time claims.
const ID_TOKEN_LEEWAY: Duration = Duration::from_secs(60);
/// The asymmetric algorithms an ID token may be signed with.
pub(crate) const ID_TOKEN_ALGORITHMS: [Algorithm; 5] = [
    Algorithm::EdDSA,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::RS256,
    Algorithm::PS256,
];

enum CodeClient {
    Secret(Box<ClientSecretClient>),
    Signed(Box<PrivateKeyJwt>),
}

struct KindClient {
    client: CodeClient,
    verifier: TokenVerifier,
    exchanges: HashMap<String, PrivateKeyJwt>,
}

/// The token side of every kind of sign-in.
pub struct HttpIssuer {
    /// The issuer whose tokens the products accept (`issuer.id`).
    id: String,
    kinds: HashMap<String, KindClient>,
    peer_policy: PeerPolicy,
    /// Source reads require access tokens for a single, exact audience.
    source_audiences: HashSet<String>,
    pub(crate) machine: Option<crate::check::machine_door::MachineVerifier>,
    pub(crate) people: crate::check::PersonVerifier,
    /// Where refresh tokens the service will not keep go, so no refusal waits
    /// on the issuer to revoke them.
    ended: Option<EndedSessions>,
}

pub(crate) fn load_signing_key(
    secrets: &SecretResolver,
    field: &str,
    reference: &str,
) -> Result<PrivateJwk, RuntimeError> {
    let secret = secrets
        .resolve(reference)
        .map_err(|error| RuntimeError::Secret(describe_secret_failure(field, reference, &error)))?;
    std::str::from_utf8(secret.expose_secret())
        .ok()
        .and_then(|text| PrivateJwk::parse(text).ok())
        .ok_or_else(|| RuntimeError::Secret(format!("{field} must hold a private signing JWK")))
}

pub(crate) fn dedicated_key(
    secrets: &SecretResolver,
    field: &str,
    reference: &str,
    owners: &mut HashMap<String, String>,
) -> Result<PrivateJwk, RuntimeError> {
    let key = load_signing_key(secrets, field, reference)?;
    let thumbprint = key
        .public()
        .jkt()
        .map_err(|_| RuntimeError::Secret(format!("{field} has no usable key thumbprint")))?;
    if let Some(owner) = owners.insert(thumbprint, field.to_owned()) {
        return Err(RuntimeError::Secret(format!(
            "{field} holds the same key as {owner}"
        )));
    }
    Ok(key)
}

impl HttpIssuer {
    /// Build one client per kind from the runtime file and the resolved client
    /// secrets. Return the signed clients' key owners for the service identity
    /// check. No network call is made.
    pub(crate) fn new(
        config: &RuntimeConfig,
        secrets: &SecretResolver,
        peer_policy: PeerPolicy,
    ) -> Result<(Self, HashMap<String, String>), RuntimeError> {
        let issuer = config.issuer.id.as_str();
        let network = IssuerNetworkPolicy::new(issuer, false)
            .map_err(|error| RuntimeError::Issuer(error.to_string()))?;
        let policy = network.declared_jwks_fetch_policy();
        let jwks = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            config.issuer.jwks.as_str().to_owned(),
            JwksFetcherConfig::defaults(),
            policy.clone(),
        ));
        let mut kinds = HashMap::new();
        let mut key_owners = HashMap::new();
        let timeout = Duration::from_millis(config.issuer.timeout_milliseconds.get());
        for sign_in in &config.sign_ins {
            let kind = sign_in.id.as_str();
            let client_id = sign_in.client_id.as_str();
            let provider_issuer = sign_in.issuer_id(&config.issuer);
            let external = sign_in.identity_provider.as_ref();
            let (token, code_policy, verifier_jwks) = if let Some(provider) = external {
                let provider_policy = IssuerNetworkPolicy::new(provider_issuer, false)
                    .map_err(|error| RuntimeError::Issuer(error.to_string()))?
                    .declared_jwks_fetch_policy();
                let provider_jwks = Arc::new(JwksFetcher::new_with_fetch_url_policy(
                    provider.jwks.as_str().to_owned(),
                    JwksFetcherConfig::defaults(),
                    provider_policy.clone(),
                ));
                (provider.token.to_url(), provider_policy, provider_jwks)
            } else {
                (config.issuer.token.to_url(), policy.clone(), jwks.clone())
            };
            let client = match (&sign_in.client_secret_ref, &sign_in.client_signing_key_ref) {
                (Some(reference), None) => {
                    let reference = reference.as_str();
                    let secret = secrets.resolve(reference).map_err(|error| {
                        RuntimeError::Secret(describe_secret_failure(
                            "signIns.clientSecretRef",
                            reference,
                            &error,
                        ))
                    })?;
                    let secret = std::str::from_utf8(secret.expose_secret())
                        .map(|text| Zeroizing::new(text.trim_end_matches(['\n', '\r']).to_owned()))
                        .map_err(|_| RuntimeError::ClientSecret)?;
                    let client_config = ClientSecretConfig::new(token, client_id, secret)
                        .and_then(|client_config| {
                            if external.is_some() {
                                Ok(client_config)
                            } else {
                                client_config
                                    .with_revocation_endpoint(config.issuer.revocation.to_url())
                            }
                        })
                        .map_err(|error| RuntimeError::Issuer(error.to_string()))?
                        .with_request_timeout(timeout)
                        .with_fetch_url_policy(code_policy.clone());
                    CodeClient::Secret(Box::new(
                        ClientSecretClient::new(client_config)
                            .map_err(|error| RuntimeError::Issuer(error.to_string()))?,
                    ))
                }
                (None, Some(reference)) => {
                    let field = format!("signIns.{kind}.clientSigningKeyRef");
                    let key = dedicated_key(secrets, &field, reference.as_str(), &mut key_owners)?;
                    let client_config = PrivateKeyJwtConfig::new(token, client_id, key)
                        .with_audience(provider_issuer)
                        .with_attempt_timeout(timeout)
                        .with_fetch_url_policy(code_policy.clone());
                    CodeClient::Signed(Box::new(
                        PrivateKeyJwt::new(client_config)
                            .map_err(|error| RuntimeError::Issuer(format!("{field}: {error}")))?,
                    ))
                }
                _ => {
                    return Err(RuntimeError::Issuer(format!(
                        "signIns.{kind} requires exactly one client credential"
                    )))
                }
            };
            let verifier = TokenVerifier::new(
                TokenVerifierConfig::access_token_profile(
                    provider_issuer,
                    vec![client_id.to_owned()],
                    ID_TOKEN_ALGORITHMS.to_vec(),
                    Vec::new(),
                )
                .with_allowed_clients(vec![client_id.to_owned()])
                .with_leeway(ID_TOKEN_LEEWAY),
                verifier_jwks,
            );
            let mut exchanges = HashMap::new();
            if let Some(product) = &sign_in.product_tokens {
                let field = format!("signIns.{kind}.productTokens.signingKeyRef");
                let key = dedicated_key(
                    secrets,
                    &field,
                    product.signing_key_ref.as_str(),
                    &mut key_owners,
                )?;
                for audience in config.audience_set(kind) {
                    let mut client_config = PrivateKeyJwtConfig::new(
                        config.issuer.token.to_url(),
                        product.client_id.as_str(),
                        key.clone(),
                    )
                    .with_audience(issuer)
                    .with_attempt_timeout(timeout)
                    .with_fetch_url_policy(policy.clone())
                    .with_resource(audience);
                    let scopes = product.scopes.for_audience(audience).ok_or_else(|| {
                        RuntimeError::Issuer(format!(
                            "signIns.{kind}.productTokens.scopes does not cover an admitted audience"
                        ))
                    })?;
                    if !scopes.is_empty() {
                        client_config =
                            client_config.with_scopes(scopes.iter().map(|scope| scope.as_str()));
                    }
                    let exchange = PrivateKeyJwt::new(client_config)
                        .map_err(|error| RuntimeError::Issuer(format!("{field}: {error}")))?;
                    exchanges.insert(audience.to_owned(), exchange);
                }
            }
            kinds.insert(
                kind.to_owned(),
                KindClient {
                    client,
                    verifier,
                    exchanges,
                },
            );
        }
        let issuer = Self {
            id: issuer.to_owned(),
            kinds,
            peer_policy,
            people: crate::check::PersonVerifier::new(jwks.clone(), peer_policy),
            machine: crate::check::machine_door::MachineVerifier::new(config, jwks, peer_policy),
            source_audiences: config
                .source_reads()
                .and_then(|(_, reads)| config.audience_of(&reads.source_audience))
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ended: None,
        };
        Ok((issuer, key_owners))
    }

    /// Hand the refresh tokens of refused responses to `ended`.
    #[must_use]
    pub fn with_ended_sessions(mut self, ended: EndedSessions) -> Self {
        self.ended = Some(ended);
        self
    }

    /// Queue a refresh token the service will not keep for revocation. Never
    /// waits on the issuer.
    fn discard(&self, kind: &str, token: Option<RefreshToken>) {
        let Some(token) = token else {
            return;
        };
        match &self.ended {
            Some(ended) => {
                ended.revoke(kind, vec![token]);
            }
            None => tracing::error!("a refused token response has no revocation queue"),
        }
    }
}

fn redeem_failure(error: &TokenError) -> GrantError {
    match error {
        TokenError::Transport { .. } | TokenError::Unavailable => GrantError::Unavailable,
        TokenError::Protocol { status } if *status >= 500 => GrantError::Unavailable,
        _ => GrantError::Refused,
    }
}

fn oauth_error_code(error: &TokenError) -> &str {
    match error {
        TokenError::Refused { code } => code.as_str(),
        _ => error.kind(),
    }
}

fn exchange_deadline(
    lifetime: Option<i64>,
    deadline: Option<Instant>,
    issued_at: Instant,
) -> Option<Instant> {
    let seconds = lifetime.filter(|seconds| (1..=3600).contains(seconds))?;
    let deadline = deadline.filter(|deadline| *deadline > issued_at)?;
    // Bound the grant on the Store clock used for session expiry. The HTTP
    // client takes its own clock reading after Session records issuance.
    let issuance_deadline = issued_at.checked_add(Duration::from_secs(seconds.unsigned_abs()))?;
    Some(deadline.min(issuance_deadline))
}

fn same_scope_set<S: AsRef<str>>(stated: &[S], requested: &[String]) -> bool {
    stated
        .iter()
        .all(|scope| requested.iter().any(|allowed| allowed == scope.as_ref()))
        && requested
            .iter()
            .all(|scope| stated.iter().any(|given| given.as_ref() == scope))
}

fn exchange_scope_claim_accepted(claim: Option<&Value>, requested: &[String]) -> bool {
    let Some(claim) = claim else {
        return true;
    };
    scope_claim_tokens(claim).is_some_and(|tokens| same_scope_set(&tokens, requested))
}

/// The requested scope names the exchange left out and the names it added,
/// from the first of the response `scope` parameter and the token's `scope`
/// and `scp` claims that differs from the request. A non-empty request
/// answered with no scope anywhere misses every requested scope. A malformed
/// claim is left to `exchange_token_accepted`, which refuses it.
fn exchange_scope_mismatch(
    granted: Option<&[String]>,
    claims: &Value,
    requested: &[String],
) -> Option<(Vec<String>, Vec<String>)> {
    let claimed: Vec<Vec<&str>> = ["scope", "scp"]
        .into_iter()
        .filter_map(|name| claims.get(name))
        .filter_map(scope_claim_tokens)
        .collect();
    let stated_nowhere =
        granted.is_none() && claims.get("scope").is_none() && claims.get("scp").is_none();
    if stated_nowhere {
        return (!requested.is_empty()).then(|| (requested.to_vec(), Vec::new()));
    }
    let statements = granted
        .map(|scopes| scopes.iter().map(String::as_str).collect::<Vec<_>>())
        .into_iter()
        .chain(claimed);
    statements
        .filter(|stated| !same_scope_set(stated, requested))
        .map(|stated| {
            let missing = requested
                .iter()
                .filter(|scope| !stated.contains(&scope.as_str()))
                .cloned()
                .collect();
            let extra = stated
                .iter()
                .filter(|scope| !requested.iter().any(|wanted| wanted == *scope))
                .map(|scope| (*scope).to_owned())
                .collect();
            (missing, extra)
        })
        .next()
}

fn exchange_token_accepted(
    token: &BearerToken,
    issuer: &str,
    resource: &str,
    subject: &str,
    requested_scopes: &[String],
    peer: PeerPolicy,
    require_single_audience: bool,
) -> bool {
    use registry_platform_crypto::jws::{parse_compact_jws, JwsLimits};

    let header = token.authorization_header_value();
    let Some(text) = header
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    let Ok(jws) = parse_compact_jws(text, &JwsLimits::default()) else {
        return false;
    };
    // The resource server verifies the access token's signature. Check its
    // form and locally required claims before holding or releasing it.
    if !jws
        .header()
        .get("alg")
        .and_then(Value::as_str)
        .is_some_and(|algorithm| !algorithm.is_empty() && algorithm != "none")
    {
        return false;
    }
    jwt_claims(text).is_some_and(|claims| {
        access_claims_check(&claims, resource, peer, require_single_audience)
            == AccessTokenCheck::Matches
            && claims.get("iss").and_then(Value::as_str) == Some(issuer)
            && claims.get("sub").and_then(Value::as_str) == Some(subject)
            && exchange_scope_claim_accepted(claims.get("scope"), requested_scopes)
            && exchange_scope_claim_accepted(claims.get("scp"), requested_scopes)
    })
}

/// Why an ID token was refused, in fixed text: the error's own text can carry
/// what the token claimed, which the log never repeats.
fn refusal_reason(error: &OidcError) -> &'static str {
    match error {
        OidcError::IssuerMismatch { .. } => "the issuer does not match",
        OidcError::AudienceMismatch => "the audience does not match",
        OidcError::ClientNotAllowed => "the authorized party is not the client",
        OidcError::TokenExpired => "the token is expired",
        OidcError::TokenNotYetValid => "the token is not yet valid",
        OidcError::InvalidTimeClaims => "the time claims are missing or out of range",
        OidcError::SignatureInvalid => "the signature is invalid",
        OidcError::AlgorithmNotAllowed => "the algorithm is not allowed",
        OidcError::TokenTypeNotAllowed => "the token type is not allowed",
        OidcError::MissingKid | OidcError::KidTooLong | OidcError::UnknownKid => {
            "the signing key cannot be identified"
        }
        OidcError::MalformedToken | OidcError::InvalidToken => "the token is malformed",
        _ => "the token failed verification",
    }
}

/// Whether the token endpoint's access token is acceptable for the hop.
#[derive(Debug, Eq, PartialEq)]
enum AccessTokenCheck {
    Matches,
    Mismatch,
    DevelopmentRefused,
    /// The token is not a JWT with a readable `aud`: only the issuer can say
    /// whom it is for.
    Unreadable,
}

fn access_token_check(
    token: &BearerToken,
    resource: &str,
    peer: PeerPolicy,
    require_single_audience: bool,
) -> AccessTokenCheck {
    let header = token.authorization_header_value();
    let Some(claims) = header
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(jwt_claims)
    else {
        return AccessTokenCheck::Unreadable;
    };
    access_claims_check(&claims, resource, peer, require_single_audience)
}

fn access_claims_check(
    claims: &Value,
    resource: &str,
    peer: PeerPolicy,
    require_single_audience: bool,
) -> AccessTokenCheck {
    if refuses_development_claim(claims.get(POSTURE_CLAIM), peer) {
        return AccessTokenCheck::DevelopmentRefused;
    }
    match claims.get("aud") {
        Some(Value::String(audience)) if audience == resource => AccessTokenCheck::Matches,
        Some(Value::Array(audiences))
            if (!require_single_audience || audiences.len() == 1)
                && audiences
                    .iter()
                    .any(|audience| audience.as_str() == Some(resource)) =>
        {
            AccessTokenCheck::Matches
        }
        Some(Value::String(_) | Value::Array(_)) => AccessTokenCheck::Mismatch,
        _ => AccessTokenCheck::Unreadable,
    }
}

/// Whether the access token an issuer returned may be kept for `resource`.
/// A token whose audience cannot be read is refused like a mismatch.
pub(crate) fn access_token_accepted(
    token: &BearerToken,
    resource: &str,
    peer: PeerPolicy,
    require_single_audience: bool,
) -> bool {
    match access_token_check(token, resource, peer, require_single_audience) {
        AccessTokenCheck::Matches => true,
        AccessTokenCheck::Mismatch => {
            tracing::warn!("the issuer returned an access token with an unexpected audience");
            false
        }
        AccessTokenCheck::Unreadable => {
            tracing::warn!("an access token's audience could not be read, so it is refused");
            false
        }
        AccessTokenCheck::DevelopmentRefused => {
            tracing::warn!("the access token carries a development posture mark");
            false
        }
    }
}

/// Whether the access token an issuer returned names exactly `subject`, the
/// person the session is for. Only a readable JWT reaches this check, so a
/// missing or non-text `sub` is a refusal, as is an empty `subject`.
fn access_token_subject_accepted(token: &BearerToken, subject: &str) -> bool {
    let header = token.authorization_header_value();
    let named = header
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(jwt_claims)
        .is_some_and(|claims| claims.get("sub").and_then(Value::as_str) == Some(subject));
    if !named || subject.is_empty() {
        tracing::warn!("the issuer returned an access token for another subject");
        return false;
    }
    true
}

/// Whether the ID token a renewal returned, if any, names exactly `subject`.
/// A renewal does not need one, but one that names anybody else, or cannot be
/// read, says the grant is not the session's person.
fn renewed_id_token_accepted(id_token: Option<&str>, subject: &str) -> bool {
    let Some(id_token) = id_token else {
        return true;
    };
    let named = jwt_claims(id_token)
        .is_some_and(|claims| claims.get("sub").and_then(Value::as_str) == Some(subject));
    if !named || subject.is_empty() {
        tracing::warn!("the issuer returned a renewed ID token for another subject");
        return false;
    }
    true
}

fn verification_failure(error: &OidcError) -> GrantError {
    match error {
        OidcError::Transport(_)
        | OidcError::BoundedRead(_)
        | OidcError::FetchUrl(_)
        | OidcError::HttpStatus(_)
        | OidcError::Parse => GrantError::Unavailable,
        _ => GrantError::Refused,
    }
}

impl Redeemer for HttpIssuer {
    async fn redeem_identity(
        &self,
        redemption: &Redemption<'_>,
    ) -> Result<ExternalIdentity, GrantError> {
        let kind = self.kinds.get(redemption.kind).ok_or(GrantError::Refused)?;
        if kind.exchanges.is_empty() && !redemption.resource.is_empty() {
            return Err(GrantError::Refused);
        }
        let redirect = Url::parse(redemption.redirect_uri).map_err(|_| GrantError::Refused)?;
        let token = match &kind.client {
            CodeClient::Secret(client) => client
                .redeem_identity_code(redemption.code, &redirect, redemption.verifier)
                .await,
            CodeClient::Signed(client) => client
                .redeem_identity_code(redemption.code, &redirect, redemption.verifier)
                .await,
        }
        .map_err(|error| {
            let code = oauth_error_code(&error);
            match &kind.client {
                CodeClient::Secret(_) => tracing::warn!(
                    sign_in_kind = redemption.kind, error_code = code,
                    "the identity provider code redemption failed"
                ),
                CodeClient::Signed(_) => tracing::warn!(
                    sign_in_kind = redemption.kind, error_code = code,
                    "the signed token request failed. Check the registered public key, the issuer identifier and the host clock"
                ),
            }
            redeem_failure(&error)
        })?;
        let verified = kind
            .verifier
            .verify_related_token(&token)
            .await
            .map_err(|error| {
                tracing::warn!(
                    sign_in_kind = redemption.kind,
                    reason = refusal_reason(&error),
                    "the ID token was refused"
                );
                verification_failure(&error)
            })?;
        let nonce = verified.claims.extra.get("nonce").and_then(Value::as_str);
        if refuses_development_assertion(&verified, self.peer_policy)
            || !nonce.is_some_and(|nonce| crate::store::tokens_match(nonce, redemption.nonce))
        {
            tracing::warn!(
                sign_in_kind = redemption.kind,
                "the ID token posture or nonce was refused"
            );
            return Err(GrantError::Refused);
        }
        let claims = match serde_json::to_value(&verified.claims) {
            Ok(Value::Object(claims)) => claims,
            _ => Map::new(),
        };
        let subject = verified
            .claims
            .sub
            .filter(|subject| !subject.is_empty())
            .ok_or(GrantError::Refused)?;
        Ok(ExternalIdentity {
            id_token: token,
            subject,
            claims,
        })
    }

    async fn exchange_identity(
        &self,
        kind: &str,
        resource: &str,
        identity: &ExternalIdentity,
        issued_at: Instant,
    ) -> Result<(BearerToken, Instant), GrantError> {
        let exchange = self
            .kinds
            .get(kind)
            .and_then(|kind| kind.exchanges.get(resource))
            .ok_or(GrantError::Refused)?;
        let issued = exchange
            .exchange_id_token(&identity.id_token)
            .await
            .map_err(|error| {
                tracing::warn!(
                    sign_in_kind = kind,
                    audience = resource,
                    error_code = oauth_error_code(&error),
                    "the product token exchange failed"
                );
                redeem_failure(&error)
            })?;
        let Some(deadline) = exchange_deadline(issued.expires_in, issued.expires_at, issued_at)
        else {
            tracing::warn!(
                sign_in_kind = kind, audience = resource, expires_in = ?issued.expires_in,
                "the product token lifetime is missing, expired or outside 1 to 3600 seconds"
            );
            return Err(GrantError::Refused);
        };
        let (_, requested_scopes) = exchange.configured_resource_and_scopes();
        let header = issued.access_token.authorization_header_value();
        // An unreadable token is refused by `exchange_token_accepted` below.
        let mismatch = header
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "))
            .and_then(jwt_claims)
            .and_then(|claims| {
                exchange_scope_mismatch(issued.granted_scopes.as_deref(), &claims, requested_scopes)
            });
        if let Some((missing, extra)) = mismatch {
            // Scope names are configuration, not personal data. The token is
            // never logged.
            tracing::warn!(
                sign_in_kind = kind,
                audience = resource,
                ?missing,
                ?extra,
                "the product token exchange returned scopes that differ from the request"
            );
            return Err(GrantError::Refused);
        }
        if !exchange_token_accepted(
            &issued.access_token,
            &self.id,
            resource,
            &identity.subject,
            requested_scopes,
            self.peer_policy,
            self.source_audiences.contains(resource),
        ) {
            tracing::warn!(
                sign_in_kind = kind,
                audience = resource,
                "the exchanged product token was refused"
            );
            return Err(GrantError::Refused);
        }
        Ok((issued.access_token, deadline))
    }

    async fn redeem(&self, redemption: &Redemption<'_>) -> Result<Redeemed, GrantError> {
        let kind = self.kinds.get(redemption.kind).ok_or(GrantError::Refused)?;
        if !kind.exchanges.is_empty() {
            return Err(GrantError::Refused);
        }
        let redirect_uri = Url::parse(redemption.redirect_uri).map_err(|_| GrantError::Refused)?;
        let parts = match &kind.client {
            CodeClient::Secret(client) => client
                .redeem_authorization_code(
                    redemption.code,
                    &redirect_uri,
                    redemption.verifier,
                    Some(redemption.resource),
                )
                .await
                .map_err(|error| {
                    tracing::warn!(kind = error.kind(), "the token request failed");
                    redeem_failure(&error)
                })?
                .into_parts(),
            CodeClient::Signed(client) => {
                let issued = client
                    .redeem_authorization_code(redemption.code, &redirect_uri, redemption.verifier)
                    .await
                    .map_err(|error| {
                        match error {
                            TokenError::Refused { code } => tracing::warn!(
                                sign_in_kind = redemption.kind,
                                error_code = code.as_str(),
                                "the signed token request was refused. Check the registered public key, the issuer identifier and the host clock"
                            ),
                            _ => tracing::warn!(
                                sign_in_kind = redemption.kind,
                                error_code = error.kind(),
                                "the signed token request failed"
                            ),
                        }
                        redeem_failure(&error)
                    })?;
                let expires_at = issued.expires_at();
                let id_token = issued
                    .id_token()
                    .map(|token| Zeroizing::new(token.to_owned()));
                IssuedTokenParts {
                    access_token: issued.into_access_token(),
                    expires_at,
                    lifetime_stated: expires_at.is_some(),
                    id_token,
                    refresh_token: None,
                }
            }
        };
        // A session never outlives its access token, so a token without a
        // stated lifetime opens none.
        let (Some(expires_at), Some(id_token)) = (parts.expires_at, parts.id_token.as_ref()) else {
            tracing::warn!("the token response lacked a lifetime or an ID token");
            self.discard(redemption.kind, parts.refresh_token.clone());
            return Err(GrantError::Refused);
        };
        let verified = match kind.verifier.verify_related_token(id_token).await {
            Ok(verified) => verified,
            Err(error) => {
                tracing::warn!(reason = refusal_reason(&error), "the ID token was refused");
                self.discard(redemption.kind, parts.refresh_token.clone());
                return Err(verification_failure(&error));
            }
        };
        if refuses_development_assertion(&verified, self.peer_policy) {
            tracing::warn!("the ID token carries a development posture mark");
            self.discard(redemption.kind, parts.refresh_token);
            return Err(GrantError::Refused);
        }
        let nonce = verified
            .claims
            .extra
            .get("nonce")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !crate::store::tokens_match(nonce, redemption.nonce) {
            tracing::warn!("the ID token carried the wrong nonce");
            self.discard(redemption.kind, parts.refresh_token.clone());
            return Err(GrantError::Refused);
        }
        if !access_token_accepted(
            &parts.access_token,
            redemption.resource,
            self.peer_policy,
            self.source_audiences.contains(redemption.resource),
        ) {
            self.discard(redemption.kind, parts.refresh_token.clone());
            return Err(GrantError::Refused);
        }
        // The access token must be for the person the verified ID token
        // names, as an exchanged product token must.
        if !access_token_subject_accepted(
            &parts.access_token,
            verified.claims.sub.as_deref().unwrap_or_default(),
        ) {
            self.discard(redemption.kind, parts.refresh_token.clone());
            return Err(GrantError::Refused);
        }
        let claims = match serde_json::to_value(&verified.claims) {
            Ok(Value::Object(claims)) => claims,
            _ => Map::new(),
        };
        Ok(Redeemed {
            access_token: parts.access_token,
            expires_at,
            refresh_token: parts.refresh_token,
            subject: verified.claims.sub.unwrap_or_default(),
            claims,
        })
    }
}

impl Grants for HttpIssuer {
    async fn refresh(
        &self,
        kind_name: &str,
        refresh_token: &RefreshToken,
        resource: &str,
        subject: &str,
    ) -> Result<Renewed, GrantError> {
        let kind = self.kinds.get(kind_name).ok_or(GrantError::Unavailable)?;
        if !kind.exchanges.is_empty() {
            return Err(GrantError::Refused);
        }
        let CodeClient::Secret(client) = &kind.client else {
            return Err(GrantError::Refused);
        };
        let issued = client
            .refresh(refresh_token, Some(resource))
            .await
            .map_err(|error| match error {
                TokenError::Refused {
                    code: OAuthErrorCode::InvalidGrant,
                } => GrantError::Refused,
                other => {
                    tracing::warn!(kind = other.kind(), "a token renewal failed");
                    GrantError::Unavailable
                }
            })?;
        let parts = issued.into_parts();
        // A response the service cannot use still carries a rotated refresh
        // token, which the caller's session does not hold: it goes to the
        // revocation queue here, and the refusal ends the session.
        let Some(expires_at) = parts.expires_at else {
            tracing::warn!("a renewed access token has no stated lifetime");
            self.discard(kind_name, parts.refresh_token);
            return Err(GrantError::Refused);
        };
        // A renewal uses only its access token. If the issuer also returns an
        // ID token, a development mark still makes the answer unacceptable.
        if parts
            .id_token
            .as_ref()
            .and_then(|token| jwt_claims(token))
            .is_some_and(|claims| {
                refuses_development_claim(claims.get(POSTURE_CLAIM), self.peer_policy)
            })
        {
            tracing::warn!("the renewed ID token carries a development posture mark");
            self.discard(kind_name, parts.refresh_token);
            return Err(GrantError::Refused);
        }
        if !access_token_accepted(
            &parts.access_token,
            resource,
            self.peer_policy,
            self.source_audiences.contains(resource),
        ) {
            self.discard(kind_name, parts.refresh_token);
            return Err(GrantError::Refused);
        }
        // A renewal stays with the person the session signed in: its access
        // token, and any ID token beside it, name that subject exactly.
        if !access_token_subject_accepted(&parts.access_token, subject)
            || !renewed_id_token_accepted(
                parts.id_token.as_ref().map(|token| token.as_str()),
                subject,
            )
        {
            self.discard(kind_name, parts.refresh_token);
            return Err(GrantError::Refused);
        }
        Ok(Renewed {
            access_token: parts.access_token,
            expires_at,
            refresh_token: parts.refresh_token,
        })
    }

    async fn revoke(&self, kind: &str, refresh_token: &RefreshToken) -> Result<(), GrantError> {
        let kind = self.kinds.get(kind).ok_or(GrantError::Unavailable)?;
        if !kind.exchanges.is_empty() {
            return Err(GrantError::Refused);
        }
        let CodeClient::Secret(client) = &kind.client else {
            return Err(GrantError::Refused);
        };
        client
            .revoke_refresh_token(refresh_token)
            .await
            .map_err(|error| {
                tracing::warn!(kind = error.kind(), "a token revocation failed");
                GrantError::Unavailable
            })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use serde_json::json;

    use super::*;

    const PEER_POLICY: PeerPolicy = PeerPolicy::RefuseDevelopmentPeer;

    fn write_exchange_key(root: &std::path::Path, kind: &str) {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("fixture exchange key");
        write_fixture_secret(
            root,
            &format!("{kind}-exchange-key"),
            &fixture_key_document(&key).to_string(),
        );
    }

    #[test]
    fn signed_clients_refuse_unsafe_keys_at_startup() {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let signed = crate::config::tests::external_sign_in(
            &crate::config::tests::document(),
            "citizen",
            "https://identity.example",
        )
        .replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-key",
        );
        let config = crate::config::tests::load(&signed).expect("signed configuration");
        let dir = tempfile::tempdir().expect("secret directory");
        let resolver = fixture_resolver(dir.path());
        write_fixture_secret(dir.path(), "staff-secret", "test-secret");
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("fixture key");
        write_exchange_key(dir.path(), "citizen");
        let mut document = fixture_key_document(&key);
        document.as_object_mut().expect("key object").remove("kid");
        for key in [
            document.to_string(),
            r#"{"kty":"RSA","kid":"registry-notary-rs256-1024-test","alg":"RS256","n":"0XamHpbNC-FqjNCuvjTv3JlceEpQlZtsULPcCTy0CYnGxMNHNYUdcUuVXSFtIQCpHPWUwLL-GWu5PmF_svocDHHsbnlbPj3Eg9dVN2m1g-du7jK1IA3eeTmfWZAkZC9R_ITsULIr7QjrMrUm2GgejMLqnaeZpVxmCD6X6ER02Ik","e":"AQAB","d":"yOuWzSC57vt6yTgjZjBBJMm2-WvPgLJlY8Qi_HlN-Rg_od3vIFdftp1Z2MuHcnC_xxeKaI1JT_kU59F-PJ_M5iWqT5f4fXLgEcBMkBjXTgK-uK3hwHQUKz7F20p3_hJDZoG9v1bBxLhBtk1NPx2O1GggRsrAVpw1yy6ZwcwdRkE","p":"-Vee6DQ7Sam8Gr1BFda8bkY2RufiBmJ6rQvZiOD3kOU8Lm9lQYQ0l4_w2n3KBblsQ6qamCfw2_WLDxgBiyn94w","q":"1w5vxxGu66T1WEJo-yl8Xz109DrG9upv-YNuPUPHy9U6B4A8_2iaK1ony6jwwmEDmroepEw8CpX9M0IySA3bow","dp":"D3seNaKQj8lHEY3wjY-QkXQwiIR7JxRUM4xJzFLTbB6fdu6ZpdC0hzh7psUqluJlU2ozQQEx1iZPpPdDmUVZKw","dq":"TCmWuJ-wnU_cfBd46op0u54eT2iJkmTQp0M-xX-9wJiRZpqp_6JiBzx0n5IDQjPtfNyxgWpmUTFxbLfi6tXNlQ","qi":"qA3t0sbVQvSRcUYOZmh9re_Ln6B5qxfqUcgRG7naqe1HL_7pGpE9CaeVZ_koLmXSRrYZ8Y5m14vJjQd7aGta8w"}"#.to_owned(),
        ] {
            write_fixture_secret(dir.path(), "citizen-key", &key);
            let error = HttpIssuer::new(&config, &resolver, PEER_POLICY)
                .err()
                .expect("startup refuses unsafe key")
                .to_string();
            assert!(error.contains("citizen"));
            assert!(!error.contains(&key));
        }

        write_fixture_secret(
            dir.path(),
            "citizen-key",
            &fixture_key_document(&key).to_string(),
        );
        assert!(HttpIssuer::new(&config, &resolver, PEER_POLICY).is_ok());
        let signed = crate::config::tests::external_sign_in(
            &signed,
            "staff",
            "https://staff-identity.example",
        )
        .replace(
            "clientSecretRef: secret:file/staff-secret",
            "clientSigningKeyRef: secret:file/staff-key",
        );
        let config = crate::config::tests::load(&signed).expect("distinct references");
        write_exchange_key(dir.path(), "staff");
        let mut duplicate = fixture_key_document(&key);
        duplicate["kid"] = json!("different-kid");
        write_fixture_secret(dir.path(), "staff-key", &duplicate.to_string());
        let error = HttpIssuer::new(&config, &resolver, PEER_POLICY)
            .err()
            .expect("startup refuses reused material")
            .to_string();
        assert!(error.contains("staff") && error.contains("citizen"));
        assert!(!error.contains("different-kid"));
    }

    #[test]
    fn a_sign_in_key_cannot_also_authenticate_a_service_identity() {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let signed = crate::config::tests::external_sign_in(
            &crate::config::tests::functions_with_signing_identity(),
            "citizen",
            "https://identity.example",
        )
        .replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-key",
        );
        let config = crate::config::tests::load(&signed).expect("distinct references");
        let dir = tempfile::tempdir().expect("secret directory");
        let resolver = fixture_resolver(dir.path());
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("fixture key");
        write_exchange_key(dir.path(), "citizen");
        let mut document = fixture_key_document(&key);
        write_fixture_secret(dir.path(), "citizen-key", &document.to_string());
        document["kid"] = json!("service-kid");
        write_fixture_secret(dir.path(), "service-key", &document.to_string());
        write_fixture_secret(dir.path(), "staff-secret", "test-secret");
        let (_, sign_in_keys) = HttpIssuer::new(&config, &resolver, PEER_POLICY).expect("issuer");
        let loaded = crate::service_tokens::ServiceTokens::load(
            &config,
            &resolver,
            PEER_POLICY,
            &sign_in_keys,
        );
        let error = loaded.err().expect("cross-purpose key reuse").to_string();
        assert!(error.contains("signIns.citizen.clientSigningKeyRef"));
        assert!(error.contains("functions.serviceIdentities.0.signingKeyRef"));
        assert!(!error.contains("service-kid"));
    }

    #[test]
    fn exchange_signing_keys_require_valid_material_distinct_from_both_other_uses() {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let signed = crate::config::tests::external_sign_in(
            &crate::config::tests::functions_with_signing_identity(),
            "citizen",
            "https://identity.example",
        )
        .replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-key",
        );
        let config = crate::config::tests::load(&signed).expect("distinct references");
        let dir = tempfile::tempdir().expect("secret directory");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("owner-only fixture directory");
        let resolver = fixture_resolver(dir.path());
        let sign_in = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("sign-in key");
        let exchange = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("exchange key");
        write_fixture_secret(
            dir.path(),
            "citizen-key",
            &fixture_key_document(&sign_in).to_string(),
        );
        write_fixture_secret(dir.path(), "staff-secret", "test-secret");

        let mut duplicate = fixture_key_document(&sign_in);
        duplicate["kid"] = json!("different-exchange-kid");
        write_fixture_secret(dir.path(), "citizen-exchange-key", &duplicate.to_string());
        let error = HttpIssuer::new(&config, &resolver, PEER_POLICY)
            .err()
            .expect("shared sign-in and exchange key is refused")
            .to_string();
        assert!(error.contains("signIns.citizen.productTokens.signingKeyRef"));
        assert!(error.contains("signIns.citizen.clientSigningKeyRef"));
        assert!(!error.contains("different-exchange-kid"));

        let mut exchange_document = fixture_key_document(&exchange);
        exchange_document
            .as_object_mut()
            .expect("key object")
            .remove("kid");
        write_fixture_secret(
            dir.path(),
            "citizen-exchange-key",
            &exchange_document.to_string(),
        );
        let error = HttpIssuer::new(&config, &resolver, PEER_POLICY)
            .err()
            .expect("exchange key without kid is refused")
            .to_string();
        assert!(error.contains("signIns.citizen.productTokens.signingKeyRef"));

        let mut exchange_document = fixture_key_document(&exchange);
        write_fixture_secret(
            dir.path(),
            "citizen-exchange-key",
            &exchange_document.to_string(),
        );
        exchange_document["kid"] = json!("different-service-kid");
        write_fixture_secret(dir.path(), "service-key", &exchange_document.to_string());
        let (_, sign_in_keys) = HttpIssuer::new(&config, &resolver, PEER_POLICY).expect("issuer");
        let error = crate::service_tokens::ServiceTokens::load(
            &config,
            &resolver,
            PEER_POLICY,
            &sign_in_keys,
        )
        .err()
        .expect("shared exchange and service key is refused")
        .to_string();
        assert!(error.contains("signIns.citizen.productTokens.signingKeyRef"));
        assert!(error.contains("functions.serviceIdentities.0.signingKeyRef"));
        assert!(!error.contains("different-service-kid"));
    }

    #[test]
    fn exchange_requires_both_a_valid_raw_lifetime_and_a_future_deadline() {
        let now = Instant::now();
        let future = now + Duration::from_secs(5);
        for malformed in [None, Some(-1), Some(0), Some(3601)] {
            assert!(exchange_deadline(malformed, Some(future), now).is_none());
        }
        assert!(exchange_deadline(Some(1), None, now).is_none());
        assert!(exchange_deadline(Some(1), Some(now), now).is_none());
        assert_eq!(
            exchange_deadline(Some(3600), Some(future), now),
            Some(future)
        );
    }

    #[test]
    fn exchange_lifetime_starts_before_the_request() {
        let issued_at = Instant::now();
        let lifetime = Duration::from_secs(2);
        let http_client_now = issued_at + Duration::from_secs(2);
        let deadline = exchange_deadline(Some(2), Some(http_client_now + lifetime), issued_at);
        assert_eq!(deadline, Some(issued_at + lifetime));
    }

    pub(crate) fn fixture_key_document(key: &PrivateJwk) -> Value {
        let mut document = serde_json::to_value(key.public()).expect("fixture public members");
        document["d"] = json!(key.d.as_deref().expect("fixture private member"));
        document
    }

    fn fixture_resolver(root: &std::path::Path) -> SecretResolver {
        use registry_platform_config::SecretProvider;

        SecretResolver::new([SecretProvider::File], root).expect("resolver")
    }

    pub(crate) fn write_fixture_secret(root: &std::path::Path, name: &str, body: &str) {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(root.join(name))
            .expect("fixture secret file")
            .write_all(body.as_bytes())
            .expect("fixture secret contents");
    }

    #[tokio::test]
    async fn signed_code_redemption_authenticates_each_request_with_a_fresh_assertion() {
        use crate::check::tests::captured_logs;
        use axum::{body::Bytes, http::HeaderMap, http::StatusCode, routing::post, Router};
        use registry_platform_crypto::{generate_private_jwk, verify, GeneratedKeyAlgorithm};

        let (requests, mut received) = tokio::sync::mpsc::channel(4);
        let app = Router::new().route(
            "/token",
            post(move |headers: HeaderMap, body: Bytes| async move {
                assert!(!headers.contains_key("authorization"));
                assert_eq!(headers["content-type"], "application/x-www-form-urlencoded");
                let form: HashMap<String, String> =
                    url::form_urlencoded::parse(&body).into_owned().collect();
                let reply = if form["code"] == "refused-code" {
                    (
                        StatusCode::UNAUTHORIZED,
                        json!({
                            "error": "invalid_client",
                            "error_description": form["client_assertion"]
                        }),
                    )
                } else {
                    (
                        StatusCode::OK,
                        json!({
                            "token_type": "Bearer",
                            "access_token": "fixture-access",
                            "id_token": "fixture-identity",
                            "expires_in": 120
                        }),
                    )
                };
                requests.send(form).await.expect("test receiver");
                (reply.0, axum::Json(reply.1))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener");
        let issuer = format!("http://{}", listener.local_addr().expect("address"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let config = crate::config::tests::external_sign_in(
            &crate::config::tests::development(),
            "citizen",
            &issuer,
        )
        .replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/upstream-jwk",
        );
        let config = crate::config::tests::load(&config).expect("signed configuration");
        let dir = tempfile::tempdir().expect("secret directory");
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("fixture key");
        write_fixture_secret(
            dir.path(),
            "upstream-jwk",
            &fixture_key_document(&key).to_string(),
        );
        write_fixture_secret(dir.path(), "staff-secret", "test-secret");
        write_exchange_key(dir.path(), "citizen");
        let resolver = fixture_resolver(dir.path());
        let (configured, _) = HttpIssuer::new(&config, &resolver, PEER_POLICY).expect("issuer");
        let CodeClient::Signed(client) = &configured.kinds["citizen"].client else {
            panic!("citizen must use a signed client");
        };

        let client_id = "citizen-app";
        let redirect = Url::parse("https://session.example/signed-in").expect("redirect URL");
        let verifier = "synthetic-pkce-verifier-0123456789-0123456789-0123456789";
        let mut seen = HashSet::new();
        for code in ["first-code", "second-code"] {
            let started_at = time::OffsetDateTime::now_utc().unix_timestamp();
            let result = client
                .redeem_authorization_code(code, &redirect, verifier)
                .await
                .expect("code redemption");
            assert_eq!(result.id_token(), Some("fixture-identity"));
            assert!(result.expires_at().is_some());

            let mut form = received.recv().await.expect("token request");
            let assertion = form.remove("client_assertion").expect("client assertion");
            assert_eq!(
                form,
                HashMap::from([
                    ("client_id".to_owned(), client_id.to_owned()),
                    ("grant_type".to_owned(), "authorization_code".to_owned()),
                    (
                        "client_assertion_type".to_owned(),
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
                    ),
                    ("code".to_owned(), code.to_owned()),
                    ("redirect_uri".to_owned(), redirect.to_string()),
                    ("code_verifier".to_owned(), verifier.to_owned()),
                ]),
            );

            let header = jsonwebtoken::decode_header(&assertion).expect("assertion header");
            assert_eq!(header.alg, Algorithm::EdDSA);
            assert_eq!(header.typ.as_deref(), Some("client-authentication+jwt"));
            assert_eq!(header.kid.as_deref(), key.kid.as_deref());
            let (input, sig) = assertion.rsplit_once('.').expect("assertion signature");
            let sig = URL_SAFE_NO_PAD.decode(sig).expect("signature encoding");
            assert!(verify(input.as_bytes(), &sig, &key.public()).is_ok());

            let claims = jwt_claims(&assertion).expect("assertion claims");
            assert!(claims["iss"] == client_id && claims["sub"] == client_id);
            assert!(claims["aud"] == issuer);
            assert_eq!(claims.as_object().expect("claims object").len(), 6);
            let issued = claims["iat"].as_i64().expect("iat");
            let expires = claims["exp"].as_i64().expect("exp");
            assert!(
                (started_at..=time::OffsetDateTime::now_utc().unix_timestamp()).contains(&issued)
            );
            assert_eq!(expires - issued, 60);
            let jti = claims["jti"].as_str().expect("jti");
            assert!(!jti.is_empty() && seen.insert(jti.to_owned()));
        }
        captured_logs();
        let refused = configured
            .redeem_identity(&Redemption {
                kind: "citizen",
                code: "refused-code",
                verifier,
                redirect_uri: redirect.as_str(),
                resource: "https://api.example/person",
                nonce: "fixture-nonce",
            })
            .await;
        assert!(matches!(refused, Err(GrantError::Refused)));
        let refused_form = received.try_recv().expect("refused token request");
        assert!(
            received.try_recv().is_err(),
            "code redemption was sent once"
        );
        let logs = captured_logs();
        assert!(logs.contains("invalid_client"));
        assert!(
            logs.contains("the registered public key, the issuer identifier and the host clock")
        );
        assert!(!logs.contains(&refused_form["client_assertion"]));
        assert!(!logs.contains(key.d.as_deref().expect("fixture private member")));

        let refresh_token = RefreshToken::new("unused-refresh").expect("fixture refresh token");
        assert!(matches!(
            configured
                .refresh(
                    "citizen",
                    &refresh_token,
                    "https://api.example/person",
                    "person-1",
                )
                .await,
            Err(GrantError::Refused)
        ));
        assert_eq!(
            configured.revoke("citizen", &refresh_token).await,
            Err(GrantError::Refused)
        );
        assert!(received.try_recv().is_err());

        // A registered public key cannot stand in for the client's private key.
        write_fixture_secret(
            dir.path(),
            "upstream-jwk",
            &serde_json::to_string(&key.public()).expect("public key"),
        );
        let refused = HttpIssuer::new(&config, &resolver, PEER_POLICY);
        assert!(matches!(refused, Err(RuntimeError::Secret(_))));
        server.abort();
    }

    fn jwt(claims: &Value) -> BearerToken {
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        BearerToken::new(format!(
            "{}.{}.c2lnbmF0dXJl",
            part(&json!({"alg": "EdDSA"})),
            part(claims)
        ))
        .expect("token")
    }

    #[test]
    fn an_access_token_is_checked_against_the_resource_the_hop_asked_for() {
        let resource = "https://api.example/person";
        let check = |claims: Value| access_token_check(&jwt(&claims), resource, PEER_POLICY, false);
        assert_eq!(check(json!({"aud": resource})), AccessTokenCheck::Matches);
        assert_eq!(
            check(json!({"aud": ["https://other.example", resource]})),
            AccessTokenCheck::Matches
        );
        assert_eq!(
            check(json!({"aud": "https://other.example"})),
            AccessTokenCheck::Mismatch
        );
        assert_eq!(
            check(json!({"aud": ["https://other.example"]})),
            AccessTokenCheck::Mismatch
        );
        assert_eq!(
            check(json!({"aud": format!("{resource}/")})),
            AccessTokenCheck::Mismatch,
            "an audience is compared exactly"
        );
        assert_eq!(check(json!({"sub": "x"})), AccessTokenCheck::Unreadable);
        assert_eq!(check(json!({"aud": 7})), AccessTokenCheck::Unreadable);
    }

    #[test]
    fn a_source_token_accepts_one_exact_audience() {
        let resource = "https://api.example/person";
        let check = |aud: Value| {
            access_token_check(&jwt(&json!({"aud": aud})), resource, PEER_POLICY, true)
        };
        assert_eq!(check(json!(resource)), AccessTokenCheck::Matches);
        assert_eq!(check(json!([resource])), AccessTokenCheck::Matches);
        assert_eq!(
            check(json!([resource, resource])),
            AccessTokenCheck::Mismatch
        );
        assert_eq!(
            check(json!([resource, "https://other.example"])),
            AccessTokenCheck::Mismatch
        );
        assert_eq!(check(json!([])), AccessTokenCheck::Mismatch);
        assert_eq!(
            check(json!(["https://other.example"])),
            AccessTokenCheck::Mismatch
        );
    }

    #[test]
    fn a_token_that_is_not_a_jwt_cannot_be_checked_and_is_refused() {
        let opaque = BearerToken::new("opaque-token-value").expect("token");
        assert_eq!(
            access_token_check(&opaque, "r", PEER_POLICY, false),
            AccessTokenCheck::Unreadable
        );
        let not_json = BearerToken::new("a.bm90IGpzb24.c").expect("token");
        assert_eq!(
            access_token_check(&not_json, "r", PEER_POLICY, false),
            AccessTokenCheck::Unreadable
        );
        let four_parts = BearerToken::new("a.e30.c.d").expect("token");
        assert_eq!(
            access_token_check(&four_parts, "r", PEER_POLICY, false),
            AccessTokenCheck::Unreadable
        );
        assert!(!access_token_accepted(&opaque, "r", PEER_POLICY, false));
    }

    #[test]
    fn an_access_token_must_name_exactly_the_person_signed_in() {
        let resource = "https://api.example/person";
        let subject = "person-1";
        let accepted =
            |claims: Value, subject: &str| access_token_subject_accepted(&jwt(&claims), subject);
        assert!(accepted(json!({"aud": resource, "sub": subject}), subject));
        assert!(!accepted(
            json!({"aud": resource, "sub": "person-2"}),
            subject
        ));
        assert!(!accepted(
            json!({"aud": resource, "sub": format!("{subject} ")}),
            subject
        ));
        assert!(!accepted(json!({"aud": resource}), subject));
        assert!(!accepted(json!({"aud": resource, "sub": 7}), subject));
        assert!(!accepted(json!({"aud": resource, "sub": ""}), ""));
        let opaque = BearerToken::new("opaque-token-value").expect("token");
        assert!(!access_token_subject_accepted(&opaque, subject));
    }

    #[test]
    fn a_renewed_id_token_may_only_name_the_person_signed_in() {
        let subject = "person-1";
        let named = |claims: Value| {
            let token = jwt(&claims);
            let header = token.authorization_header_value();
            let text = header
                .to_str()
                .expect("text")
                .strip_prefix("Bearer ")
                .expect("bearer")
                .to_owned();
            renewed_id_token_accepted(Some(&text), subject)
        };
        assert!(renewed_id_token_accepted(None, subject));
        assert!(named(json!({"sub": subject})));
        assert!(!named(json!({"sub": "person-2"})));
        assert!(!named(json!({"aud": "client"})));
        assert!(!renewed_id_token_accepted(Some("not-a-jwt"), subject));
    }

    #[test]
    fn a_refusal_reason_is_fixed_text_that_repeats_nothing_the_token_claimed() {
        let reason = refusal_reason(&OidcError::IssuerMismatch {
            expected: "https://id.example".to_owned(),
            actual: "https://evil.example".to_owned(),
        });
        assert_eq!(reason, "the issuer does not match");
        for error in [
            OidcError::AudienceMismatch,
            OidcError::TokenExpired,
            OidcError::SignatureInvalid,
            OidcError::UnknownKid,
        ] {
            assert!(!refusal_reason(&error).is_empty());
        }
    }

    #[test]
    fn exchange_token_accepted_refuses_every_issuer_but_the_configured_one() {
        let accepted = |claims: Value| {
            exchange_token_accepted(
                &jwt(&claims),
                "https://id.example",
                "https://api.example/person",
                "person-1",
                &[],
                PEER_POLICY,
                false,
            )
        };
        let claims = json!({
            "iss": "https://id.example", "aud": "https://api.example/person", "sub": "person-1",
        });
        assert!(accepted(claims.clone()));
        for issuer in [
            json!("https://provider.example"),
            json!("https://id.example/"),
            json!(""),
            json!(["https://id.example"]),
            Value::Null,
        ] {
            let mut claims = claims.clone();
            claims["iss"] = issuer;
            assert!(!accepted(claims.clone()), "{claims}");
        }
        let mut unnamed = claims;
        unnamed.as_object_mut().expect("claims").remove("iss");
        assert!(!accepted(unnamed));
    }

    #[test]
    fn exchange_token_accepted_refuses_widened_or_malformed_scope_and_scp_claims() {
        let resource = "https://api.example/person";
        let subject = "person-1";
        let requested = vec!["records:read".to_owned()];
        let check = |mut claims: Value, scopes: &[String]| {
            claims["iss"] = json!("https://id.example");
            exchange_token_accepted(
                &jwt(&claims),
                "https://id.example",
                resource,
                subject,
                scopes,
                PEER_POLICY,
                false,
            )
        };

        assert!(check(
            json!({"aud": resource, "sub": subject, "scp": "records:read"}),
            &requested
        ));
        assert!(check(
            json!({"aud": resource, "sub": subject, "scp": ["records:read"]}),
            &requested
        ));
        assert!(check(
            json!({"aud": resource, "sub": subject, "scp": ""}),
            &[]
        ));
        assert!(check(
            json!({"aud": resource, "sub": subject, "scp": []}),
            &[]
        ));

        let over_limit =
            "a".repeat(registry_platform_httputil::client::MAXIMUM_SCOPE_PARAMETER_BYTES + 1);
        for refused in [
            json!({"aud": resource, "sub": subject, "scp": "records:read records:write"}),
            json!({"aud": resource, "sub": subject, "scp": ["records:read", "records:write"]}),
            json!({"aud": resource, "sub": subject, "scp": 42}),
            json!({"aud": resource, "sub": subject, "scp": over_limit}),
            json!({"aud": resource, "sub": subject, "scope": over_limit}),
            json!({"aud": resource, "sub": subject, "scope": "records:read", "scp": "records:write"}),
        ] {
            assert!(!check(refused.clone(), &requested), "{refused}");
        }
        assert!(!check(
            json!({"aud": resource, "sub": subject, "scp": "records:read"}),
            &[]
        ));
        assert!(!check(
            json!({"aud": resource, "sub": subject, "scp": ["records:read"]}),
            &[]
        ));
        let both = vec!["records:read".to_owned(), "records:write".to_owned()];
        assert!(!check(
            json!({"aud": resource, "sub": subject, "scope": "records:read"}),
            &both
        ));
        assert!(check(
            json!({"aud": resource, "sub": subject, "scp": "records:write records:read"}),
            &both
        ));
    }
}

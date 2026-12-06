// SPDX-License-Identifier: Apache-2.0

//! The real issuer: one confidential client per kind of sign-in, redeeming
//! codes, renewing and revoking over HTTP, and verifying ID tokens against the
//! issuer's published keys.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::Algorithm;
use registry_platform_config::SecretResolver;
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::client::{
    ClientSecretClient, ClientSecretConfig, OAuthErrorCode, PrivateKeyJwt, PrivateKeyJwtConfig,
    TokenError,
};
use registry_platform_httputil::{BearerToken, FetchUrlPolicy, PeerPolicy};
use registry_platform_oidc::{
    refuses_development_assertion, refuses_development_claim, IssuerNetworkPolicy, JwksFetcher,
    JwksFetcherConfig, OidcError, TokenVerifier, TokenVerifierConfig, POSTURE_CLAIM,
};
use serde_json::{Map, Value};
use url::Url;
use zeroize::Zeroizing;

use crate::config::{describe_secret_failure, RuntimeConfig};
use crate::grants::{GrantError, Grants, Redeemed, Redeemer, Redemption, RefreshToken, Renewed};
use crate::revoker::EndedSessions;
use crate::runtime::RuntimeError;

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

struct KindClient {
    client: ClientSecretClient,
    verifier: TokenVerifier,
}

/// The token side of every kind of sign-in.
pub struct HttpIssuer {
    kinds: HashMap<String, KindClient>,
    peer_policy: PeerPolicy,
    /// Source reads require access tokens for a single, exact audience.
    source_audiences: HashSet<String>,
    pub(crate) machine: Option<crate::check::machine_door::MachineVerifier>,
    /// Where refresh tokens the service will not keep go, so no refusal waits
    /// on the issuer to revoke them.
    ended: Option<EndedSessions>,
}

fn endpoint(text: &str) -> Result<Url, TokenError> {
    Url::parse(text).map_err(|_| TokenError::Configuration {
        reason: "an issuer endpoint is not a URL",
    })
}

/// Load a dedicated upstream signing key and bind it to a declared token
/// endpoint and assertion audience. The returned client builds a fresh
/// assertion for each authorization-code redemption.
pub fn signed_code_client(
    secrets: &SecretResolver,
    reference: &str,
    token: Url,
    client_id: &str,
    audience: &str,
    timeout: Duration,
    policy: FetchUrlPolicy,
) -> Result<PrivateKeyJwt, RuntimeError> {
    let field = "upstream client signing key";
    let secret = secrets
        .resolve(reference)
        .map_err(|error| RuntimeError::Secret(describe_secret_failure(field, reference, &error)))?;
    let key = std::str::from_utf8(secret.expose_secret())
        .ok()
        .and_then(|text| PrivateJwk::parse(text).ok())
        .ok_or_else(|| RuntimeError::Secret(format!("{field} must hold a private signing JWK")))?;
    let config = PrivateKeyJwtConfig::new(token, client_id, key)
        .with_audience(audience)
        .with_attempt_timeout(timeout)
        .with_fetch_url_policy(policy);
    PrivateKeyJwt::new(config).map_err(|error| RuntimeError::Issuer(error.to_string()))
}

impl HttpIssuer {
    /// Build one client per kind from the runtime file and the resolved client
    /// secrets. No network call is made.
    pub fn new(
        config: &RuntimeConfig,
        secrets: &SecretResolver,
        peer_policy: PeerPolicy,
    ) -> Result<Self, RuntimeError> {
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
        for sign_in in &config.sign_ins {
            let reference = sign_in.client_secret_ref.as_str();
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
            let client_id = sign_in.client_id.as_str();
            let client_config = endpoint(config.issuer.token.as_str())
                .and_then(|token| ClientSecretConfig::new(token, client_id, secret))
                .and_then(|client_config| {
                    client_config
                        .with_revocation_endpoint(endpoint(config.issuer.revocation.as_str())?)
                })
                .map_err(|error| RuntimeError::Issuer(error.to_string()))?
                .with_request_timeout(Duration::from_millis(
                    config.issuer.timeout_milliseconds.get(),
                ))
                .with_fetch_url_policy(policy.clone());
            let client = ClientSecretClient::new(client_config)
                .map_err(|error| RuntimeError::Issuer(error.to_string()))?;
            let verifier = TokenVerifier::new(
                TokenVerifierConfig::access_token_profile(
                    issuer,
                    vec![client_id.to_owned()],
                    ID_TOKEN_ALGORITHMS.to_vec(),
                    Vec::new(),
                )
                .with_allowed_clients(vec![client_id.to_owned()])
                .with_leeway(ID_TOKEN_LEEWAY),
                jwks.clone(),
            );
            kinds.insert(
                sign_in.id.as_str().to_owned(),
                KindClient { client, verifier },
            );
        }
        Ok(Self {
            kinds,
            peer_policy,
            machine: crate::check::machine_door::MachineVerifier::new(config, jwks, peer_policy),
            source_audiences: config
                .source_reads()
                .and_then(|(_, reads)| config.audience_of(&reads.source_audience))
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ended: None,
        })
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

/// Read the payload of a token from the configured endpoint for refusal
/// checks. The resource server verifies the access token before using it.
pub(crate) fn jwt_claims(text: &str) -> Option<Value> {
    let mut parts = text.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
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
    async fn redeem(&self, redemption: &Redemption<'_>) -> Result<Redeemed, GrantError> {
        let kind = self.kinds.get(redemption.kind).ok_or(GrantError::Refused)?;
        let redirect_uri = Url::parse(redemption.redirect_uri).map_err(|_| GrantError::Refused)?;
        let issued = kind
            .client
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
            })?;
        let parts = issued.into_parts();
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
    ) -> Result<Renewed, GrantError> {
        let kind = self.kinds.get(kind_name).ok_or(GrantError::Unavailable)?;
        let issued = kind
            .client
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
        Ok(Renewed {
            access_token: parts.access_token,
            expires_at,
            refresh_token: parts.refresh_token,
        })
    }

    async fn revoke(&self, kind: &str, refresh_token: &RefreshToken) -> Result<(), GrantError> {
        let kind = self.kinds.get(kind).ok_or(GrantError::Unavailable)?;
        kind.client
            .revoke_refresh_token(refresh_token)
            .await
            .map_err(|error| {
                tracing::warn!(kind = error.kind(), "a token revocation failed");
                GrantError::Unavailable
            })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const PEER_POLICY: PeerPolicy = PeerPolicy::RefuseDevelopmentPeer;

    #[tokio::test]
    async fn signed_code_redemption_authenticates_each_request_with_a_fresh_assertion() {
        use std::os::unix::fs::PermissionsExt as _;

        use axum::{body::Bytes, http::HeaderMap, routing::post, Router};
        use registry_platform_config::SecretProvider;
        use registry_platform_crypto::{generate_private_jwk, verify, GeneratedKeyAlgorithm};

        let (requests, mut received) = tokio::sync::mpsc::channel(4);
        let app = Router::new().route(
            "/token",
            post(move |headers: HeaderMap, body: Bytes| async move {
                assert!(!headers.contains_key("authorization"));
                assert_eq!(headers["content-type"], "application/x-www-form-urlencoded");
                let form: HashMap<String, String> =
                    url::form_urlencoded::parse(&body).into_owned().collect();
                requests.send(form).await.expect("test receiver");
                axum::Json(json!({
                    "token_type": "Bearer",
                    "access_token": "fixture-access",
                    "id_token": "fixture-identity",
                    "expires_in": 120
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener");
        let issuer = format!("http://{}", listener.local_addr().expect("address"));
        let token = endpoint(&format!("{issuer}/token")).expect("token URL");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let dir = tempfile::tempdir().expect("secret directory");
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("fixture key");
        let path = dir.path().join("upstream-jwk");
        let mut document = serde_json::to_value(key.public()).expect("fixture public members");
        document["d"] = json!(key.d.as_deref().expect("fixture private member"));
        std::fs::write(&path, document.to_string()).expect("fixture key file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict fixture key");
        let resolver = SecretResolver::new([SecretProvider::File], dir.path()).expect("resolver");

        let client_id = "session-client";
        let redirect = endpoint("https://session.example/signed-in").expect("redirect URL");
        let verifier = "synthetic-pkce-verifier-0123456789-0123456789-0123456789";
        let policy = IssuerNetworkPolicy::new(&issuer, false)
            .expect("issuer network policy")
            .declared_jwks_fetch_policy();
        let mut seen = HashSet::new();
        for audience in [issuer.as_str(), token.as_str()] {
            let client = signed_code_client(
                &resolver,
                "secret:file/upstream-jwk",
                token.clone(),
                client_id,
                audience,
                Duration::from_secs(2),
                policy.clone(),
            )
            .expect("signed upstream client");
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
                assert_eq!(header.kid.as_deref(), key.kid.as_deref());
                let (input, sig) = assertion.rsplit_once('.').expect("assertion signature");
                let sig = URL_SAFE_NO_PAD.decode(sig).expect("signature encoding");
                assert!(verify(input.as_bytes(), &sig, &key.public()).is_ok());

                let claims = jwt_claims(&assertion).expect("assertion claims");
                assert!(claims["iss"] == client_id && claims["sub"] == client_id);
                assert!(claims["aud"] == audience);
                let issued = claims["iat"].as_i64().expect("iat");
                let expires = claims["exp"].as_i64().expect("exp");
                assert!(
                    (started_at..=time::OffsetDateTime::now_utc().unix_timestamp())
                        .contains(&issued)
                );
                assert!((1..=60).contains(&(expires - issued)));
                let jti = claims["jti"].as_str().expect("jti");
                assert!(!jti.is_empty() && seen.insert(jti.to_owned()));
            }
        }
        // A registered public key cannot stand in for the client's private key.
        std::fs::write(
            &path,
            serde_json::to_vec(&key.public()).expect("public key"),
        )
        .expect("fixture key file");
        let refused = signed_code_client(
            &resolver,
            "secret:file/upstream-jwk",
            token,
            client_id,
            &issuer,
            Duration::from_secs(2),
            policy,
        );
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
}

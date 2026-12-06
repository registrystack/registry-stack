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
    ClientSecretClient, ClientSecretConfig, IssuedTokenParts, OAuthErrorCode, PrivateKeyJwt,
    PrivateKeyJwtConfig, TokenError,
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

enum CodeClient {
    Secret(Box<ClientSecretClient>),
    Signed(Box<PrivateKeyJwt>),
}

struct KindClient {
    client: CodeClient,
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
            let token = config.issuer.token.to_url();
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
                            client_config
                                .with_revocation_endpoint(config.issuer.revocation.to_url())
                        })
                        .map_err(|error| RuntimeError::Issuer(error.to_string()))?
                        .with_request_timeout(timeout)
                        .with_fetch_url_policy(policy.clone());
                    CodeClient::Secret(Box::new(
                        ClientSecretClient::new(client_config)
                            .map_err(|error| RuntimeError::Issuer(error.to_string()))?,
                    ))
                }
                (None, Some(reference)) => {
                    let field = format!("signIns.{kind}.clientSigningKeyRef");
                    let key = load_signing_key(secrets, &field, reference.as_str())?;
                    let thumbprint = key.public().jkt().map_err(|_| {
                        RuntimeError::Secret(format!("{field} has no usable key thumbprint"))
                    })?;
                    if let Some(owner) = key_owners.insert(thumbprint, kind.to_owned()) {
                        return Err(RuntimeError::Secret(format!(
                            "{field} holds the same key as signIns.{owner}.clientSigningKeyRef"
                        )));
                    }
                    let client_config = PrivateKeyJwtConfig::new(token, client_id, key)
                        .with_audience(issuer)
                        .with_attempt_timeout(timeout)
                        .with_fetch_url_policy(policy.clone());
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
        let issuer = Self {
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
        Ok(Renewed {
            access_token: parts.access_token,
            expires_at,
            refresh_token: parts.refresh_token,
        })
    }

    async fn revoke(&self, kind: &str, refresh_token: &RefreshToken) -> Result<(), GrantError> {
        let kind = self.kinds.get(kind).ok_or(GrantError::Unavailable)?;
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
mod tests {
    use serde_json::json;

    use super::*;

    const PEER_POLICY: PeerPolicy = PeerPolicy::RefuseDevelopmentPeer;

    #[test]
    fn signed_clients_refuse_unsafe_keys_at_startup() {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let signed = crate::config::tests::document().replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-key",
        );
        let config = crate::config::tests::load(&signed).expect("signed configuration");
        let dir = tempfile::tempdir().expect("secret directory");
        let resolver = fixture_resolver(dir.path());
        write_fixture_secret(dir.path(), "staff-secret", "test-secret");
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("fixture key");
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
        let signed = signed.replace(
            "clientSecretRef: secret:file/staff-secret",
            "clientSigningKeyRef: secret:file/staff-key",
        );
        let config = crate::config::tests::load(&signed).expect("distinct references");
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

        let signed = crate::config::tests::functions_with_signing_identity().replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-key",
        );
        let config = crate::config::tests::load(&signed).expect("distinct references");
        let dir = tempfile::tempdir().expect("secret directory");
        let resolver = fixture_resolver(dir.path());
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("fixture key");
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

    fn fixture_key_document(key: &PrivateJwk) -> Value {
        let mut document = serde_json::to_value(key.public()).expect("fixture public members");
        document["d"] = json!(key.d.as_deref().expect("fixture private member"));
        document
    }

    fn fixture_resolver(root: &std::path::Path) -> SecretResolver {
        use registry_platform_config::SecretProvider;

        SecretResolver::new([SecretProvider::File], root).expect("resolver")
    }

    fn write_fixture_secret(root: &std::path::Path, name: &str, body: &str) {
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
            "/oauth2/token",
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
        let config = crate::config::tests::development()
            .replace("http://127.0.0.1:9000", &issuer)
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
            .redeem(&Redemption {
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
                .refresh("citizen", &refresh_token, "https://api.example/person")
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

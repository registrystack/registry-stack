//! Bearer credential acquisition for outbound service requests.
//!
//! A token never reaches a log line, an error, a `Debug` rendering, or a
//! snapshot. It is held in a wrapper that wipes its buffer on drop and is
//! exposed only where the outbound request header is built.

use std::fmt;

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use http::HeaderValue;
use registry_platform_crypto::domain_separated_sha256;
use thiserror::Error;
use zeroize::Zeroizing;

use super::TransportKind;

/// Longest accepted credential. Access tokens are bounded well below this; the
/// limit keeps a hostile provider from handing over an unbounded header.
pub(crate) const MAXIMUM_TOKEN_BYTES: usize = 8 * 1024;

const CALLER_DIGEST_DOMAIN: &[u8] = b"registry-platform-httputil/caller/v1\0";

/// Read a compact JWT payload for refusal checks on a token from a configured
/// issuer. Verify the token before relying on its claims to grant access.
#[must_use]
pub fn unverified_jwt_claims(text: &str) -> Option<serde_json::Value> {
    let mut parts = text.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(payload).ok()?);
    serde_json::from_slice(&bytes).ok()
}

/// One bearer credential for one outbound request.
pub struct BearerToken(Zeroizing<String>);

impl BearerToken {
    /// Accept a credential that can be placed in an `Authorization` header
    /// without escaping or folding.
    ///
    /// The rejection carries no part of the value, so an invalid credential
    /// cannot reach a diagnostic through the error path.
    pub fn new(value: impl Into<String>) -> Result<Self, TokenError> {
        let value = Zeroizing::new(value.into());
        if value.is_empty() || value.len() > MAXIMUM_TOKEN_BYTES {
            return Err(TokenError::Invalid {
                reason: "a bearer credential must be non-empty and within the accepted length",
            });
        }
        // Visible ASCII only. This is the header-safe subset, so no credential
        // can inject a carriage return, a newline, or a byte the header
        // encoder would have to escape.
        if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(TokenError::Invalid {
                reason: "a bearer credential must contain only visible ASCII characters",
            });
        }
        Ok(Self(value))
    }

    /// Build a sensitive `Authorization: Bearer` value without exposing token text.
    #[must_use]
    pub fn authorization_header_value(&self) -> HeaderValue {
        let mut encoded = Zeroizing::new(String::with_capacity(7 + self.0.len()));
        encoded.push_str("Bearer ");
        encoded.push_str(&self.0);
        let mut value = HeaderValue::from_str(&encoded)
            .expect("BearerToken construction guarantees a valid header value");
        value.set_sensitive(true);
        value
    }

    /// A digest of the issuer and the subject that this credential names, or
    /// nothing when it is not a JWT with both.
    ///
    /// The token is not verified. The digest only tells whether two credentials
    /// from a configured issuer name the same caller. It grants nothing.
    #[must_use]
    pub fn caller_digest(&self) -> Option<[u8; 32]> {
        let claims = unverified_jwt_claims(&self.0)?;
        let mut named = Vec::new();
        for claim in ["iss", "sub"] {
            let value = claims.get(claim)?.as_str()?;
            // The length keeps two pairs apart whose texts join to the same.
            named.extend_from_slice(&(value.len() as u64).to_be_bytes());
            named.extend_from_slice(value.as_bytes());
        }
        Some(domain_separated_sha256(CALLER_DIGEST_DOMAIN, &named))
    }

    /// The `iss` of the credential, or `None` when it is no JWT that names one.
    ///
    /// The token is not verified, so this grants nothing. It only tells which
    /// issuer the client presented itself with.
    #[must_use]
    pub fn unverified_issuer(&self) -> Option<String> {
        let claims = unverified_jwt_claims(&self.0)?;
        Some(claims.get("iss")?.as_str()?.to_owned())
    }

    /// The credential text for provider internals and same-crate tests only.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl Clone for BearerToken {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.as_str().to_owned()))
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BearerToken")
            .finish_non_exhaustive()
    }
}

/// Source of the bearer credential the client presents.
///
/// Implementations may cache, refresh, or mint a credential. The client calls
/// this once per outbound request and never stores what it returns.
///
/// This trait is `#[async_trait]`. An integrator implementing it outside this
/// crate needs the `async-trait` dependency themselves; it is not re-exported.
#[async_trait]
pub trait TokenProvider: Send + Sync {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError>;
}

/// A credential the integrator already holds.
///
/// This is the deployment where an operator, a supervisor, or an outer service
/// supplies the access token. Renewal is that caller's responsibility.
#[derive(Debug, Clone)]
pub struct StaticToken(BearerToken);

impl StaticToken {
    pub fn new(value: impl Into<String>) -> Result<Self, TokenError> {
        Ok(Self(BearerToken::new(value)?))
    }
}

#[async_trait]
impl TokenProvider for StaticToken {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        Ok(self.0.clone())
    }
}

/// Why a credential could not be supplied.
///
/// Every message is fixed text. A provider must not place a credential, a
/// response body, or a header value in this error.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenError {
    #[error("the token provider could not supply a bearer credential")]
    Unavailable,
    #[error("the bearer credential is not usable: {reason}")]
    Invalid { reason: &'static str },

    /// The provider cannot be used as configured. The reason is fixed text
    /// chosen by the provider, never caller data and never key material.
    #[error("the token provider cannot be used as configured: {reason}")]
    Configuration { reason: &'static str },

    /// The exchange with the authorization server did not complete.
    #[error("the token request did not complete: {kind}")]
    Transport { kind: TransportKind },

    /// The authorization server declined to issue a token. The registered error
    /// code is the whole of what is reported.
    #[error("the authorization server declined to issue a token: {code}")]
    Refused { code: OAuthErrorCode },

    /// The response scope or required JWT scope claim omitted a scope the
    /// provider requested. The provider refuses the credential before use or
    /// caching.
    #[error("the token response does not include every requested scope")]
    ScopeNarrowed,

    /// The answer was not a token response this crate can use: an unexpected
    /// status, an unexpected media type, an unreadable body, or a token type the
    /// service request cannot present.
    #[error("the token response does not satisfy the OAuth 2.0 contract: status {status}")]
    Protocol { status: u16 },
}

impl TokenError {
    /// A stable, machine-readable name for which kind of token failure this is.
    ///
    /// It exists for callers that have to branch or aggregate without matching
    /// an enum this crate may extend: a metric label, a structured log field, or
    /// a language binding that carries the discriminant across a boundary. The
    /// rendered message is for people and may be reworded; these names are part
    /// of the crate's contract, written in kebab-case, and a change to one is
    /// a breaking change recorded in the changelog. A variant added later
    /// brings a new name rather than reusing one of these.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Invalid { .. } => "invalid-credential",
            Self::Configuration { .. } => "configuration",
            Self::Transport { .. } => "transport",
            Self::Refused { .. } => "refused",
            Self::ScopeNarrowed => "scope-narrowed",
            Self::Protocol { .. } => "protocol",
        }
    }
}

/// The OAuth 2.0 error code an authorization server returned.
///
/// The closed variants cover the token-endpoint errors from RFC 6749 section
/// 5.2 and RFC 8707 section 2's `invalid_target` response. Other spellings
/// collapse to [`OAuthErrorCode::Other`] rather than carrying server-authored
/// text across the token-exchange boundary.
///
/// This code is all a refused token request reports. The accompanying
/// `error_description` is server-authored text about a failed authentication
/// attempt, so it is dropped where the body is parsed rather than carried into a
/// diagnostic, and the client assertion and the key that signed it are never part
/// of any of these values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OAuthErrorCode {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidScope,
    InvalidTarget,
    /// A code outside the supported RFC 6749 and RFC 8707 sets. The server's
    /// own spelling is deliberately not kept: it is unbounded text from the
    /// failed exchange, and the extension registry is open, so no closed variant
    /// could hold it.
    Other,
}

impl OAuthErrorCode {
    /// The registered spelling, or a fixed name for a code outside the supported
    /// RFC 6749 and RFC 8707 sets. Registered words keep the specifications'
    /// spelling; the fixed name is this crate's own and is kebab-case.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
            Self::Other => "unregistered-error-code",
        }
    }

    /// Read a code off the wire, keeping only whether it is one this crate names.
    pub(crate) fn from_wire(code: &str) -> Self {
        match code {
            "invalid_request" => Self::InvalidRequest,
            "invalid_client" => Self::InvalidClient,
            "invalid_grant" => Self::InvalidGrant,
            "unauthorized_client" => Self::UnauthorizedClient,
            "unsupported_grant_type" => Self::UnsupportedGrantType,
            "invalid_scope" => Self::InvalidScope,
            "invalid_target" => Self::InvalidTarget,
            _ => Self::Other,
        }
    }
}

impl fmt::Display for OAuthErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_static_provider_returns_the_configured_credential() {
        let provider = StaticToken::new("header-safe-token").expect("the credential is accepted");
        let token = provider
            .bearer_token()
            .await
            .expect("a static provider always succeeds");
        assert_eq!(token.expose(), "header-safe-token");
        let authorization = token.authorization_header_value();
        assert_eq!(authorization.to_str().unwrap(), "Bearer header-safe-token");
        assert!(authorization.is_sensitive());
    }

    #[test]
    fn a_caller_digest_changes_only_with_the_issuer_and_the_subject() {
        let digest = |claims: serde_json::Value| {
            let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
            BearerToken::new(format!("e30.{payload}.c2ln"))
                .expect("a header-safe token")
                .caller_digest()
        };
        let first = digest(serde_json::json!({"iss": "ab", "sub": "c", "exp": 1}));
        assert!(first.is_some());
        assert_eq!(
            first,
            digest(serde_json::json!({"sub": "c", "exp": 2, "jti": "x", "iss": "ab"}))
        );
        for other in [
            serde_json::json!({"iss": "ab", "sub": "d"}),
            serde_json::json!({"iss": "b", "sub": "c"}),
            serde_json::json!({"iss": "a", "sub": "bc"}),
        ] {
            let other = digest(other);
            assert!(other.is_some());
            assert_ne!(first, other);
        }
        for unnamed in [
            serde_json::json!({"iss": "ab"}),
            serde_json::json!({"sub": "c"}),
            serde_json::json!({"iss": "ab", "sub": 7}),
        ] {
            assert_eq!(digest(unnamed), None);
        }
        let opaque = BearerToken::new("header-safe-token").expect("a header-safe token");
        assert_eq!(opaque.caller_digest(), None);
        assert_eq!(opaque.unverified_issuer(), None);
    }

    #[test]
    fn a_credential_names_the_issuer_in_its_iss_claim() {
        let issuer = |claims: serde_json::Value| {
            let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
            BearerToken::new(format!("e30.{payload}.c2ln"))
                .expect("a header-safe token")
                .unverified_issuer()
        };
        assert_eq!(
            issuer(serde_json::json!({"iss": "https://id.example"})).as_deref(),
            Some("https://id.example")
        );
        assert_eq!(issuer(serde_json::json!({"sub": "c"})), None);
        assert_eq!(issuer(serde_json::json!({"iss": 7})), None);
    }

    #[test]
    fn unusable_credentials_are_refused_without_echoing_them() {
        for candidate in [
            "",
            "canary space",
            "canary\ttab",
            "canary\rcarriage-return",
            "canary\nnewline",
            "canary\u{00e9}-non-ascii",
        ] {
            let error = BearerToken::new(candidate).expect_err("the credential is refused");
            let rendered = error.to_string();
            assert!(
                !rendered.contains("canary"),
                "the error rendered part of the credential: {rendered}"
            );
        }
        assert!(BearerToken::new("A".repeat(MAXIMUM_TOKEN_BYTES + 1)).is_err());
    }

    /// A refusal names the registered code and nothing else, and every acquisition
    /// failure renders as its own sentence so a support conversation can start
    /// from the message alone.
    #[test]
    fn acquisition_failures_render_their_own_fixed_text() {
        let cases = [
            (
                TokenError::Configuration {
                    reason: "the client identifier must not be empty",
                },
                "the token provider cannot be used as configured: the client identifier must not be empty",
            ),
            (
                TokenError::Transport {
                    kind: TransportKind::Connect,
                },
                "the token request did not complete: connection setup failed",
            ),
            (
                TokenError::Refused {
                    code: OAuthErrorCode::InvalidClient,
                },
                "the authorization server declined to issue a token: invalid_client",
            ),
            (
                TokenError::Refused {
                    code: OAuthErrorCode::Other,
                },
                "the authorization server declined to issue a token: unregistered-error-code",
            ),
            (
                TokenError::ScopeNarrowed,
                "the token response does not include every requested scope",
            ),
            (
                TokenError::Protocol { status: 500 },
                "the token response does not satisfy the OAuth 2.0 contract: status 500",
            ),
        ];
        for (error, rendered) in &cases {
            assert_eq!(&error.to_string(), rendered);
        }
        let renderings: std::collections::BTreeSet<String> =
            cases.iter().map(|(error, _)| error.to_string()).collect();
        assert_eq!(
            renderings.len(),
            cases.len(),
            "two failures render the same text"
        );
    }

    /// The discriminant is what a binding, a metric label, or a caller's own
    /// branch reads, so every variant has one and no two share it.
    #[test]
    fn every_token_failure_reports_its_own_stable_kind() {
        let cases = [
            (TokenError::Unavailable, "unavailable"),
            (
                TokenError::Invalid {
                    reason: "a bearer credential must be non-empty and within the accepted length",
                },
                "invalid-credential",
            ),
            (
                TokenError::Configuration {
                    reason: "the client identifier must not be empty",
                },
                "configuration",
            ),
            (
                TokenError::Transport {
                    kind: TransportKind::Connect,
                },
                "transport",
            ),
            (
                TokenError::Refused {
                    code: OAuthErrorCode::InvalidScope,
                },
                "refused",
            ),
            (TokenError::ScopeNarrowed, "scope-narrowed"),
            (TokenError::Protocol { status: 500 }, "protocol"),
        ];
        for (error, kind) in &cases {
            assert_eq!(error.kind(), *kind, "{error}");
        }
        let kinds: std::collections::BTreeSet<&str> =
            cases.iter().map(|(error, _)| error.kind()).collect();
        assert_eq!(kinds.len(), cases.len(), "two variants share a kind");
    }

    /// A server may spell a code however it likes. Only the registered set is
    /// named, so an unbounded spelling cannot travel in the error.
    #[test]
    fn unregistered_error_codes_collapse_to_one_name() {
        assert_eq!(
            OAuthErrorCode::from_wire("invalid_request"),
            OAuthErrorCode::InvalidRequest
        );
        assert_eq!(
            OAuthErrorCode::from_wire("invalid_client"),
            OAuthErrorCode::InvalidClient
        );
        assert_eq!(
            OAuthErrorCode::from_wire("invalid_grant"),
            OAuthErrorCode::InvalidGrant
        );
        assert_eq!(
            OAuthErrorCode::from_wire("unauthorized_client"),
            OAuthErrorCode::UnauthorizedClient
        );
        assert_eq!(
            OAuthErrorCode::from_wire("unsupported_grant_type"),
            OAuthErrorCode::UnsupportedGrantType
        );
        assert_eq!(
            OAuthErrorCode::from_wire("invalid_scope"),
            OAuthErrorCode::InvalidScope
        );
        for candidate in ["", "Invalid_Client", "canary_extension_code"] {
            let code = OAuthErrorCode::from_wire(candidate);
            assert_eq!(code, OAuthErrorCode::Other, "{candidate}");
            assert!(!code.to_string().contains("canary"), "{candidate}");
        }
        assert_eq!(OAuthErrorCode::Other.as_str(), "unregistered-error-code");
    }

    /// Supported RFC 6749 section 5.2 and RFC 8707 section 2 codes keep the
    /// spelling the specifications give them.
    #[test]
    fn registered_error_codes_keep_the_specification_spelling() {
        for (code, word) in [
            (OAuthErrorCode::InvalidRequest, "invalid_request"),
            (OAuthErrorCode::InvalidClient, "invalid_client"),
            (OAuthErrorCode::InvalidGrant, "invalid_grant"),
            (OAuthErrorCode::UnauthorizedClient, "unauthorized_client"),
            (
                OAuthErrorCode::UnsupportedGrantType,
                "unsupported_grant_type",
            ),
            (OAuthErrorCode::InvalidScope, "invalid_scope"),
            (OAuthErrorCode::InvalidTarget, "invalid_target"),
        ] {
            assert_eq!(code.as_str(), word);
            assert_eq!(OAuthErrorCode::from_wire(word), code);
        }
    }

    #[test]
    fn debug_output_never_carries_the_credential() {
        let token = BearerToken::new("secret-canary-value").expect("the credential is accepted");
        let rendered = format!("{token:?}");
        assert!(!rendered.contains("secret-canary-value"), "{rendered}");

        let provider = StaticToken::new("secret-canary-value").expect("the credential is accepted");
        let rendered = format!("{provider:?}");
        assert!(!rendered.contains("secret-canary-value"), "{rendered}");
    }
}

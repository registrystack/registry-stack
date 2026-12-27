//! HTTP utilities shared by Registry Platform consumers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use http::HeaderMap;
use thiserror::Error;

pub mod client;
pub mod destination;
pub mod probe;
pub mod select;
pub use registry_platform_loopback as loopback;

pub use client::{
    exchange_authorization_from_json, valid_resource_uri, valid_scope_token,
    validate_requested_scopes, BearerToken, ExchangeAssertionSource, ExchangeAuthorization,
    ExchangeContext, ExchangedIdToken, FirstPartyAssertionSource, OAuthErrorCode, PrivateKeyJwt,
    PrivateKeyJwtConfig, RedeemedAuthorizationCode, RemoteAssertionSource, ServiceBaseUrl,
    ServiceBaseUrlError, ServiceBaseUrlJoinError, SignedExchangeAssertion, StaticToken,
    SubjectTokenType, TokenError, TokenProvider, TransportKind, UpstreamSubjectToken,
    DEFAULT_ASSERTION_LIFETIME_SECONDS, DEFAULT_REFRESH_MARGIN_SECONDS,
    MAXIMUM_ASSERTION_LIFETIME_SECONDS, MAXIMUM_CACHED_TOKEN_LIFETIME_SECONDS,
    MAXIMUM_REQUESTED_SCOPES, MAXIMUM_REQUESTED_SCOPE_BYTES, MAXIMUM_SCOPE_PARAMETER_BYTES,
    MAXIMUM_TOKEN_RESPONSE_BYTES,
};

/// Maximum number of response header field lines accepted by shared transports.
pub const MAXIMUM_RESPONSE_HEADER_FIELDS: usize = 64;
/// Maximum bytes accepted across all response header names and values.
pub const MAXIMUM_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
/// Maximum bytes accepted in one outbound client's pinned CA bundle.
pub const MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES: usize = 1024 * 1024;
/// Maximum certificates accepted in one outbound client's pinned CA bundle.
pub const MAXIMUM_TRUSTED_ROOT_CERTIFICATES: usize = 32;

/// Whether a runtime refuses a response whose peer declares the development posture.
///
/// There is no default: every client construction site chooses. A production runtime
/// passes [`PeerPolicy::RefuseDevelopmentPeer`], a development runtime passes
/// [`PeerPolicy::AcceptDevelopmentPeer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerPolicy {
    /// Refuse a response that declares the development posture.
    RefuseDevelopmentPeer,
    /// Accept a response whatever posture it declares.
    AcceptDevelopmentPeer,
}

impl PeerPolicy {
    /// Select the peer policy for a runtime's declared posture.
    pub const fn from_posture(posture: registry_platform_posture::Posture) -> Self {
        match posture {
            registry_platform_posture::Posture::Production => Self::RefuseDevelopmentPeer,
            registry_platform_posture::Posture::Development => Self::AcceptDevelopmentPeer,
        }
    }
}

/// Value-free reason a response's headers were refused by the shared client checks.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseHeaderError {
    #[error("the response carries too many header fields")]
    TooManyFields,
    #[error("the response headers exceed the configured maximum")]
    HeadersTooLarge,
    #[error(
        "the peer declared the development posture; a production runtime refuses its responses"
    )]
    DevelopmentPeer,
}

/// Enforce strict field-count and aggregate-byte bounds before inspecting response headers,
/// then refuse a development-marked peer when `peer` says to.
///
/// A peer declares development when any comma-separated posture value is
/// `development` after trimming spaces and tabs.
pub fn validate_response_headers(
    headers: &HeaderMap,
    peer: PeerPolicy,
) -> Result<(), ResponseHeaderError> {
    let mut count = 0usize;
    let mut total = 0usize;
    for (name, value) in headers {
        count = count
            .checked_add(1)
            .ok_or(ResponseHeaderError::TooManyFields)?;
        if count > MAXIMUM_RESPONSE_HEADER_FIELDS {
            return Err(ResponseHeaderError::TooManyFields);
        }
        let field_bytes = name
            .as_str()
            .len()
            .checked_add(value.as_bytes().len())
            .ok_or(ResponseHeaderError::HeadersTooLarge)?;
        total = total
            .checked_add(field_bytes)
            .ok_or(ResponseHeaderError::HeadersTooLarge)?;
        if total > MAXIMUM_RESPONSE_HEADER_BYTES {
            return Err(ResponseHeaderError::HeadersTooLarge);
        }
    }
    if peer == PeerPolicy::RefuseDevelopmentPeer
        && headers
            .get_all(registry_platform_posture::POSTURE_HEADER)
            .iter()
            .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
            .any(|value| value.trim_ascii() == registry_platform_posture::DEVELOPMENT.as_bytes())
    {
        return Err(ResponseHeaderError::DevelopmentPeer);
    }
    Ok(())
}

/// [`validate_response_headers`] with [`PeerPolicy::RefuseDevelopmentPeer`], for call
/// sites that have not yet received their runtime's policy. Removed once every client
/// takes a required [`PeerPolicy`].
pub fn validate_response_headers_without_peer_policy(
    headers: &HeaderMap,
) -> Result<(), ResponseHeaderError> {
    validate_response_headers(headers, PeerPolicy::RefuseDevelopmentPeer)
}

/// Parse exactly one RFC 9110 delta-seconds `Retry-After` field within a caller bound.
///
/// HTTP-date values, duplicate field lines, non-ASCII values, zero, and waits above
/// `maximum_seconds` are deliberately not actionable.
#[must_use]
pub fn retry_after_seconds(headers: &HeaderMap, maximum_seconds: u64) -> Option<u64> {
    match client::RetryAfter::from_headers(headers) {
        client::RetryAfter::Seconds(seconds) if (1..=maximum_seconds).contains(&seconds) => {
            Some(seconds)
        }
        _ => None,
    }
}

/// Default timeout for requests built from [`ValidatedFetchUrl`].
pub const DEFAULT_VALIDATED_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_VALIDATED_FETCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The one host name pinned to the loopback addresses in every built client.
const LOCALHOST_NAME: &str = "localhost";

/// Start a reqwest client builder once the process TLS provider is installed.
///
/// reqwest takes its TLS provider from the process default and, in this
/// workspace, has no built-in fallback, so a reqwest client is started here
/// or after [`registry_platform_crypto::tls::install_default_provider`].
///
/// # Errors
///
/// [`registry_platform_crypto::tls::TlsProviderConflict`] when a different
/// TLS provider is already installed in this process.
pub fn try_reqwest_client_builder(
) -> Result<reqwest::ClientBuilder, registry_platform_crypto::tls::TlsProviderConflict> {
    registry_platform_crypto::tls::install_default_provider()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one place that starts a client, after the provider"
    )]
    Ok(reqwest::Client::builder())
}

/// [`try_reqwest_client_builder`] for tests and developer tools.
///
/// # Panics
///
/// Panics when a different TLS provider is already installed in this process.
pub fn reqwest_client_builder() -> reqwest::ClientBuilder {
    try_reqwest_client_builder().expect("the process TLS provider is the Registry Stack provider")
}

/// A default reqwest client for tests and developer tools, as
/// `reqwest::Client::new()` after the process TLS provider is installed.
///
/// # Panics
///
/// Panics when a different TLS provider is already installed in this
/// process, or where `reqwest::Client::new()` panics.
#[must_use]
pub fn reqwest_client() -> reqwest::Client {
    reqwest_client_builder()
        .build()
        .expect("a default reqwest client builds")
}

/// Builder for outbound HTTP clients used by platform fetchers.
#[derive(Clone)]
pub struct OutboundClientBuilder {
    timeout: Duration,
    connect_timeout: Duration,
    user_agent: Option<String>,
    trusted_root_certificates: Option<zeroize::Zeroizing<Vec<u8>>>,
    resolved_host: Option<(String, Vec<SocketAddr>)>,
    destination: Option<(
        select::SelectedDestination,
        std::sync::Arc<dyn reqwest::dns::Resolve>,
    )>,
}

impl std::fmt::Debug for OutboundClientBuilder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OutboundClientBuilder")
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("user_agent", &self.user_agent)
            .field(
                "has_trusted_root_certificates",
                &self.trusted_root_certificates.is_some(),
            )
            .field("has_pinned_resolution", &self.resolved_host.is_some())
            .field(
                "destination",
                &self.destination.as_ref().map(|(selected, _)| selected),
            )
            .finish()
    }
}

impl Default for OutboundClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundClientBuilder {
    /// Create a builder with production-safe defaults: 30 second timeout,
    /// redirects disabled, and proxy environment variables ignored.
    #[must_use]
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            connect_timeout: DEFAULT_OUTBOUND_CONNECT_TIMEOUT,
            user_agent: None,
            trusted_root_certificates: None,
            resolved_host: None,
            destination: None,
        }
    }

    /// Set the request timeout.
    #[must_use]
    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = d;
        self
    }

    /// Set the TCP/TLS connection timeout.
    #[must_use]
    pub fn connect_timeout(mut self, d: Duration) -> Self {
        self.connect_timeout = d;
        self
    }

    /// Set the outbound User-Agent header.
    #[must_use]
    pub fn user_agent(mut self, ua: &str) -> Self {
        self.user_agent = Some(ua.to_string());
        self
    }

    /// Trust exactly this PEM certificate-authority bundle instead of platform
    /// roots. Supplying a bundle makes the client HTTPS-only.
    #[must_use]
    pub fn trusted_root_certificates(mut self, pem_bundle: impl Into<Vec<u8>>) -> Self {
        self.trusted_root_certificates = Some(zeroize::Zeroizing::new(pem_bundle.into()));
        self
    }

    /// Pin one host to addresses an outbound fetch policy already approved.
    ///
    /// This is crate-private because callers must not supply addresses without
    /// first producing them through [`FetchUrlPolicy`].
    #[must_use]
    fn resolve_to_addrs(mut self, host: String, addrs: Vec<SocketAddr>) -> Self {
        self.resolved_host = Some((host, addrs));
        self
    }

    /// Confine the client's name resolution to one selected destination.
    ///
    /// The client resolves only the selected host name. Any other name is
    /// refused before it is looked up. Every answer for the selected name
    /// must be one the selection admits, or the request is refused before
    /// anything is dialled: loopback for loopback plain text, and never a
    /// cloud metadata or always-denied address for https. An address literal
    /// in the selected URL is checked when the client is built. Over https an
    /// explicit loopback literal is admitted there, while a name answering
    /// loopback is refused. The `localhost` pin, redirects and proxies stay
    /// as [`Self::try_build`] sets them.
    ///
    /// The built [`DestinationClient`] sends only to the selection's own
    /// origin, checked with [`select::SelectedDestination::admits_url`]
    /// before anything is resolved or dialled. That covers a request whose
    /// host is an address literal or the pinned `localhost`, which no
    /// resolver sees, so a credential the caller adds reaches no other host.
    ///
    /// A private plain-text selection never builds a client, since a client
    /// carries whatever credential its caller adds. A client built for an
    /// https selection is https-only: a plain-http request fails before it is
    /// resolved or dialled, whatever its host. Over https the client admits a
    /// private answer without a range, so the selection's
    /// `allowed_private_cidrs` have no effect here.
    #[must_use]
    pub fn destination(self, selected: &select::SelectedDestination) -> DestinationClientBuilder {
        self.destination_resolved_by(selected, std::sync::Arc::new(select::SystemLookup))
    }

    /// [`Self::destination`] with the addresses `lookup` answers. Tests pass
    /// a fixed lookup; every other caller goes through [`Self::destination`].
    fn destination_resolved_by(
        mut self,
        selected: &select::SelectedDestination,
        lookup: std::sync::Arc<dyn reqwest::dns::Resolve>,
    ) -> DestinationClientBuilder {
        self.destination = Some((selected.clone(), lookup));
        DestinationClientBuilder {
            builder: self,
            selected: selected.clone(),
        }
    }

    /// Fallibly build one hardened client with rustls, redirects and retries disabled,
    /// proxy environment variables ignored, and optional exact CA pinning.
    pub fn try_build(self) -> Result<reqwest::Client, OutboundClientBuildError> {
        self.try_build_from(Self::client_builder()?)
    }

    fn client_builder() -> Result<reqwest::ClientBuilder, OutboundClientBuildError> {
        try_reqwest_client_builder().map_err(|_conflict| OutboundClientBuildError::TlsProvider)
    }

    /// Apply every setting of [`Self::try_build`] to `builder`. Tests pass a
    /// builder that carries their own resolver; every other caller goes
    /// through [`Self::try_build`].
    fn try_build_from(
        self,
        builder: reqwest::ClientBuilder,
    ) -> Result<reqwest::Client, OutboundClientBuildError> {
        registry_platform_crypto::tls::install_default_provider()
            .map_err(|_| OutboundClientBuildError::TlsProvider)?;
        if let Some((selected, _)) = &self.destination {
            // This client accepts arbitrary caller requests and therefore
            // requires a transport that can carry credentials.
            if !selected.admits_credentials() {
                return Err(OutboundClientBuildError::CredentialRequiresProtectedTransport);
            }
            if self.trusted_root_certificates.is_some() && selected.url().scheme() != "https" {
                return Err(OutboundClientBuildError::ConfiguredRootsRequireHttps);
            }
        }
        let mut builder = builder
            .timeout(self.timeout)
            .connect_timeout(self.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .use_rustls_tls()
            .retry(reqwest::retry::never());
        if let Some(user_agent) = self.user_agent {
            builder = builder.user_agent(user_agent);
        }
        if let Some(pem) = self.trusted_root_certificates {
            if pem.len() > MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES {
                return Err(OutboundClientBuildError::CertificateBundleTooLarge);
            }
            let certificates = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|_| OutboundClientBuildError::InvalidCertificateBundle)?;
            if certificates.is_empty() {
                return Err(OutboundClientBuildError::EmptyCertificateBundle);
            }
            if certificates.len() > MAXIMUM_TRUSTED_ROOT_CERTIFICATES {
                return Err(OutboundClientBuildError::TooManyCertificates);
            }
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
            builder = builder.tls_built_in_root_certs(false).https_only(true);
        }
        // The name `localhost` is pinned to the loopback addresses, so no resolver
        // is asked for it and a cleartext credential sent to it cannot leave the
        // host. The port 0 takes the port of each request URL.
        builder = builder.resolve_to_addrs(
            LOCALHOST_NAME,
            &[
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            ],
        );
        if let Some((host, addrs)) = self.resolved_host {
            builder = builder.resolve_to_addrs(&host, &addrs);
        }
        if let Some((selected, lookup)) = self.destination {
            selected
                .validate_literal_host()
                .map_err(|_| OutboundClientBuildError::DestinationAddressDenied)?;
            // An https selection never sends in clear: a plain-http URL the
            // caller hands the client fails before anything is resolved or
            // dialled, whatever its host.
            if selected.profile() == destination::DestinationProfile::ProductionHttps {
                builder = builder.https_only(true);
            }
            builder = builder.dns_resolver(std::sync::Arc::new(select::SelectedResolver::new(
                selected, lookup,
            )));
        }
        builder
            .build()
            .map_err(|_| OutboundClientBuildError::InvalidOptions)
    }

    /// Build a reqwest client.
    ///
    /// The spec exposes an infallible return type. With the limited options
    /// above, construction failures indicate a programming error.
    ///
    /// # Panics
    ///
    /// Panics where [`Self::try_build`] fails. A destination set with
    /// [`Self::destination`] comes from configuration and can be refused, so
    /// it is built with the fallible [`DestinationClientBuilder::try_build`].
    #[must_use]
    pub fn build(self) -> reqwest::Client {
        self.try_build()
            .expect("registry platform outbound client options are valid")
    }
}

/// A client builder confined to one selected destination, from
/// [`OutboundClientBuilder::destination`]. It builds only a
/// [`DestinationClient`], never a raw client.
#[derive(Clone, Debug)]
pub struct DestinationClientBuilder {
    builder: OutboundClientBuilder,
    selected: select::SelectedDestination,
}

impl DestinationClientBuilder {
    /// Trust exactly this PEM certificate-authority bundle instead of
    /// platform roots, as [`OutboundClientBuilder::trusted_root_certificates`].
    #[must_use]
    pub fn trusted_root_certificates(mut self, pem_bundle: impl Into<Vec<u8>>) -> Self {
        self.builder = self.builder.trusted_root_certificates(pem_bundle);
        self
    }

    /// Build the client under every rule [`OutboundClientBuilder::destination`]
    /// names.
    ///
    /// # Errors
    ///
    /// [`OutboundClientBuildError`] when the options or the selection refuse
    /// a client, such as a private plain-text selection.
    pub fn try_build(self) -> Result<DestinationClient, OutboundClientBuildError> {
        Ok(DestinationClient {
            client: self.builder.try_build()?,
            selected: self.selected,
        })
    }
}

/// A hardened client confined to one selected destination. It sends a
/// request only when the request's URL has the selection's own scheme, host
/// and port and any `Host` header names that same host and port, and hands
/// out no raw client, so a credential its caller adds reaches no other
/// origin, neither another socket nor another virtual host behind the
/// selected one.
#[derive(Clone)]
pub struct DestinationClient {
    client: reqwest::Client,
    selected: select::SelectedDestination,
}

impl DestinationClient {
    /// Send `request` when its URL has the selection's own origin and no user
    /// information, and any `Host` header names the selection's authority.
    ///
    /// # Errors
    ///
    /// [`DestinationClientError::OriginNotSelected`] for any other origin or
    /// URL user information and
    /// [`DestinationClientError::HostNotSelected`] for a `Host` header that
    /// names another authority, or for more than one `Host` header, both
    /// before anything is resolved or dialled, and
    /// [`DestinationClientError::Request`] when the request fails.
    pub async fn execute(
        &self,
        request: reqwest::Request,
    ) -> Result<reqwest::Response, DestinationClientError> {
        if !self.selected.admits_url(request.url()) {
            return Err(DestinationClientError::OriginNotSelected);
        }
        let mut hosts = request.headers().get_all(reqwest::header::HOST).iter();
        if let Some(host) = hosts.next() {
            let admitted = hosts.next().is_none()
                && host
                    .to_str()
                    .is_ok_and(|host| self.selected.admits_authority(host));
            if !admitted {
                return Err(DestinationClientError::HostNotSelected);
            }
        }
        self.client
            .execute(request)
            .await
            .map_err(DestinationClientError::Request)
    }
}

impl std::fmt::Debug for DestinationClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DestinationClient")
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

/// Why a [`DestinationClient`] did not send a request.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DestinationClientError {
    /// The request's URL carries user information or has a different origin.
    #[error("the request is not addressed to the selected destination's origin")]
    OriginNotSelected,
    /// The request's `Host` header names an authority other than the
    /// selection's own.
    #[error("the request's Host header is not the selected destination's authority")]
    HostNotSelected,
    /// The request was sent and failed.
    #[error("the request to the selected destination failed")]
    Request(#[source] reqwest::Error),
}

/// Fixed, value-free failure building a hardened outbound client.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundClientBuildError {
    #[error("the pinned certificate authority bundle exceeds the accepted byte bound")]
    CertificateBundleTooLarge,
    #[error("the pinned certificate authority bundle is not readable PEM")]
    InvalidCertificateBundle,
    #[error("the pinned certificate authority bundle carries no certificate")]
    EmptyCertificateBundle,
    #[error("the pinned certificate authority bundle carries too many certificates")]
    TooManyCertificates,
    #[error("a configured certificate authority bundle requires https")]
    ConfiguredRootsRequireHttps,
    #[error("the outbound client options are not usable")]
    InvalidOptions,
    #[error("the destination address is not admitted by its selected transport")]
    DestinationAddressDenied,
    #[error(
        "a client carries credentials, and the destination is selected for private plain text"
    )]
    CredentialRequiresProtectedTransport,
    #[error("a different TLS provider is already installed in this process")]
    TlsProvider,
}

impl OutboundClientBuildError {
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::CertificateBundleTooLarge => {
                "the pinned certificate authority bundle exceeds the accepted byte bound"
            }
            Self::InvalidCertificateBundle => {
                "the pinned certificate authority bundle is not readable PEM"
            }
            Self::EmptyCertificateBundle => {
                "the pinned certificate authority bundle carries no certificate"
            }
            Self::TooManyCertificates => {
                "the pinned certificate authority bundle carries too many certificates"
            }
            Self::ConfiguredRootsRequireHttps => "a configured certificate authority bundle requires https",
            Self::InvalidOptions => "the outbound client options are not usable",
            Self::DestinationAddressDenied => {
                "the destination address is not admitted by its selected transport"
            }
            Self::CredentialRequiresProtectedTransport => {
                "a client carries credentials, and the destination is selected for private plain text"
            }
            Self::TlsProvider => "a different TLS provider is already installed in this process",
        }
    }
}

/// Errors returned by [`read_bounded`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BoundedReadError {
    /// The response advertised a body larger than the caller's limit.
    #[error("response content-length {content_length} exceeds limit {max_bytes}")]
    ContentLengthExceeded { content_length: u64, max_bytes: u64 },
    /// Streaming chunks exceeded the caller's limit.
    #[error("response body exceeds limit {max_bytes}")]
    BodyTooLarge { max_bytes: u64 },
    /// Accumulating chunk lengths overflowed.
    #[error("response body length overflowed")]
    LengthOverflow,
    /// The HTTP client failed while reading the body.
    #[error("failed to read response body: {0}")]
    Transport(#[from] reqwest::Error),
}

/// Read a response body into memory while enforcing a byte cap.
pub async fn read_bounded(
    mut resp: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, BoundedReadError> {
    if let Some(content_length) = resp.content_length() {
        if content_length > max_bytes {
            return Err(BoundedReadError::ContentLengthExceeded {
                content_length,
                max_bytes,
            });
        }
    }

    let capacity = usize::try_from(max_bytes.min(8192)).unwrap_or(8192);
    let mut body = Vec::with_capacity(capacity);
    let mut len = 0_u64;
    while let Some(chunk) = resp.chunk().await? {
        let chunk_len = u64::try_from(chunk.len()).map_err(|_| BoundedReadError::LengthOverflow)?;
        len = len
            .checked_add(chunk_len)
            .ok_or(BoundedReadError::LengthOverflow)?;
        if len > max_bytes {
            return Err(BoundedReadError::BodyTooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// URL construction helpers.
pub mod url {
    use thiserror::Error;

    /// Errors returned by [`append_path_segments`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
    #[non_exhaustive]
    pub enum UrlError {
        /// The base URL cannot carry path segments.
        #[error("base URL cannot be a base for path segments")]
        CannotBeABase,
        /// Empty path segments are ambiguous and are not appended.
        #[error("path segment must not be empty")]
        EmptySegment,
        /// Dot segments would change path semantics after normalization.
        #[error("path segment must not be '.' or '..'")]
        DotSegment,
    }

    /// Append already-separated path segments to a base URL.
    ///
    /// Segments are passed through `url`'s path serializer, which percent
    /// encodes delimiters such as `/`, `?`, and `#` inside a segment.
    pub fn append_path_segments(
        base: &reqwest::Url,
        segments: &[&str],
    ) -> Result<reqwest::Url, UrlError> {
        if segments.is_empty() {
            return Ok(base.clone());
        }

        for segment in segments {
            if segment.is_empty() {
                return Err(UrlError::EmptySegment);
            }
            if matches!(*segment, "." | "..") {
                return Err(UrlError::DotSegment);
            }
        }

        let mut out = base.clone();
        out.path_segments_mut()
            .map_err(|_| UrlError::CannotBeABase)?
            .pop_if_empty()
            .extend(segments.iter().copied());
        Ok(out)
    }
}

/// Policy for validating outbound fetch URLs before a request is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchUrlPolicy {
    pub allowed_schemes: Vec<String>,
    pub allow_localhost: bool,
    /// Permit plain HTTP only when every resolved address is private.
    pub allow_http_private_network: bool,
    /// Permit plain HTTP beyond loopback. Callers expose this only through an
    /// explicit operator opt-in because neither public nor private transports
    /// protect credentials or key material from an on-path observer.
    pub allow_http_non_loopback: bool,
    pub deny_private_ranges: bool,
    pub deny_cloud_metadata: bool,
}

impl FetchUrlPolicy {
    /// Production default: HTTPS only, no localhost, no private/link-local
    /// ranges, and no cloud metadata endpoints.
    #[must_use]
    pub fn strict() -> Self {
        Self {
            allowed_schemes: vec!["https".to_string()],
            allow_localhost: false,
            allow_http_private_network: false,
            allow_http_non_loopback: false,
            deny_private_ranges: true,
            deny_cloud_metadata: true,
        }
    }

    /// HTTPS, or plain HTTP to a loopback host. Valid in every posture.
    /// Non-loopback private ranges and cloud metadata endpoints stay denied.
    #[must_use]
    pub fn https_or_loopback() -> Self {
        Self {
            allowed_schemes: vec!["http".to_string(), "https".to_string()],
            allow_localhost: true,
            allow_http_private_network: false,
            allow_http_non_loopback: false,
            deny_private_ranges: true,
            deny_cloud_metadata: true,
        }
    }

    /// Validate an outbound URL against this policy.
    ///
    /// This compatibility helper proves only that the URL is acceptable at the
    /// moment validation runs. It resolves DNS but discards the DNS evidence, so
    /// it must not be used as the sole guard for a later outbound request. Use
    /// [`Self::validate_dns_pinned_for_immediate_fetch`] and
    /// [`ValidatedFetchUrl::immediate_get`] for SSRF-sensitive fetches.
    #[deprecated(
        note = "use validate_dns_pinned_for_immediate_fetch and send from the returned ValidatedFetchUrl"
    )]
    pub fn validate(&self, url: &reqwest::Url) -> Result<(), FetchUrlError> {
        self.validate_dns_pinned_for_immediate_fetch(url)
            .map(|_| ())
    }

    /// Validate an outbound URL and return DNS evidence for a pinned request.
    ///
    /// Callers should send a request from the returned [`ValidatedFetchUrl`]
    /// immediately. This method name is intentionally explicit because the
    /// security guarantee depends on using the pinned request builder.
    pub fn validate_dns_pinned_for_immediate_fetch(
        &self,
        url: &reqwest::Url,
    ) -> Result<ValidatedFetchUrl, FetchUrlError> {
        if !self
            .allowed_schemes
            .iter()
            .any(|scheme| scheme.eq_ignore_ascii_case(url.scheme()))
        {
            return Err(FetchUrlError::SchemeDenied {
                scheme: url.scheme().to_string(),
            });
        }

        if select::has_url_userinfo(url) {
            return Err(FetchUrlError::UserInfoDenied);
        }

        let host = url.host().ok_or(FetchUrlError::MissingHost)?;
        let resolved_addrs = resolve_host(url)?;
        let resolved: Vec<IpAddr> = resolved_addrs.iter().map(|addr| addr.ip()).collect();
        if resolved.is_empty() {
            return Err(FetchUrlError::NoAddresses);
        }

        let localhost_allowed = self.allow_localhost && host_is_allowed_localhost(host, &resolved);

        for ip in &resolved {
            if self.deny_cloud_metadata && is_cloud_metadata_ip(*ip) {
                return Err(FetchUrlError::CloudMetadataDenied { ip: *ip });
            }
            if is_loopback_ip(*ip) && !localhost_allowed {
                return Err(FetchUrlError::LocalhostDenied { ip: *ip });
            }
            if is_unspecified_ip(*ip) {
                return Err(FetchUrlError::PrivateRangeDenied { ip: *ip });
            }
            if self.deny_cloud_metadata && is_link_local_ip(*ip) {
                return Err(FetchUrlError::PrivateRangeDenied { ip: *ip });
            }
            if self.deny_private_ranges
                && is_private_or_link_local_ip(*ip)
                && !(localhost_allowed && is_loopback_ip(*ip))
            {
                return Err(FetchUrlError::PrivateRangeDenied { ip: *ip });
            }
        }

        let transport = match url.scheme() {
            "https" => FetchTransport::VerifiedHttps,
            "http" if localhost_allowed => FetchTransport::Plaintext(PlaintextFetch::Loopback),
            "http" => {
                let private_network_allowed = self.allow_http_private_network
                    && resolved
                        .iter()
                        .all(|ip| is_http_private_network_ip(*ip, !self.deny_cloud_metadata));
                if !(private_network_allowed || self.allow_http_non_loopback) {
                    return Err(FetchUrlError::HttpRequiresLoopback);
                }
                FetchTransport::Plaintext(PlaintextFetch::ReadOnly)
            }
            _ => FetchTransport::Unsupported,
        };

        Ok(ValidatedFetchUrl {
            url: url.clone(),
            resolved_addrs,
            transport,
        })
    }

    /// Validate an outbound URL with a wall-clock bound around DNS resolution.
    ///
    /// This is the async companion to [`Self::validate_dns_pinned_for_immediate_fetch`].
    /// It prevents a slow platform DNS lookup from blocking the caller beyond
    /// the supplied timeout. The blocking resolver task may still finish in the
    /// background after this method returns a timeout error.
    pub async fn validate_for_immediate_fetch_with_timeout(
        &self,
        url: &reqwest::Url,
        timeout: Duration,
    ) -> Result<ValidatedFetchUrl, FetchUrlError> {
        self.validate_dns_pinned_for_immediate_fetch_with_timeout(url, timeout)
            .await
    }

    pub async fn validate_dns_pinned_for_immediate_fetch_with_timeout(
        &self,
        url: &reqwest::Url,
        timeout: Duration,
    ) -> Result<ValidatedFetchUrl, FetchUrlError> {
        let policy = self.clone();
        let url = url.clone();
        tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || {
                policy.validate_dns_pinned_for_immediate_fetch(&url)
            }),
        )
        .await
        .map_err(|_| FetchUrlError::ValidationTimeout { timeout })?
        .map_err(FetchUrlError::ValidationTask)?
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchTransport {
    VerifiedHttps,
    Plaintext(PlaintextFetch),
    // Preserve validation for a custom scheme allowlist. Only HTTP(S) builds.
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaintextFetch {
    Loopback,
    ReadOnly,
}

/// A pinned GET whose method, URL, headers, and body cannot be changed.
///
/// Callers cannot add headers or a body, or extract the underlying builder.
///
/// ```no_run
/// use std::time::Duration;
/// use registry_platform_httputil::ReadOnlyFetch;
///
/// async fn fetch_with_deadline(fetch: ReadOnlyFetch) {
///     let result = fetch.timeout(Duration::from_secs(2)).send().await;
///     assert!(result.is_ok());
/// }
/// ```
///
/// ```compile_fail
/// use registry_platform_httputil::ReadOnlyFetch;
///
/// fn clone_builder(fetch: ReadOnlyFetch) {
///     let _ = fetch.try_clone();
/// }
/// ```
///
/// ```compile_fail,E0599
/// use registry_platform_httputil::ReadOnlyFetch;
///
/// fn add_header(fetch: ReadOnlyFetch) {
///     let _ = fetch.header("x-example", "fixture");
/// }
/// ```
///
/// ```compile_fail,E0599
/// use registry_platform_httputil::ReadOnlyFetch;
///
/// fn add_body(fetch: ReadOnlyFetch) {
///     let _ = fetch.body("fixture");
/// }
/// ```
///
/// ```compile_fail,E0599
/// use registry_platform_httputil::ReadOnlyFetch;
///
/// fn extract_builder(fetch: ReadOnlyFetch) {
///     let _ = fetch.build_split();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use registry_platform_httputil::ReadOnlyFetch;
///
/// fn access_inner_builder(fetch: ReadOnlyFetch) {
///     let _ = fetch.0;
/// }
/// ```
pub struct ReadOnlyFetch(reqwest::RequestBuilder);

impl ReadOnlyFetch {
    /// Override the request timeout, preserving the client's connect timeout.
    #[must_use]
    pub fn timeout(self, timeout: Duration) -> Self {
        Self(self.0.timeout(timeout))
    }

    /// Send the pinned GET.
    pub async fn send(self) -> Result<reqwest::Response, reqwest::Error> {
        self.0.send().await
    }
}

/// URL plus DNS evidence produced by [`FetchUrlPolicy`].
///
/// Requests created from this value use reqwest's per-client DNS override to
/// pin the request host to the exact socket addresses approved during
/// validation. This is intentionally more expensive than reusing a process-wide
/// client, but it closes the DNS-rebinding gap for security-sensitive fetches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedFetchUrl {
    url: reqwest::Url,
    resolved_addrs: Vec<SocketAddr>,
    transport: FetchTransport,
}

impl ValidatedFetchUrl {
    /// The validated URL.
    #[must_use]
    pub fn url(&self) -> &reqwest::Url {
        &self.url
    }

    /// Build an immediate GET request for HTTPS or exact loopback HTTP.
    ///
    /// The returned request builder uses a short-lived client whose resolver is
    /// pinned to the socket addresses accepted by the policy check. Requests use
    /// [`DEFAULT_VALIDATED_FETCH_TIMEOUT`] unless callers override the request
    /// timeout on the returned builder or use [`Self::immediate_get_with_timeout`].
    pub fn immediate_get(&self) -> Result<reqwest::RequestBuilder, FetchUrlError> {
        self.immediate_get_with_timeout(DEFAULT_VALIDATED_FETCH_TIMEOUT)
    }

    /// Build an immediate GET request with an explicit request timeout.
    ///
    /// The timeout is applied to both the short-lived client and the returned
    /// request builder so callers have a clear per-fetch bound even when the
    /// request is sent without further customization.
    pub fn immediate_get_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<reqwest::RequestBuilder, FetchUrlError> {
        self.immediate_request_with_timeout(reqwest::Method::GET, timeout)
    }

    /// Build an immediate GET that trusts `additional_roots` beside the
    /// platform roots.
    ///
    /// For an endpoint served under a private certificate authority that the
    /// deployment names explicitly. The roots are added to the platform roots,
    /// never substituted for them, and certificate verification stays on.
    pub fn immediate_get_with_additional_roots(
        &self,
        timeout: Duration,
        additional_roots: &[reqwest::Certificate],
    ) -> Result<reqwest::RequestBuilder, FetchUrlError> {
        self.validate_configured_roots(!additional_roots.is_empty())?;
        self.require_credential_capable_transport()?;
        self.pinned_request(reqwest::Method::GET, timeout, additional_roots)
    }

    /// Build a pinned GET without caller headers or a body. Explicitly
    /// admitted non-loopback HTTP is available only through read-only fetches.
    pub fn read_only_get(
        &self,
        timeout: Duration,
        additional_roots: &[reqwest::Certificate],
    ) -> Result<ReadOnlyFetch, FetchUrlError> {
        Ok(ReadOnlyFetch(self.pinned_request(
            reqwest::Method::GET,
            timeout,
            additional_roots,
        )?))
    }

    /// Build an immediate POST using the hardened service-client options while
    /// retaining the DNS resolution this value approved.
    ///
    /// Kept crate-private so credential providers can share the platform's CA,
    /// timeout, and User-Agent handling without exposing an API that accepts
    /// unvalidated resolver overrides.
    pub(crate) fn immediate_post_with_outbound_options(
        &self,
        request_timeout: Duration,
        connect_timeout: Duration,
        user_agent: Option<&str>,
        trusted_root_certificates: Option<&[u8]>,
    ) -> Result<reqwest::RequestBuilder, FetchUrlError> {
        self.validate_configured_roots(trusted_root_certificates.is_some())?;
        self.require_credential_capable_transport()?;
        let host = self
            .url
            .host_str()
            .ok_or(FetchUrlError::MissingHost)?
            .to_owned();
        let mut builder = OutboundClientBuilder::new()
            .timeout(request_timeout)
            .connect_timeout(connect_timeout)
            .resolve_to_addrs(host, self.resolved_addrs.clone());
        if let Some(user_agent) = user_agent {
            builder = builder.user_agent(user_agent);
        }
        if let Some(certificates) = trusted_root_certificates {
            builder = builder.trusted_root_certificates(certificates.to_vec());
        }
        match self.transport {
            FetchTransport::VerifiedHttps => {
                let client = OutboundClientBuilder::client_builder()
                    .and_then(|client| builder.try_build_from(client.https_only(true)))
                    .map_err(FetchUrlError::OutboundClientBuild)?;
                Ok(client.post(self.url.clone()).timeout(request_timeout))
            }
            FetchTransport::Plaintext(PlaintextFetch::Loopback) => {
                let client = builder
                    .try_build()
                    .map_err(FetchUrlError::OutboundClientBuild)?;
                Ok(client.post(self.url.clone()).timeout(request_timeout))
            }
            _ => Err(self.scheme_denied()),
        }
    }

    /// Build an immediate request with an explicit request timeout.
    pub fn immediate_request_with_timeout(
        &self,
        method: reqwest::Method,
        timeout: Duration,
    ) -> Result<reqwest::RequestBuilder, FetchUrlError> {
        self.require_credential_capable_transport()?;
        self.pinned_request(method, timeout, &[])
    }

    /// Build an immediate request whose connection has a shorter time than the
    /// request. A peer that never answers then fails as a connect error, which
    /// proves that no request was sent.
    pub fn immediate_request_with_connect_timeout(
        &self,
        method: reqwest::Method,
        timeout: Duration,
        connect_timeout: Duration,
    ) -> Result<reqwest::RequestBuilder, FetchUrlError> {
        self.require_credential_capable_transport()?;
        self.pinned_request_connecting_within(method, timeout, connect_timeout, &[])
    }

    fn pinned_request(
        &self,
        method: reqwest::Method,
        timeout: Duration,
        additional_roots: &[reqwest::Certificate],
    ) -> Result<reqwest::RequestBuilder, FetchUrlError> {
        self.pinned_request_connecting_within(method, timeout, timeout, additional_roots)
    }

    fn pinned_request_connecting_within(
        &self,
        method: reqwest::Method,
        timeout: Duration,
        connect_timeout: Duration,
        additional_roots: &[reqwest::Certificate],
    ) -> Result<reqwest::RequestBuilder, FetchUrlError> {
        self.validate_configured_roots(!additional_roots.is_empty())?;
        let host = self
            .url
            .host_str()
            .ok_or(FetchUrlError::MissingHost)?
            .to_string();
        let builder = try_reqwest_client_builder()
            .map_err(|_| FetchUrlError::OutboundClientBuild(OutboundClientBuildError::TlsProvider))?
            .timeout(timeout)
            .connect_timeout(connect_timeout.min(DEFAULT_VALIDATED_FETCH_CONNECT_TIMEOUT))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .resolve_to_addrs(&host, &self.resolved_addrs);
        match self.transport {
            FetchTransport::VerifiedHttps if self.url.scheme() == "https" => {
                let mut builder = builder.https_only(true);
                for root in additional_roots {
                    builder = builder.add_root_certificate(root.clone());
                }
                let client = builder.build().map_err(FetchUrlError::ClientBuild)?;
                Ok(client.request(method, self.url.clone()).timeout(timeout))
            }
            FetchTransport::Plaintext(plaintext) if self.url.scheme() == "http" => {
                let method = match plaintext {
                    PlaintextFetch::Loopback => method,
                    PlaintextFetch::ReadOnly if method == reqwest::Method::GET => method,
                    PlaintextFetch::ReadOnly => return Err(FetchUrlError::HttpRequiresLoopback),
                };
                let client = builder.build().map_err(FetchUrlError::ClientBuild)?;
                Ok(client.request(method, self.url.clone()).timeout(timeout))
            }
            _ => Err(self.scheme_denied()),
        }
    }

    fn require_credential_capable_transport(&self) -> Result<(), FetchUrlError> {
        match self.transport {
            FetchTransport::VerifiedHttps if self.url.scheme() == "https" => Ok(()),
            FetchTransport::Plaintext(PlaintextFetch::Loopback) if self.url.scheme() == "http" => {
                Ok(())
            }
            FetchTransport::Plaintext(PlaintextFetch::ReadOnly) if self.url.scheme() == "http" => {
                Err(FetchUrlError::HttpRequiresLoopback)
            }
            _ => Err(self.scheme_denied()),
        }
    }

    fn scheme_denied(&self) -> FetchUrlError {
        FetchUrlError::SchemeDenied {
            scheme: self.url.scheme().to_owned(),
        }
    }

    fn validate_configured_roots(&self, configured: bool) -> Result<(), FetchUrlError> {
        if configured && self.url.scheme() != "https" {
            return Err(FetchUrlError::OutboundClientBuild(
                OutboundClientBuildError::ConfiguredRootsRequireHttps,
            ));
        }
        Ok(())
    }
}

/// Errors returned by [`FetchUrlPolicy::validate`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FetchUrlError {
    /// The URL's scheme is not in the policy allowlist.
    #[error("URL scheme '{scheme}' is not allowed")]
    SchemeDenied { scheme: String },
    /// Fetch URLs must include a host.
    #[error("URL must include a host")]
    MissingHost,
    /// Userinfo is rejected to avoid credential smuggling in URLs.
    #[error("URL userinfo is not allowed")]
    UserInfoDenied,
    /// The URL has no default or explicit port for DNS resolution.
    #[error("URL must include a port or use a scheme with a default port")]
    MissingPort,
    /// DNS lookup failed.
    #[error("DNS lookup failed for host '{host}': {source}")]
    Dns {
        host: String,
        #[source]
        source: std::io::Error,
    },
    /// DNS lookup returned no addresses.
    #[error("DNS lookup returned no addresses")]
    NoAddresses,
    /// Building a pinned client failed.
    #[error("failed to build pinned HTTP client: {0}")]
    ClientBuild(#[source] reqwest::Error),
    /// Building a DNS-pinned credential client from the approved options failed.
    #[error("failed to build pinned outbound client: {0}")]
    OutboundClientBuild(#[source] OutboundClientBuildError),
    /// URL validation exceeded the caller's wall-clock bound.
    #[error("URL validation exceeded timeout {timeout:?}")]
    ValidationTimeout { timeout: Duration },
    /// The blocking validation task failed.
    #[error("URL validation task failed: {0}")]
    ValidationTask(#[source] tokio::task::JoinError),
    /// Localhost was denied by policy.
    #[error("localhost address {ip} is denied")]
    LocalhostDenied { ip: IpAddr },
    /// A private, unspecified, or link-local address was denied by policy.
    #[error("private or link-local address {ip} is denied")]
    PrivateRangeDenied { ip: IpAddr },
    /// A cloud metadata endpoint was denied by policy.
    #[error("cloud metadata address {ip} is denied")]
    CloudMetadataDenied { ip: IpAddr },
    /// Development policy permits HTTP only for loopback targets.
    #[error("http URLs are allowed only for loopback hosts")]
    HttpRequiresLoopback,
    /// An address the destination's selection does not admit.
    #[error("the destination address is not admitted by its selected transport: {0}")]
    DestinationAddressDenied(#[source] destination::DestinationSendError),
    /// A validated fetch was sent and failed.
    #[error("the fetch request failed")]
    Request(#[source] reqwest::Error),
}

fn resolve_host(url: &reqwest::Url) -> Result<Vec<SocketAddr>, FetchUrlError> {
    let port = url
        .port_or_known_default()
        .ok_or(FetchUrlError::MissingPort)?;
    match url.host().ok_or(FetchUrlError::MissingHost)? {
        ::url::Host::Ipv4(ip) => Ok(vec![SocketAddr::new(IpAddr::V4(ip), port)]),
        ::url::Host::Ipv6(ip) => Ok(vec![SocketAddr::new(IpAddr::V6(ip), port)]),
        ::url::Host::Domain(host) => {
            let addrs = (host, port)
                .to_socket_addrs()
                .map_err(|source| FetchUrlError::Dns {
                    host: host.to_string(),
                    source,
                })?
                .collect();
            Ok(addrs)
        }
    }
}

fn host_is_allowed_localhost(host: ::url::Host<&str>, resolved: &[IpAddr]) -> bool {
    match host {
        ::url::Host::Ipv4(ip) => loopback::loopback_address(IpAddr::V4(ip)),
        ::url::Host::Ipv6(ip) => loopback::loopback_address(IpAddr::V6(ip)),
        ::url::Host::Domain(name) => {
            loopback::loopback_host(name).is_some_and(|claim| claim.pinned_by(resolved))
        }
    }
}

/// Canonical set of cloud instance-metadata addresses denied by SSRF policy.
///
/// The list itself lives in `registry-platform-loopback`, the single source of
/// truth for the metadata blocklist; crates that enforce their own
/// outbound-fetch guards call this or that, never a private copy that can
/// drift. IPv4-mapped IPv6 forms are normalized before comparison.
pub fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    loopback::cloud_metadata_address(ip)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    loopback::loopback_address(ip)
}

fn is_private_or_link_local_ip(ip: IpAddr) -> bool {
    match normalize_ipv4_mapped(ip) {
        IpAddr::V4(ip) => {
            ip.is_private() || ip.is_link_local() || ip.is_loopback() || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || is_ipv6_unicast_link_local(ip)
        }
    }
}

fn is_http_private_network_ip(ip: IpAddr, allow_link_local: bool) -> bool {
    match normalize_ipv4_mapped(ip) {
        IpAddr::V4(ip) => ip.is_private() || (allow_link_local && ip.is_link_local()),
        IpAddr::V6(ip) => {
            ip.is_unique_local() || (allow_link_local && is_ipv6_unicast_link_local(ip))
        }
    }
}

fn is_link_local_ip(ip: IpAddr) -> bool {
    match normalize_ipv4_mapped(ip) {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => is_ipv6_unicast_link_local(ip),
    }
}

fn is_unspecified_ip(ip: IpAddr) -> bool {
    match normalize_ipv4_mapped(ip) {
        IpAddr::V4(ip) => ip.is_unspecified(),
        IpAddr::V6(ip) => ip.is_unspecified(),
    }
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as the IPv4 address it
/// carries; every other address unchanged. Address classification applies
/// this first so a mapped private or loopback address is judged as IPv4.
#[must_use]
pub fn normalize_ipv4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        IpAddr::V4(ip) => IpAddr::V4(ip),
    }
}

fn is_ipv6_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)]

    use std::process::Command;

    use super::*;

    #[test]
    fn ipv4_mapped_addresses_normalise_to_ipv4_and_others_are_unchanged() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let mapped: Ipv6Addr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(
            normalize_ipv4_mapped(IpAddr::V6(mapped)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
        let mapped_loopback: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(
            normalize_ipv4_mapped(IpAddr::V6(mapped_loopback)),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        let plain_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(normalize_ipv4_mapped(plain_v4), plain_v4);
        for text in ["::1", "2001:db8::1", "::", "::10.0.0.1", "64:ff9b::a00:1"] {
            let ip: IpAddr = text.parse().unwrap();
            assert_eq!(normalize_ipv4_mapped(ip), ip, "{text}");
        }
    }
    use axum::{
        body::Body,
        http::{header, HeaderValue, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use proptest::prelude::*;
    use tokio::net::{TcpListener, TcpSocket};

    async fn serve(router: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("read listener addr");
        tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve test app");
        });
        format!("http://{addr}")
    }

    async fn serve_with_addr(router: Router) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("read listener addr");
        tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve test app");
        });
        addr
    }

    /// A TLS listener on loopback whose certificate a private certificate
    /// authority signed, answering every request with `private-ca`. Returns
    /// its address and the authority's certificate.
    async fn serve_under_private_ca() -> (SocketAddr, reqwest::Certificate, String) {
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let mut authority =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("private CA parameters");
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority_key = rcgen::KeyPair::generate().expect("private CA key");
        let authority_certificate = authority
            .self_signed(&authority_key)
            .expect("private CA certificate");
        let server_key = rcgen::KeyPair::generate().expect("server key");
        let server = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .expect("server parameters")
            .signed_by(
                &server_key,
                &rcgen::Issuer::from_params(&authority, &authority_key),
            )
            .expect("the private CA signs the server certificate");
        let server_config = tokio_rustls::rustls::ServerConfig::builder_with_provider(
            registry_platform_crypto::tls::provider(),
        )
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![server.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .expect("TLS server configuration");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind TLS test server");
        let addr = listener.local_addr().expect("TLS test server address");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut request = Vec::new();
                    let mut chunk = [0_u8; 512];
                    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => request.extend_from_slice(&chunk[..read]),
                        }
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nprivate-ca",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(authority_certificate.der().as_ref());
        let authority_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            encoded
                .as_bytes()
                .chunks(64)
                .map(|line| std::str::from_utf8(line).expect("base64 is UTF-8"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let authority = reqwest::Certificate::from_der(authority_certificate.der())
            .expect("the private CA certificate parses");
        (addr, authority, authority_pem)
    }

    #[tokio::test]
    async fn a_pinned_get_trusts_a_private_ca_only_when_it_is_named() {
        let (addr, authority, _) = serve_under_private_ca().await;
        let url = reqwest::Url::parse(&format!("https://{addr}/keys")).expect("target URL");
        let validated = FetchUrlPolicy::https_or_loopback()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("loopback HTTPS target");

        validated
            .immediate_get_with_timeout(Duration::from_secs(5))
            .expect("pinned request")
            .send()
            .await
            .expect_err("a certificate a private CA signed is refused by default");

        let response = validated
            .immediate_get_with_additional_roots(Duration::from_secs(5), &[authority])
            .expect("pinned request trusting the private CA")
            .send()
            .await
            .expect("a certificate the named private CA signed is accepted");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.expect("response body"), "private-ca");
    }

    #[tokio::test]
    async fn https_only_credential_post_client_refuses_http_before_connecting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        listener.set_nonblocking(true).expect("set nonblocking");
        let address = listener.local_addr().expect("listener address");
        let https_url =
            reqwest::Url::parse(&format!("https://{address}/token")).expect("HTTPS URL");
        let http_url = reqwest::Url::parse(&format!("http://{address}/token")).expect("HTTP URL");
        let validated = FetchUrlPolicy::https_or_loopback()
            .validate_dns_pinned_for_immediate_fetch(&https_url)
            .expect("HTTPS loopback is allowed");
        let timeout = Duration::from_secs(1);
        let (client, request) = validated
            .immediate_post_with_outbound_options(timeout, timeout, None, None)
            .expect("HTTPS credential POST builder")
            .build_split();
        let request = request.expect("HTTPS credential POST builds");
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(request.url(), &https_url);

        let error = client
            .post(http_url)
            .send()
            .await
            .expect_err("HTTPS-only client refuses a credential-free HTTP POST");
        assert!(error.is_builder(), "{error:?}");
        assert!(matches!(
            listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    #[tokio::test]
    async fn plaintext_tls_roots_are_refused_by_selected_fetch_and_unselected_clients() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let (tls_address, root, root_pem) = serve_under_private_ca().await;
        let mut private_policy = FetchUrlPolicy::https_or_loopback();
        private_policy.allow_http_private_network = true;
        private_policy.deny_private_ranges = false;
        let private_url = reqwest::Url::parse("http://10.0.0.1/resource").unwrap();
        let private_read = private_policy
            .validate_dns_pinned_for_immediate_fetch(&private_url)
            .expect("a read-only request is allowed");
        assert!(private_read
            .read_only_get(Duration::from_secs(1), &[])
            .is_ok());
        assert!(private_read
            .read_only_get(Duration::from_secs(1), std::slice::from_ref(&root))
            .is_err());
        let hits = Arc::new(AtomicUsize::new(0));
        let listener_hits = Arc::clone(&hits);
        let base = serve(Router::new().route(
            "/target",
            get(move || {
                let hits = Arc::clone(&listener_hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "ok"
                }
            }),
        ))
        .await;
        let url = reqwest::Url::parse(&format!("{base}/target")).unwrap();
        let selected = select::select_destination(&url, None, &[]).unwrap();
        assert_eq!(
            OutboundClientBuilder::new()
                .destination(&selected)
                .trusted_root_certificates(root_pem.as_bytes())
                .try_build()
                .unwrap_err(),
            OutboundClientBuildError::ConfiguredRootsRequireHttps,
        );
        let validated = FetchUrlPolicy::https_or_loopback()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .unwrap();
        assert!(matches!(
            validated.immediate_get_with_additional_roots(
                Duration::from_secs(1),
                std::slice::from_ref(&root)
            ),
            Err(FetchUrlError::OutboundClientBuild(
                OutboundClientBuildError::ConfiguredRootsRequireHttps
            )),
        ));
        assert!(matches!(
            validated.immediate_post_with_outbound_options(
                Duration::from_secs(1),
                Duration::from_secs(1),
                None,
                Some(root_pem.as_bytes())
            ),
            Err(FetchUrlError::OutboundClientBuild(
                OutboundClientBuildError::ConfiguredRootsRequireHttps
            )),
        ));
        let tls_url = reqwest::Url::parse(&format!("https://{tls_address}/target")).unwrap();
        let tls_fetch = FetchUrlPolicy::https_or_loopback()
            .validate_dns_pinned_for_immediate_fetch(&tls_url)
            .unwrap();
        let (fetch_client, fetch_request) = tls_fetch
            .immediate_get_with_additional_roots(Duration::from_secs(1), &[root])
            .unwrap()
            .build_split();
        assert!(fetch_request.is_ok());
        assert!(fetch_client
            .get(url.clone())
            .send()
            .await
            .unwrap_err()
            .is_builder());

        let client = OutboundClientBuilder::new()
            .trusted_root_certificates(root_pem.into_bytes())
            .try_build()
            .unwrap();
        assert!(client.get(url).send().await.unwrap_err().is_builder());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn ssl_cert_file_is_loaded_by_the_native_root_client_in_an_isolated_process() {
        if std::env::var_os("REGISTRY_NATIVE_CA_CHILD").is_some() {
            return;
        }
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg("tests::ssl_cert_file_is_loaded_by_the_native_root_client_child")
            .arg("--nocapture")
            .env("REGISTRY_NATIVE_CA_CHILD", "1")
            .status()
            .expect("spawn isolated native-root test");
        assert!(status.success());
    }

    #[tokio::test]
    async fn ssl_cert_file_is_loaded_by_the_native_root_client_child() {
        if std::env::var_os("REGISTRY_NATIVE_CA_CHILD").is_none() {
            return;
        }
        let (addr, _, authority_pem) = serve_under_private_ca().await;
        let bundle = std::env::temp_dir().join(format!(
            "registry-native-ca-{}-canary.pem",
            std::process::id()
        ));
        std::fs::write(&bundle, authority_pem).expect("write mounted CA bundle");
        std::env::set_var("SSL_CERT_FILE", &bundle);

        let url = reqwest::Url::parse(&format!("https://{addr}/keys")).expect("target URL");
        let response = FetchUrlPolicy::https_or_loopback()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("loopback HTTPS target")
            .immediate_get_with_timeout(Duration::from_secs(5))
            .expect("pinned native-root request")
            .send()
            .await
            .expect("SSL_CERT_FILE private CA is accepted");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.expect("response body"), "private-ca");
        std::fs::remove_file(bundle).expect("remove temporary CA bundle");
    }

    #[tokio::test]
    async fn outbound_client_does_not_follow_redirects() {
        let base = serve(
            Router::new()
                .route(
                    "/redirect",
                    get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/target")]) }),
                )
                .route("/target", get(|| async { "followed" })),
        )
        .await;

        let client = OutboundClientBuilder::new().build();
        let response = client
            .get(format!("{base}/redirect"))
            .send()
            .await
            .expect("request succeeds");
        assert_eq!(response.status(), StatusCode::FOUND);
    }

    /// Serve one route on `address` and return its URL with the host name
    /// `localhost` and the bound port.
    async fn serve_on(address: &str) -> String {
        let (listener, port, reservation) = loop {
            let listener = TcpListener::bind(address).await.expect("bind test server");
            let addr = listener.local_addr().expect("read listener addr");
            if addr.is_ipv4() {
                break (listener, addr.port(), None);
            }
            // The localhost pin tries IPv4 first. Reserve that port without
            // listening so another test server cannot accept the connection.
            let socket = TcpSocket::new_v4().expect("create IPv4 socket");
            match socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, addr.port()))) {
                Ok(()) => break (listener, addr.port(), Some(socket)),
                Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(err) => panic!("reserve IPv4 port: {err}"),
            }
        };
        let router = Router::new().route("/", get(|| async { "ok" }));
        tokio::spawn(async move {
            let _reservation = reservation;
            axum::serve(listener, router).await.expect("serve");
        });
        format!("http://localhost:{port}/")
    }

    async fn reaches(client: &reqwest::Client, url: &str) -> bool {
        match client.get(url).send().await {
            Ok(response) => response.status() == StatusCode::OK,
            Err(_) => false,
        }
    }

    #[tokio::test]
    async fn the_ipv6_test_server_reserves_its_port_on_ipv4() {
        let url = serve_on("[::1]:0").await;
        let port = reqwest::Url::parse(&url).unwrap().port().unwrap();
        let address = (Ipv4Addr::LOCALHOST, port);
        assert_eq!(
            TcpListener::bind(address).await.unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        // A bound, non-listening socket can time out on macOS. Linux refuses immediately.
        #[cfg(target_os = "linux")]
        assert_eq!(
            tokio::net::TcpStream::connect(address)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::ConnectionRefused
        );
    }

    #[tokio::test]
    async fn an_override_with_port_zero_follows_the_url_port_and_only_the_listed_addresses() {
        let v4_only = serve_on("127.0.0.1:0").await;
        let v6_only = serve_on("[::1]:0").await;
        let pinned_v4 = OutboundClientBuilder::new()
            .resolve_to_addrs(
                "localhost".to_string(),
                vec!["127.0.0.1:0".parse().unwrap()],
            )
            .try_build()
            .expect("client");
        assert!(
            reaches(&pinned_v4, &v4_only).await,
            "port 0 takes the URL port"
        );
        assert!(
            !reaches(&pinned_v4, &v6_only).await,
            "an address outside the override is never tried"
        );
    }

    #[tokio::test]
    async fn the_service_client_reaches_localhost_on_either_loopback_family() {
        let v4_only = serve_on("127.0.0.1:0").await;
        let v6_only = serve_on("[::1]:0").await;
        let client = OutboundClientBuilder::new().try_build().expect("client");
        assert!(reaches(&client, &v4_only).await, "IPv4-only listener");
        assert!(reaches(&client, &v6_only).await, "IPv6-only listener");
    }

    /// Answers every name, `localhost` included, with an address off this
    /// machine, as a hosts-file override or a hostile resolver could.
    struct OffHostResolver {
        asked_for_localhost: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl reqwest::dns::Resolve for OffHostResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            if name.as_str().eq_ignore_ascii_case(LOCALHOST_NAME) {
                self.asked_for_localhost
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let off_host: reqwest::dns::Addrs =
                Box::new(std::iter::once(SocketAddr::from(([192, 0, 2, 1], 0))));
            Box::pin(std::future::ready(Ok(off_host)))
        }
    }

    #[tokio::test]
    async fn the_localhost_pin_holds_against_a_resolver_that_answers_off_host() {
        let url = serve_on("127.0.0.1:0").await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let resolver = OffHostResolver {
            asked_for_localhost: std::sync::Arc::clone(&asked),
        };
        let client = OutboundClientBuilder::new()
            .connect_timeout(Duration::from_millis(500))
            .try_build_from(reqwest_client_builder().dns_resolver(std::sync::Arc::new(resolver)))
            .expect("client");
        assert!(
            reaches(&client, &url).await,
            "localhost reaches the loopback listener"
        );
        assert!(
            !asked.load(std::sync::atomic::Ordering::SeqCst),
            "the resolver is never asked for localhost"
        );
    }

    /// Answers every name with the listed addresses.
    struct FixedAnswers(Vec<IpAddr>);

    impl reqwest::dns::Resolve for FixedAnswers {
        fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let answers: reqwest::dns::Addrs =
                Box::new(self.0.clone().into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Box::pin(std::future::ready(Ok(answers)))
        }
    }

    fn selection(
        raw: &str,
        declared: Option<select::TransportClass>,
        ranges: &[&str],
    ) -> select::SelectedDestination {
        let ranges: Vec<loopback::PrivateRange> = ranges
            .iter()
            .map(|raw| raw.parse().expect("test range parses"))
            .collect();
        select::select_destination(
            &reqwest::Url::parse(raw).expect("test URL parses"),
            declared,
            &ranges,
        )
        .expect("the destination selects")
    }

    fn selected_client(
        selected: &select::SelectedDestination,
        answers: &[&str],
    ) -> reqwest::Client {
        let answers = answers
            .iter()
            .map(|raw| raw.parse().expect("test address parses"))
            .collect();
        OutboundClientBuilder::new()
            .connect_timeout(Duration::from_millis(500))
            .destination_resolved_by(selected, std::sync::Arc::new(FixedAnswers(answers)))
            .try_build()
            .expect("client")
            .client
    }

    /// The platform refusal a request failed on, found in its error chain.
    fn refusal_in(error: &reqwest::Error) -> Option<destination::DestinationSendError> {
        let mut source = std::error::Error::source(error);
        while let Some(cause) = source {
            if let Some(refusal) = cause.downcast_ref::<destination::DestinationSendError>() {
                return Some(*refusal);
            }
            source = cause.source();
        }
        None
    }

    /// A selected client resolves only its selected name, and dials only
    /// answers the selection admits. Nothing refused is dialled.
    #[tokio::test]
    async fn a_selected_client_dials_only_answers_its_selection_admits() {
        use destination::DestinationSendError::{
            AlwaysDeniedAddress, CloudMetadataDenied, DestinationNameMismatch,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        let address = serve_with_addr(Router::new().route(
            "/",
            get(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { "ok" }
            }),
        ))
        .await;
        let port = address.port();
        let target = format!("https://receiver.test:{port}/");
        let tls = selection(&target, None, &[]);

        for (answers, expected) in [
            (&["169.254.169.254"][..], CloudMetadataDenied),
            (&["127.0.0.1"][..], AlwaysDeniedAddress),
            (&["192.0.2.1", "127.0.0.1"][..], AlwaysDeniedAddress),
        ] {
            let error = selected_client(&tls, answers)
                .get(&target)
                .send()
                .await
                .expect_err("a refused answer refuses the request");
            assert!(error.is_connect(), "{error:?}");
            assert_eq!(refusal_in(&error), Some(expected), "{answers:?}");
        }

        // Another name is refused before it is looked up, whatever its
        // answers. A loopback selection resolves no name at all, so a name
        // answering loopback no longer reaches the loopback server.
        let loopback = selection(&format!("http://localhost:{port}/"), None, &[]);
        for (selected, elsewhere, answer) in [
            (&tls, format!("https://other.test:{port}/"), "192.0.2.1"),
            (
                &loopback,
                format!("http://receiver.test:{port}/"),
                "127.0.0.1",
            ),
        ] {
            let error = selected_client(selected, &[answer])
                .get(&elsewhere)
                .send()
                .await
                .expect_err("another name is refused");
            assert_eq!(
                refusal_in(&error),
                Some(DestinationNameMismatch),
                "{selected:?}"
            );
        }

        // The selected name, as the client presents it, passes: an admitted
        // answer is dialled. Nothing listens at the documentation address,
        // so the request fails with no platform refusal.
        let error = selected_client(&tls, &["192.0.2.1"])
            .get(&target)
            .send()
            .await
            .expect_err("nothing listens at the documentation address");
        assert_eq!(refusal_in(&error), None, "{error:?}");

        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nothing refused was dialled"
        );
    }

    /// Answers every name with one private address, recording that it was
    /// asked.
    struct RecordingAnswers(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl reqwest::dns::Resolve for RecordingAnswers {
        fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            let answers: reqwest::dns::Addrs =
                Box::new(std::iter::once(SocketAddr::from(([10, 9, 9, 9], 0))));
            Box::pin(std::future::ready(Ok(answers)))
        }
    }

    /// D2 (b) for the client family: a client built for an https selection
    /// is https-only. A plain-http URL the caller hands it, to the selected
    /// name or to an address literal, fails before anything is resolved or
    /// dialled, so a credential the caller adds never travels in clear.
    #[tokio::test]
    async fn an_https_selected_client_refuses_plain_http_before_any_connect() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        let address = serve_with_addr(Router::new().route(
            "/",
            get(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { "ok" }
            }),
        ))
        .await;
        let port = address.port();
        let asked = std::sync::Arc::new(AtomicBool::new(false));
        let client = OutboundClientBuilder::new()
            .connect_timeout(Duration::from_millis(500))
            .destination_resolved_by(
                &selection(&format!("https://receiver.test:{port}/"), None, &[]),
                std::sync::Arc::new(RecordingAnswers(std::sync::Arc::clone(&asked))),
            )
            .try_build()
            .expect("client")
            .client;
        for url in [
            format!("http://receiver.test:{port}/"),
            format!("http://127.0.0.1:{port}/"),
        ] {
            let error = client
                .get(&url)
                .bearer_auth("bearer-canary")
                .send()
                .await
                .expect_err("plain http is refused");
            assert!(error.is_builder(), "{url}: {error:?}");
            assert_eq!(refusal_in(&error), None, "{url}");
        }
        assert!(!asked.load(Ordering::SeqCst), "nothing is resolved");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing is dialled");
    }

    /// A selected client sends only to its selection's own origin. Handed a
    /// private address literal, which no resolver sees, a loopback
    /// plain-text client refuses the request before anything is dialled, so
    /// the bearer its caller added never leaves the host. The same holds for
    /// any other host, port or scheme, and the selected origin is reached.
    #[tokio::test]
    async fn a_selected_client_sends_only_to_its_selected_origin() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        let address = serve_with_addr(Router::new().route(
            "/target",
            get(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { "ok" }
            }),
        ))
        .await;
        let port = address.port();
        let client = OutboundClientBuilder::new()
            .connect_timeout(Duration::from_millis(500))
            .destination(&selection(&format!("http://127.0.0.1:{port}/"), None, &[]))
            .try_build()
            .expect("a loopback selection builds a client");
        let request = |url: &str| {
            let mut request =
                reqwest::Request::new(reqwest::Method::GET, url.parse().expect("test URL parses"));
            request.headers_mut().insert(
                header::AUTHORIZATION,
                reqwest::header::HeaderValue::from_static("Bearer bearer-canary"),
            );
            request
        };
        for url in [
            format!("http://10.0.0.7:{port}/target"),
            format!("http://100.64.0.7:{port}/target"),
            format!("http://[fd00::7]:{port}/target"),
            format!("http://127.0.0.2:{port}/target"),
            format!("http://localhost:{port}/target"),
            format!("http://127.0.0.1:{}/target", port ^ 1),
            format!("https://127.0.0.1:{port}/target"),
        ] {
            let error = client
                .execute(request(&url))
                .await
                .expect_err("another origin is refused");
            assert!(
                matches!(error, DestinationClientError::OriginNotSelected),
                "{url}: {error:?}"
            );
            assert!(!format!("{error} {error:?}").contains("canary"), "{url}");
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nothing refused was dialled"
        );

        let response = client
            .execute(request(&format!("http://127.0.0.1:{port}/target")))
            .await
            .expect("the selected origin is reached");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_selected_client_refuses_url_user_information_before_resolution() {
        let selected = selection("https://records.example.test/", None, &[]);
        let client = OutboundClientBuilder::new()
            .destination_resolved_by(&selected, std::sync::Arc::new(FixedAnswers(Vec::new())))
            .try_build()
            .expect("the TLS destination builds");
        let mut request_url = selected.url().clone();
        request_url
            .set_username("fixture-user")
            .expect("test URL has a host");
        let error = client
            .execute(reqwest::Request::new(reqwest::Method::GET, request_url))
            .await
            .expect_err("user information is refused");
        assert!(matches!(error, DestinationClientError::OriginNotSelected));
        assert!(!format!("{error:?} {error}").contains("fixture-user"));
    }

    /// The selected client confines the HTTP authority as well as the
    /// socket: a `Host` header naming another authority is refused before
    /// anything is dialled, and a matching one is sent.
    #[tokio::test]
    async fn a_selected_client_sends_only_its_selected_host_header() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        let address = serve_with_addr(Router::new().route(
            "/target",
            get(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { "ok" }
            }),
        ))
        .await;
        let port = address.port();
        let client = OutboundClientBuilder::new()
            .connect_timeout(Duration::from_millis(500))
            .destination(&selection(&format!("http://127.0.0.1:{port}/"), None, &[]))
            .try_build()
            .expect("a loopback selection builds a client");
        let request = |hosts: &[&str]| {
            let url = format!("http://127.0.0.1:{port}/target");
            let mut request =
                reqwest::Request::new(reqwest::Method::GET, url.parse().expect("test URL parses"));
            for host in hosts {
                request.headers_mut().append(
                    header::HOST,
                    reqwest::header::HeaderValue::from_str(host).expect("test host header"),
                );
            }
            request
        };
        let other_port = format!("127.0.0.1:{}", port ^ 1);
        let matching = format!("127.0.0.1:{port}");
        for hosts in [
            &["other.example"][..],
            &["127.0.0.1"][..],
            &[other_port.as_str()][..],
            &[matching.as_str(), "other.example"][..],
        ] {
            let error = client
                .execute(request(hosts))
                .await
                .expect_err("another authority is refused");
            assert!(
                matches!(error, DestinationClientError::HostNotSelected),
                "{hosts:?}: {error:?}"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nothing refused was dialled"
        );

        for hosts in [&[matching.as_str()][..], &[]] {
            let response = client
                .execute(request(hosts))
                .await
                .unwrap_or_else(|error| panic!("{hosts:?}: {error:?}"));
            assert_eq!(response.status(), StatusCode::OK);
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// A `Host` value is read with a bounded grammar, never normalized as a
    /// URL: a DNS name is compared as written (root dot included) without
    /// case, an IPv4 address must be dotted decimal, an IPv6 address is
    /// bracketed and compared as an address, and a port is compared as a
    /// number with an elided port meaning the scheme's default. Any other
    /// spelling is refused, even one a URL parser would normalize to a match.
    #[test]
    fn a_host_header_matches_the_selected_authority_as_an_authority() {
        let named = selection("https://receiver.example/", None, &[]);
        for admitted in [
            "receiver.example",
            "receiver.example:443",
            "RECEIVER.example",
        ] {
            assert!(named.admits_authority(admitted), "{admitted}");
        }
        for refused in [
            "other.example",
            "receiver.example:8443",
            "receiver.example.",
            "user@receiver.example",
            "receiver.example/path",
            "receiver.example?query",
            "receiver.example ",
            "receiver.example\tother",
            "",
        ] {
            assert!(!named.admits_authority(refused), "{refused}");
        }

        // Spellings a URL parser would normalize to the selected host are
        // refused as written: an empty port, a percent-encoded byte, a port
        // with no number, and an IPv4 address not in dotted decimal.
        for refused in [
            "receiver.example:",
            "receiver%2Eexample",
            "%72eceiver.example",
            "receiver.example:+443",
            "receiver.example:0443x",
            "receiver.example:65980",
        ] {
            assert!(!named.admits_authority(refused), "{refused}");
        }
        // A port is compared as a number, however many leading zeros.
        for admitted in ["receiver.example:0443", "receiver.example:000443"] {
            assert!(named.admits_authority(admitted), "{admitted}");
        }
        for refused in [
            "receiver.example:0",
            "receiver.example:000000",
            "receiver.example:65536",
            "receiver.example:0065536",
        ] {
            assert!(!named.admits_authority(refused), "{refused}");
        }

        // A DNS name keeps its root dot, and a last label that is not a
        // number keeps a name a name, so each matches its own spelling.
        let rooted = selection("https://objects.example./", None, &[]);
        for admitted in [
            "objects.example.",
            "OBJECTS.example.",
            "objects.example.:443",
        ] {
            assert!(rooted.admits_authority(admitted), "{admitted}");
        }
        for refused in ["objects.example", "objects.example..", "objects.example.:"] {
            assert!(!rooted.admits_authority(refused), "{refused}");
        }
        let relay = selection("https://objects.0xrelay/", None, &[]);
        assert!(relay.admits_authority("objects.0xrelay"));
        assert!(relay.admits_authority("objects.0xrelay:443"));
        assert!(!relay.admits_authority("objects.0xrelay."));
        // Only one root dot is read: a second terminal dot leaves an empty
        // final label, which no Host may carry, even when the selection is
        // spelled the same way.
        let doubled = selection("https://objects.example../", None, &[]);
        for refused in ["objects.example..", "objects.example..:443"] {
            assert!(!doubled.admits_authority(refused), "{refused}");
        }
        let numeric_doubled = selection("https://127.0.0.1../", None, &[]);
        assert!(!numeric_doubled.admits_authority("127.0.0.1.."));

        let explicit = selection("https://receiver.example:443/", None, &[]);
        assert!(explicit.admits_authority("receiver.example"));
        assert!(explicit.admits_authority("receiver.example:443"));

        let ipv4 = selection("http://127.0.0.1:8080/", None, &[]);
        assert!(ipv4.admits_authority("127.0.0.1:8080"));
        for refused in [
            "0x7f.0.0.1:8080",
            "0x7f.1:8080",
            "2130706433:8080",
            "127.1:8080",
            "0177.0.0.1:8080",
            "127.0.0.01:8080",
            "127.0.0.1.:8080",
            "127.0.0.1:",
            "127.0.0.1",
            "127%2E0.0.1:8080",
        ] {
            assert!(!ipv4.admits_authority(refused), "{refused}");
        }

        let ipv6 = selection("https://[::1]:9443/", None, &[]);
        for admitted in ["[::1]:9443", "[0:0:0:0:0:0:0:1]:9443"] {
            assert!(ipv6.admits_authority(admitted), "{admitted}");
        }
        for refused in [
            "[::1]",
            "::1:9443",
            "[::2]:9443",
            "127.0.0.1:9443",
            "[::1]:",
            "[::1%25lo]:9443",
            "[::1]x:9443",
        ] {
            assert!(!ipv6.admits_authority(refused), "{refused}");
        }
    }

    /// The S3 signer's `Host` for a path-style endpoint written with a root
    /// dot is that name, root dot included. The selected client sends it:
    /// the request fails only at resolution, not at the `Host` check.
    #[tokio::test]
    async fn a_root_dot_name_passes_its_own_signed_host_header() {
        let client = OutboundClientBuilder::new()
            .connect_timeout(Duration::from_millis(200))
            .destination_resolved_by(
                &selection("https://objects.example./", None, &[]),
                std::sync::Arc::new(FixedAnswers(Vec::new())),
            )
            .try_build()
            .expect("a named https selection builds a client");
        let url: reqwest::Url = "https://objects.example./bucket/key"
            .parse()
            .expect("test URL parses");
        let mut request = reqwest::Request::new(reqwest::Method::GET, url.clone());
        request.headers_mut().insert(
            header::HOST,
            reqwest::header::HeaderValue::from_str(url.host_str().expect("a host"))
                .expect("test host header"),
        );
        let error = client
            .execute(request)
            .await
            .expect_err("no address answers the name");
        assert!(
            matches!(error, DestinationClientError::Request(_)),
            "{error:?}"
        );
    }

    /// D2 (b) for the client family: a built client carries any header the
    /// caller adds, so a private plain-text selection never builds one.
    #[test]
    fn a_private_plain_text_selection_never_builds_a_client() {
        for raw in [
            "http://breg:8080/",
            "http://10.1.2.3:8080/",
            "http://[::ffff:10.1.2.3]:8080/",
            "http://[fd00:ec2::254]:8080/",
        ] {
            let selected = selection(
                raw,
                Some(select::TransportClass::PrivateNetworkPlaintext),
                &["10.0.0.0/8", "fd00::/8"],
            );
            assert_eq!(
                OutboundClientBuilder::new()
                    .destination(&selected)
                    .try_build()
                    .unwrap_err(),
                OutboundClientBuildError::CredentialRequiresProtectedTransport,
                "{raw}"
            );
        }
        let error = OutboundClientBuildError::CredentialRequiresProtectedTransport;
        assert_eq!(error.reason(), error.to_string());
        assert!(error.reason().contains("private plain text"), "{error}");
    }

    /// A literal is checked when the client is built, in every spelling.
    /// Over https an explicit loopback literal is admitted (D1), while a
    /// name answering loopback stays refused at resolve.
    #[test]
    fn a_selected_client_checks_its_address_literal_when_built() {
        for raw in [
            "https://169.254.169.254/",
            "https://[::ffff:169.254.169.254]/",
            "https://[64:ff9b::a9fe:a9fe]/",
            "https://[64:ff9b::7f00:1]/",
            "https://0.0.0.0/",
        ] {
            assert_eq!(
                OutboundClientBuilder::new()
                    .destination(&selection(raw, None, &[]))
                    .try_build()
                    .unwrap_err(),
                OutboundClientBuildError::DestinationAddressDenied,
                "{raw}"
            );
        }
        for raw in [
            "http://127.0.0.1:8080/",
            "https://127.0.0.1:8443/",
            "https://[::1]/",
            "https://registry.example.test/",
        ] {
            OutboundClientBuilder::new()
                .destination(&selection(raw, None, &[]))
                .try_build()
                .unwrap_or_else(|error| panic!("{raw}: {error}"));
        }
        let builder = OutboundClientBuilder::new().destination(&selection(
            "https://destination-canary.example.test/",
            None,
            &[],
        ));
        let rendered = format!("{builder:?}");
        assert!(!rendered.contains("destination-canary"), "{rendered}");
        assert!(rendered.contains("ProductionHttps"), "{rendered}");
    }

    /// D3 end to end: a credential-free fetch validated from a selection
    /// sends one GET through its pinned addresses, with the caller's
    /// `Accept` as its only caller header. It hands out no request builder,
    /// so no credential can be added to it.
    #[tokio::test]
    async fn a_selected_fetch_sends_through_its_pinned_request() {
        let base = serve(Router::new().route(
            "/target",
            get(|headers: axum::http::HeaderMap| async move {
                headers
                    .get(header::ACCEPT)
                    .and_then(|accept| accept.to_str().ok())
                    .unwrap_or("no accept")
                    .to_owned()
            }),
        ))
        .await;
        let selected = selection(&format!("{base}/target"), None, &[]);
        let fetch = select::validate_selected_fetch(&selected).expect("a loopback literal");
        assert_eq!(fetch.url(), selected.url());
        let response = fetch
            .get(
                &reqwest::header::HeaderValue::from_static("application/x-test"),
                Duration::from_secs(5),
            )
            .await
            .expect("the pinned GET is sent");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.expect("body"), "application/x-test");
    }

    /// T21 for the client family: a selected client follows no redirect.
    #[tokio::test]
    async fn a_selected_client_does_not_follow_redirects() {
        let base = serve(
            Router::new()
                .route(
                    "/redirect",
                    get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/target")]) }),
                )
                .route("/target", get(|| async { "followed" })),
        )
        .await;
        let client = OutboundClientBuilder::new()
            .destination(&selection(&base, None, &[]))
            .try_build()
            .expect("client")
            .client;
        let response = client
            .get(format!("{base}/redirect"))
            .send()
            .await
            .expect("request succeeds");
        assert_eq!(response.status(), StatusCode::FOUND);
    }

    #[tokio::test]
    async fn the_localhost_pin_holds_for_a_selected_client() {
        let url = serve_on("127.0.0.1:0").await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let resolver = OffHostResolver {
            asked_for_localhost: std::sync::Arc::clone(&asked),
        };
        let client = OutboundClientBuilder::new()
            .connect_timeout(Duration::from_millis(500))
            .destination_resolved_by(&selection(&url, None, &[]), std::sync::Arc::new(resolver))
            .try_build()
            .expect("client")
            .client;
        assert!(reaches(&client, &url).await, "localhost reaches loopback");
        assert!(
            !asked.load(std::sync::atomic::Ordering::SeqCst),
            "the selected resolver is never asked for localhost"
        );
    }

    #[test]
    fn the_localhost_name_is_allowed_only_when_every_answer_is_loopback() {
        let name = ::url::Host::Domain("localhost");
        let other: IpAddr = "10.0.0.1".parse().unwrap();
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(host_is_allowed_localhost(name.clone(), &[v4]));
        assert!(!host_is_allowed_localhost(name.clone(), &[v4, other]));
        assert!(!host_is_allowed_localhost(name, &[]));
        assert!(!host_is_allowed_localhost(
            ::url::Host::Domain("a.localhost"),
            &[v4]
        ));
    }

    #[test]
    fn an_ipv4_mapped_loopback_literal_is_loopback_for_a_dev_fetch_only() {
        let url = reqwest::Url::parse("http://[::ffff:127.0.0.1]:8080/jwks").expect("url parses");
        FetchUrlPolicy::https_or_loopback()
            .validate(&url)
            .expect("a mapped loopback literal is loopback");
        assert!(FetchUrlPolicy::strict().validate(&url).is_err());
    }

    #[test]
    fn outbound_clients_ignore_ambient_proxy_variables_in_an_isolated_process() {
        if std::env::var_os("REGISTRY_HTTP_PROXY_CHILD").is_some() {
            return;
        }
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg("tests::outbound_clients_ignore_ambient_proxy_variables_child")
            .arg("--nocapture")
            .env("REGISTRY_HTTP_PROXY_CHILD", "1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env("NO_PROXY", "")
            .env("http_proxy", "http://127.0.0.1:1")
            .env("https_proxy", "http://127.0.0.1:1")
            .env("all_proxy", "http://127.0.0.1:1")
            .env("no_proxy", "")
            .status()
            .expect("spawn isolated proxy test");
        assert!(status.success());
    }

    #[tokio::test]
    async fn outbound_clients_ignore_ambient_proxy_variables_child() {
        if std::env::var_os("REGISTRY_HTTP_PROXY_CHILD").is_none() {
            return;
        }
        let base = serve(Router::new().route("/target", get(|| async { "direct" }))).await;

        let response = OutboundClientBuilder::new()
            .build()
            .get(format!("{base}/target"))
            .send()
            .await
            .expect("the hardened service client connects directly");
        assert_eq!(response.status(), StatusCode::OK);

        let selected =
            select::select_destination(&reqwest::Url::parse(&base).expect("base URL"), None, &[])
                .expect("a loopback destination selects");
        let response = OutboundClientBuilder::new()
            .destination(&selected)
            .try_build()
            .expect("a selected client builds")
            .client
            .get(format!("{base}/target"))
            .send()
            .await
            .expect("a selected client connects directly");
        assert_eq!(response.status(), StatusCode::OK);

        // T26 with the selected resolver in the path: a client that honoured
        // the proxy variables would dial the proxy and never ask its
        // resolver. This one asks, and the resolver refuses the metadata
        // answer.
        let named = select::select_destination(
            &reqwest::Url::parse("https://receiver.test/").expect("named URL"),
            None,
            &[],
        )
        .expect("a named destination selects");
        let metadata = "169.254.169.254".parse().expect("metadata address");
        let error = OutboundClientBuilder::new()
            .destination_resolved_by(&named, std::sync::Arc::new(FixedAnswers(vec![metadata])))
            .try_build()
            .expect("a selected client builds")
            .client
            .get("https://receiver.test/target")
            .send()
            .await
            .expect_err("the metadata answer is refused");
        assert_eq!(
            refusal_in(&error),
            Some(destination::DestinationSendError::CloudMetadataDenied),
            "{error:?}"
        );

        let url = reqwest::Url::parse(&format!("{base}/target")).expect("target URL");
        let response = FetchUrlPolicy::https_or_loopback()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("development loopback target")
            .immediate_get()
            .expect("pinned request")
            .send()
            .await
            .expect("the exact-target client connects directly");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn outbound_client_rejects_oversized_ca_bundle_before_parsing() {
        let marker = b"canary-certificate-material";
        let mut bundle = vec![b'x'; MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES + 1];
        bundle[..marker.len()].copy_from_slice(marker);
        let error = OutboundClientBuilder::new()
            .trusted_root_certificates(bundle)
            .try_build()
            .expect_err("an oversized pinned CA bundle is refused");
        assert_eq!(error, OutboundClientBuildError::CertificateBundleTooLarge);
        assert!(!error.to_string().contains("canary"));
        assert!(!format!("{error:?}").contains("canary"));
    }

    #[test]
    fn outbound_client_rejects_too_many_ca_certificates() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        use rcgen::{generate_simple_self_signed, CertifiedKey};

        let CertifiedKey { cert, .. } =
            generate_simple_self_signed(vec!["registry.example.test".to_owned()])
                .expect("generate TLS fixture");
        let encoded = STANDARD.encode(cert.der().as_ref());
        let body = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).expect("base64 is UTF-8"))
            .collect::<Vec<_>>()
            .join("\n");
        let certificate =
            format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");
        let bundle = certificate.repeat(MAXIMUM_TRUSTED_ROOT_CERTIFICATES + 1);
        assert!(bundle.len() < MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES);

        let error = OutboundClientBuilder::new()
            .trusted_root_certificates(bundle)
            .try_build()
            .expect_err("an over-count pinned CA bundle is refused");
        assert_eq!(error, OutboundClientBuildError::TooManyCertificates);
        assert!(!error.to_string().contains("BEGIN CERTIFICATE"));
        assert!(!format!("{error:?}").contains("BEGIN CERTIFICATE"));
    }

    #[tokio::test]
    async fn read_bounded_accepts_body_within_limit() {
        let base = serve(Router::new().route("/body", get(|| async { "hello" }))).await;
        let response = crate::reqwest_client()
            .get(format!("{base}/body"))
            .send()
            .await
            .expect("request succeeds");
        let body = read_bounded(response, 5).await.expect("body within limit");
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn read_bounded_rejects_content_length_over_limit() {
        let base = serve(Router::new().route(
            "/body",
            get(|| async {
                ([(header::CONTENT_LENGTH, "6")], Body::from("123456")).into_response()
            }),
        ))
        .await;
        let response = crate::reqwest_client()
            .get(format!("{base}/body"))
            .send()
            .await
            .expect("request succeeds");
        let err = read_bounded(response, 5)
            .await
            .expect_err("content-length over limit rejected");
        assert!(matches!(
            err,
            BoundedReadError::ContentLengthExceeded {
                content_length: 6,
                max_bytes: 5
            }
        ));
    }

    #[tokio::test]
    async fn read_bounded_rejects_stream_over_limit() {
        let base = serve(Router::new().route("/body", get(|| async { "123456" }))).await;
        let response = crate::reqwest_client()
            .get(format!("{base}/body"))
            .send()
            .await
            .expect("request succeeds");
        let err = read_bounded(response, 5)
            .await
            .expect_err("stream over limit rejected");
        assert!(matches!(
            err,
            BoundedReadError::ContentLengthExceeded { .. } | BoundedReadError::BodyTooLarge { .. }
        ));
    }

    #[test]
    fn append_path_segments_percent_encodes_segment_delimiters() {
        let base = reqwest::Url::parse("https://example.test/api").expect("url parses");
        let url = url::append_path_segments(&base, &["datasets", "a/b", "q?x#y"])
            .expect("segments append");
        assert_eq!(
            url.as_str(),
            "https://example.test/api/datasets/a%2Fb/q%3Fx%23y"
        );
    }

    #[test]
    fn append_path_segments_handles_trailing_slash_without_empty_segment() {
        let base = reqwest::Url::parse("https://example.test/api/").expect("url parses");
        let url = url::append_path_segments(&base, &["datasets"]).expect("segments append");
        assert_eq!(url.as_str(), "https://example.test/api/datasets");
    }

    #[test]
    fn append_path_segments_rejects_empty_and_dot_segments() {
        let base = reqwest::Url::parse("https://example.test/api").expect("url parses");
        assert_eq!(
            url::append_path_segments(&base, &[""]),
            Err(url::UrlError::EmptySegment)
        );
        assert_eq!(
            url::append_path_segments(&base, &[".."]),
            Err(url::UrlError::DotSegment)
        );
    }

    #[test]
    fn strict_policy_accepts_https_public_ip_literal() {
        let url = reqwest::Url::parse("https://93.184.216.34/jwks").expect("url parses");
        FetchUrlPolicy::strict()
            .validate(&url)
            .expect("public HTTPS IP accepted");
    }

    #[test]
    fn validated_fetch_url_carries_resolved_ip_evidence() {
        let url = reqwest::Url::parse("https://93.184.216.34/jwks").expect("url parses");
        let validated = FetchUrlPolicy::strict()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("public HTTPS IP accepted");

        assert_eq!(validated.url(), &url);
        assert_eq!(
            validated.resolved_addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );
    }

    #[test]
    fn legacy_validate_keeps_binary_policy_only() {
        let url = reqwest::Url::parse("https://93.184.216.34/jwks").expect("url parses");

        #[allow(deprecated)]
        FetchUrlPolicy::strict()
            .validate(&url)
            .expect("legacy policy helper still validates");
    }

    #[test]
    fn admitted_private_http_exposes_only_the_read_only_request() {
        let mut policy = FetchUrlPolicy::https_or_loopback();
        policy.allow_http_private_network = true;
        policy.deny_private_ranges = false;
        let url = reqwest::Url::parse("http://10.0.0.1/token").expect("URL");
        let validated = policy
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("private HTTP is admitted for reads");
        let timeout = Duration::from_secs(1);

        assert!(validated.immediate_get().is_err());
        assert!(validated
            .immediate_get_with_additional_roots(timeout, &[])
            .is_err());
        assert!(validated
            .immediate_post_with_outbound_options(timeout, timeout, None, None)
            .is_err());
        assert!(validated.read_only_get(timeout, &[]).is_ok());
    }

    /// A listener that takes no more connections, so a further one waits.
    async fn silent_listener() -> (tokio::net::TcpListener, Vec<tokio::net::TcpStream>) {
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket
            .bind("127.0.0.1:0".parse().expect("loopback"))
            .expect("bind");
        let listener = socket.listen(1).expect("listen");
        let address = listener.local_addr().expect("address");
        let mut waiting = Vec::new();
        while let Ok(connected) = tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(address),
        )
        .await
        {
            waiting.push(connected.expect("connect"));
        }
        (listener, waiting)
    }

    #[tokio::test]
    async fn a_connection_with_a_time_of_its_own_fails_before_the_request_does() {
        let (listener, _waiting) = silent_listener().await;
        let url = format!("http://{}/", listener.local_addr().expect("address"));
        let validated = FetchUrlPolicy::https_or_loopback()
            .validate_dns_pinned_for_immediate_fetch(&url.parse().expect("url"))
            .expect("loopback is allowed");
        for seconds in [2, 10, 30] {
            let started = std::time::Instant::now();
            let error = validated
                .immediate_request_with_connect_timeout(
                    reqwest::Method::POST,
                    Duration::from_secs(seconds),
                    Duration::from_millis(300),
                )
                .expect("request")
                .send()
                .await
                .expect_err("nobody answers");
            assert!(error.is_connect(), "{seconds} seconds: {error:?}");
            assert!(started.elapsed() < Duration::from_millis(1_900));
        }
    }

    #[test]
    fn non_loopback_plaintext_cannot_build_credential_capable_requests() {
        let mut policy = FetchUrlPolicy::https_or_loopback();
        policy.allow_http_private_network = true;
        policy.deny_private_ranges = false;
        let timeout = Duration::from_secs(1);

        for (raw, allow_non_loopback) in [
            ("http://10.0.0.1/token", false),
            ("http://93.184.216.34/token", true),
        ] {
            policy.allow_http_non_loopback = allow_non_loopback;
            let url = reqwest::Url::parse(raw).expect("url parses");
            let validated = policy
                .validate_dns_pinned_for_immediate_fetch(&url)
                .expect("explicit policy admits plaintext reads");
            let read = validated
                .read_only_get(timeout, &[])
                .expect("read-only GET builds")
                .0
                .build()
                .expect("request builds");
            assert_eq!(read.method(), reqwest::Method::GET);
            assert_eq!(read.url(), &url);
            assert!(read.headers().is_empty());
            assert!(read.body().is_none());
            assert!(matches!(
                validated.immediate_get(),
                Err(FetchUrlError::HttpRequiresLoopback)
            ));
            assert!(matches!(
                validated.immediate_request_with_timeout(reqwest::Method::POST, timeout),
                Err(FetchUrlError::HttpRequiresLoopback)
            ));
            assert!(matches!(
                validated.immediate_post_with_outbound_options(
                    timeout,
                    timeout,
                    Some("fixture"),
                    None
                ),
                Err(FetchUrlError::HttpRequiresLoopback)
            ));
            assert!(matches!(
                validated.immediate_post_with_outbound_options(
                    timeout,
                    timeout,
                    Some("fixture"),
                    Some(&[])
                ),
                Err(FetchUrlError::OutboundClientBuild(
                    OutboundClientBuildError::ConfiguredRootsRequireHttps
                ))
            ));
        }
    }

    #[test]
    fn validated_https_cannot_be_reused_for_http() {
        let url = reqwest::Url::parse("https://93.184.216.34/").expect("url parses");
        let mut validated = FetchUrlPolicy::strict()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("HTTPS is allowed");
        validated.url.set_scheme("http").expect("scheme changes");
        assert!(validated.immediate_get().is_err());
        let timeout = Duration::from_secs(1);
        assert!(validated
            .immediate_post_with_outbound_options(timeout, timeout, None, None)
            .is_err());
        assert!(validated.read_only_get(timeout, &[]).is_err());
    }

    #[test]
    fn validated_loopback_http_cannot_be_reused_for_https() {
        let url = reqwest::Url::parse("http://127.0.0.1:8080/token").expect("url parses");
        let mut validated = FetchUrlPolicy::https_or_loopback()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("HTTP loopback is allowed");
        validated.url.set_scheme("https").expect("scheme changes");
        let timeout = Duration::from_secs(1);
        assert!(validated
            .immediate_post_with_outbound_options(timeout, timeout, None, None)
            .is_err());
        assert!(validated.read_only_get(timeout, &[]).is_err());
    }

    #[test]
    fn immediate_get_builds_request_from_validated_url() {
        let url = reqwest::Url::parse("https://93.184.216.34/jwks").expect("url parses");
        let validated = FetchUrlPolicy::strict()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("public HTTPS IP accepted");

        let request = validated
            .immediate_get()
            .expect("pinned request builder builds")
            .build()
            .expect("request builds");
        assert_eq!(request.url(), &url);
        assert_eq!(request.timeout(), Some(&DEFAULT_VALIDATED_FETCH_TIMEOUT));
    }

    #[test]
    fn immediate_get_with_timeout_uses_explicit_timeout() {
        let url = reqwest::Url::parse("https://93.184.216.34/jwks").expect("url parses");
        let validated = FetchUrlPolicy::strict()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect("public HTTPS IP accepted");
        let timeout = Duration::from_secs(7);

        let request = validated
            .immediate_get_with_timeout(timeout)
            .expect("pinned request builder builds")
            .build()
            .expect("request builds");
        assert_eq!(request.method(), reqwest::Method::GET);
        assert_eq!(request.timeout(), Some(&timeout));
    }

    #[tokio::test]
    async fn immediate_get_uses_pinned_resolved_socket_address() {
        let addr = serve_with_addr(Router::new().route("/body", get(|| async { "pinned" }))).await;
        let url = reqwest::Url::parse(&format!("http://example.test:{}/body", addr.port()))
            .expect("url parses");
        let validated = ValidatedFetchUrl {
            url,
            resolved_addrs: vec![addr],
            transport: FetchTransport::Plaintext(PlaintextFetch::ReadOnly),
        };

        let response = validated
            .read_only_get(DEFAULT_VALIDATED_FETCH_TIMEOUT, &[])
            .expect("pinned request builds")
            .send()
            .await
            .expect("pinned request reaches test server");
        let body = response.text().await.expect("body reads");

        assert_eq!(body, "pinned");
    }

    #[tokio::test]
    async fn immediate_get_does_not_follow_redirect_to_unvalidated_destination() {
        let addr = serve_with_addr(Router::new().route(
            "/redirect",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://169.254.169.254/latest/meta-data/")],
                )
            }),
        ))
        .await;
        let url = reqwest::Url::parse(&format!("http://example.test:{}/redirect", addr.port()))
            .expect("url parses");
        let validated = ValidatedFetchUrl {
            url,
            resolved_addrs: vec![addr],
            transport: FetchTransport::Plaintext(PlaintextFetch::ReadOnly),
        };

        let response = validated
            .read_only_get(DEFAULT_VALIDATED_FETCH_TIMEOUT, &[])
            .expect("pinned request builds")
            .send()
            .await
            .expect("redirect response returns");

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .expect("location header is preserved"),
            "http://169.254.169.254/latest/meta-data/"
        );
    }

    #[test]
    fn strict_policy_rejects_http_and_local_or_private_targets() {
        for raw in [
            "http://93.184.216.34/jwks",
            "https://127.0.0.1/jwks",
            "https://10.0.0.1/jwks",
            "https://192.168.1.1/jwks",
            "https://172.16.0.1/jwks",
            "https://169.254.1.1/jwks",
            "https://[::1]/jwks",
            "https://[fd00::1]/jwks",
            "https://[fe80::1]/jwks",
            "https://[::ffff:127.0.0.1]/jwks",
        ] {
            let url = reqwest::Url::parse(raw).expect("url parses");
            assert!(
                FetchUrlPolicy::strict().validate(&url).is_err(),
                "strict policy must reject {raw}"
            );
        }
    }

    #[test]
    fn private_network_policy_accepts_http_private_ip_only_when_enabled() {
        let private_url = reqwest::Url::parse("http://10.0.0.1/jwks").expect("url parses");
        let public_url = reqwest::Url::parse("http://93.184.216.34/jwks").expect("url parses");
        let policy = FetchUrlPolicy {
            allowed_schemes: vec!["http".to_string(), "https".to_string()],
            allow_localhost: false,
            allow_http_private_network: true,
            allow_http_non_loopback: false,
            deny_private_ranges: false,
            deny_cloud_metadata: true,
        };

        policy
            .validate(&private_url)
            .expect("private-network HTTP is explicitly accepted");
        let err = policy
            .validate(&public_url)
            .expect_err("public HTTP is still rejected");
        assert!(matches!(err, FetchUrlError::HttpRequiresLoopback));
    }

    #[test]
    fn private_network_policy_still_rejects_cloud_metadata() {
        let url =
            reqwest::Url::parse("http://169.254.169.254/latest/meta-data/").expect("url parses");
        let policy = FetchUrlPolicy {
            allowed_schemes: vec!["http".to_string(), "https".to_string()],
            allow_localhost: false,
            allow_http_private_network: true,
            allow_http_non_loopback: false,
            deny_private_ranges: false,
            deny_cloud_metadata: true,
        };

        let err = policy
            .validate(&url)
            .expect_err("cloud metadata target rejected");
        assert!(matches!(err, FetchUrlError::CloudMetadataDenied { .. }));
    }

    #[test]
    fn private_network_policy_rejects_link_local_without_escape_hatch() {
        let policy = FetchUrlPolicy {
            allowed_schemes: vec!["http".to_string(), "https".to_string()],
            allow_localhost: false,
            allow_http_private_network: true,
            allow_http_non_loopback: false,
            deny_private_ranges: false,
            deny_cloud_metadata: true,
        };

        for raw in [
            "http://169.254.1.1/jwks",
            "https://169.254.1.1/jwks",
            "http://[fe80::1]/jwks",
            "https://[fe80::1]/jwks",
        ] {
            let url = reqwest::Url::parse(raw).expect("url parses");
            let err = match policy.validate(&url) {
                Ok(()) => panic!("link-local target rejected for {raw}"),
                Err(err) => err,
            };
            assert!(
                matches!(err, FetchUrlError::PrivateRangeDenied { .. }),
                "unexpected error for {raw}: {err}"
            );
        }
    }

    #[test]
    fn private_network_policy_can_explicitly_allow_link_local_metadata_targets() {
        let policy = FetchUrlPolicy {
            allowed_schemes: vec!["http".to_string(), "https".to_string()],
            allow_localhost: false,
            allow_http_private_network: true,
            allow_http_non_loopback: false,
            deny_private_ranges: false,
            deny_cloud_metadata: false,
        };

        for raw in [
            "http://169.254.1.1/jwks",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/jwks",
            "http://[fd00:ec2::254]/latest/meta-data/",
        ] {
            let url = reqwest::Url::parse(raw).expect("url parses");
            policy
                .validate(&url)
                .unwrap_or_else(|err| panic!("explicit escape hatch should accept {raw}: {err}"));
        }
    }

    #[test]
    fn private_network_policy_rejects_unspecified_addresses() {
        let policy = FetchUrlPolicy {
            allowed_schemes: vec!["http".to_string(), "https".to_string()],
            allow_localhost: false,
            allow_http_private_network: true,
            allow_http_non_loopback: false,
            deny_private_ranges: false,
            deny_cloud_metadata: false,
        };

        for raw in ["http://0.0.0.0/jwks", "https://[::]/jwks"] {
            let url = reqwest::Url::parse(raw).expect("url parses");
            let err = match policy.validate(&url) {
                Ok(()) => panic!("unspecified target rejected for {raw}"),
                Err(err) => err,
            };
            assert!(
                matches!(err, FetchUrlError::PrivateRangeDenied { .. }),
                "unexpected error for {raw}: {err}"
            );
        }
    }

    #[test]
    fn policy_rejects_cloud_metadata_ipv4_and_ipv6() {
        for raw in [
            "https://169.254.169.254/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://[::ffff:100.100.100.200]/latest/meta-data/",
            "https://[fd00:ec2::254]/latest/meta-data/",
        ] {
            let url = reqwest::Url::parse(raw).expect("url parses");
            let err = FetchUrlPolicy::https_or_loopback()
                .validate(&url)
                .expect_err("metadata target rejected");
            assert!(
                matches!(err, FetchUrlError::CloudMetadataDenied { .. }),
                "unexpected error for {raw}: {err}"
            );
        }
    }

    #[test]
    fn dev_policy_allows_http_only_for_loopback_hosts() {
        for raw in [
            "http://127.0.0.1/jwks",
            "http://127.42.0.1/jwks",
            "http://[::1]/jwks",
            "http://localhost/jwks",
            "http://[::ffff:127.0.0.1]/jwks",
        ] {
            let url = reqwest::Url::parse(raw).expect("url parses");
            FetchUrlPolicy::https_or_loopback()
                .validate(&url)
                .unwrap_or_else(|err| {
                    panic!("https-or-loopback policy should accept {raw}: {err}")
                });
        }

        for raw in [
            "http://93.184.216.34/jwks",
            "http://10.0.0.1/jwks",
            "http://[::ffff:10.0.0.1]/jwks",
            "http://[::ffff:93.184.216.34]/jwks",
            "http://[::ffff:169.254.169.254]/jwks",
            "http://[::ffff:0.0.0.0]/jwks",
        ] {
            let url = reqwest::Url::parse(raw).expect("url parses");
            assert!(
                FetchUrlPolicy::https_or_loopback().validate(&url).is_err(),
                "https-or-loopback policy must reject {raw}"
            );
        }
    }

    #[test]
    fn dev_policy_still_rejects_private_non_loopback_https() {
        for raw in [
            "https://10.0.0.1/jwks",
            "https://192.168.0.5/jwks",
            "https://[fd00::1]/jwks",
        ] {
            let url = reqwest::Url::parse(raw).expect("url parses");
            assert!(
                FetchUrlPolicy::https_or_loopback().validate(&url).is_err(),
                "https-or-loopback policy must reject {raw}"
            );
        }
    }

    #[test]
    fn fetch_url_policy_blocks_dns_rebinding_to_private_range() {
        let url = reqwest::Url::parse("https://localhost/jwks").expect("url parses");
        let err = FetchUrlPolicy::strict()
            .validate_dns_pinned_for_immediate_fetch(&url)
            .expect_err("strict policy rejects hostnames resolving to loopback");
        assert!(
            matches!(
                err,
                FetchUrlError::LocalhostDenied { .. } | FetchUrlError::PrivateRangeDenied { .. }
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn retry_after_requires_one_bounded_delta_seconds_field() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::RETRY_AFTER, "60".parse().unwrap());
        assert_eq!(retry_after_seconds(&headers, 60), Some(60));
        headers.append(http::header::RETRY_AFTER, "1".parse().unwrap());
        assert_eq!(retry_after_seconds(&headers, 60), None);

        for value in ["0", "61", " 1", "+1", "Wed, 21 Oct 2015 07:28:00 GMT"] {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, value.parse().unwrap());
            assert_eq!(retry_after_seconds(&headers, 60), None, "{value}");
        }
    }

    #[test]
    fn response_header_bounds_are_value_free_and_cover_count_and_size() {
        let mut too_many = HeaderMap::new();
        for index in 0..=MAXIMUM_RESPONSE_HEADER_FIELDS {
            too_many.append("x-test", HeaderValue::from_str(&index.to_string()).unwrap());
        }
        assert_eq!(
            validate_response_headers(&too_many, PeerPolicy::AcceptDevelopmentPeer),
            Err(ResponseHeaderError::TooManyFields)
        );

        let mut too_large = HeaderMap::new();
        too_large.insert(
            "x-canary",
            HeaderValue::from_bytes(&vec![b'a'; MAXIMUM_RESPONSE_HEADER_BYTES]).unwrap(),
        );
        let error =
            validate_response_headers(&too_large, PeerPolicy::AcceptDevelopmentPeer).unwrap_err();
        assert_eq!(error, ResponseHeaderError::HeadersTooLarge);
        assert!(!error.to_string().contains("canary"));
    }

    #[test]
    fn peer_policy_table_covers_four_field_states_under_both_policies() {
        let header_with = |value: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(value) = value {
                headers.insert(
                    registry_platform_posture::POSTURE_HEADER,
                    HeaderValue::from_str(value).unwrap(),
                );
            }
            headers
        };
        let cases: [(Option<&str>, bool); 5] = [
            (None, false),
            (Some("production"), false),
            (Some("development"), true),
            (Some("Development"), false),
            (Some("staging"), false),
        ];
        for (value, is_development) in cases {
            let headers = header_with(value);
            assert_eq!(
                validate_response_headers(&headers, PeerPolicy::RefuseDevelopmentPeer),
                if is_development {
                    Err(ResponseHeaderError::DevelopmentPeer)
                } else {
                    Ok(())
                },
                "refuse, {value:?}"
            );
            assert_eq!(
                validate_response_headers(&headers, PeerPolicy::AcceptDevelopmentPeer),
                Ok(()),
                "accept, {value:?}"
            );
            assert_eq!(
                validate_response_headers_without_peer_policy(&headers),
                validate_response_headers(&headers, PeerPolicy::RefuseDevelopmentPeer),
                "transitional entry point behaves as production, {value:?}"
            );
        }
    }

    #[test]
    fn folded_development_posture_follows_peer_policy() {
        for (posture, is_development) in [
            (Some("development, development"), true),
            (Some("production, development"), true),
            (Some("production,\t development "), true),
            (Some("production"), false),
            (None, false),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(posture) = posture {
                headers.insert(
                    registry_platform_posture::POSTURE_HEADER,
                    posture.parse().unwrap(),
                );
            }
            assert_eq!(
                validate_response_headers(&headers, PeerPolicy::RefuseDevelopmentPeer),
                if is_development {
                    Err(ResponseHeaderError::DevelopmentPeer)
                } else {
                    Ok(())
                },
            );
            assert_eq!(
                validate_response_headers(&headers, PeerPolicy::AcceptDevelopmentPeer),
                Ok(()),
            );
        }
    }

    #[test]
    fn bounds_are_checked_before_the_peer_posture_under_either_policy() {
        let mut too_many = HeaderMap::new();
        for index in 0..=MAXIMUM_RESPONSE_HEADER_FIELDS {
            too_many.append("x-test", HeaderValue::from_str(&index.to_string()).unwrap());
        }
        too_many.insert(
            registry_platform_posture::POSTURE_HEADER,
            HeaderValue::from_static("development"),
        );
        for policy in [
            PeerPolicy::RefuseDevelopmentPeer,
            PeerPolicy::AcceptDevelopmentPeer,
        ] {
            assert_eq!(
                validate_response_headers(&too_many, policy),
                Err(ResponseHeaderError::TooManyFields)
            );
        }
    }

    #[test]
    fn peer_policy_from_posture_maps_both_postures() {
        assert_eq!(
            PeerPolicy::from_posture(registry_platform_posture::Posture::Production),
            PeerPolicy::RefuseDevelopmentPeer
        );
        assert_eq!(
            PeerPolicy::from_posture(registry_platform_posture::Posture::Development),
            PeerPolicy::AcceptDevelopmentPeer
        );
    }

    proptest! {
        #[test]
        fn append_path_segments_keeps_each_input_as_one_segment(
            segment in "[A-Za-z0-9._~-]{1,64}"
        ) {
            prop_assume!(segment != "." && segment != "..");
            let base = reqwest::Url::parse("https://example.test/root").expect("url parses");
            let url = url::append_path_segments(&base, &[segment.as_str()]).expect("segment appends");
            let segments: Vec<_> = url.path_segments().expect("hierarchical URL").collect();
            prop_assert_eq!(segments.len(), 2);
            prop_assert_eq!(segments[0], "root");
            prop_assert_eq!(segments[1], segment);
        }
    }
}

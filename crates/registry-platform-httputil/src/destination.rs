//! Misuse-resistant fixed-origin transport substrate.
//!
//! Product tooling compiles reviewed operation templates that create the opaque
//! requests consumed by [`FixedDestinationPolicy::send`]. Structural request
//! constructors remain test-only; production callers use the template APIs.
//!
//! Sensitive buffers owned by this module are zeroized on drop. Reqwest,
//! hyper, rustls, and the operating system necessarily create internal copies;
//! this module cannot guarantee erasure of those copies. It limits their API
//! lifetime and never exposes them through the opaque transport types.

use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use hickory_resolver::config::ResolveHosts;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RData};
use hickory_resolver::TokioResolver;
use http::header::{
    HeaderName, HeaderValue, ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_LENGTH,
    CONTENT_TYPE, COOKIE, FORWARDED, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, SET_COOKIE, TE,
    TRAILER, TRANSFER_ENCODING, UPGRADE, VIA, WWW_AUTHENTICATE,
};
use http::uri::PathAndQuery;
use http::{HeaderMap, StatusCode};
use ipnet::IpNet;
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_crypto::mac::hmac_sha256;
use reqwest::Url;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::time::{timeout_at, Instant};
use zeroize::Zeroizing;

use crate::{is_cloud_metadata_ip, normalize_ipv4_mapped, DEFAULT_VALIDATED_FETCH_CONNECT_TIMEOUT};

pub mod json;
pub mod oauth;

mod sensitive_json;

/// Maximum canonical origin identifier length.
pub const MAX_DESTINATION_ORIGIN_ID_BYTES: usize = 128;
/// Maximum serialized fixed-origin URL length.
pub const MAX_DESTINATION_ORIGIN_URL_BYTES: usize = 2_048;
/// Maximum exact private CIDRs retained by one destination: the one bound
/// every private range list shares.
pub const MAX_DESTINATION_PRIVATE_CIDRS: usize = crate::loopback::MAX_PRIVATE_RANGES;
/// Maximum complete A/AAAA answer set accepted from the resolver.
pub const MAX_DESTINATION_RESOLVER_ANSWERS: usize = 32;
/// Maximum operation path-and-query length.
pub const MAX_DESTINATION_TARGET_BYTES: usize = 4_096;
/// Maximum fixed query components on one reviewed request template.
pub const MAX_DESTINATION_REQUEST_QUERY_COMPONENTS: usize = 32;
/// Maximum static header count on one operation.
pub const MAX_DESTINATION_REQUEST_HEADERS: usize = 32;
/// Maximum bytes in one static or authorization header value.
pub const MAX_DESTINATION_HEADER_VALUE_BYTES: usize = 8_192;
/// Maximum aggregate static request-header name and value bytes.
pub const MAX_DESTINATION_REQUEST_HEADER_BYTES: usize = 32_768;
/// Maximum request-body bytes accepted by the platform transport.
pub const MAX_DESTINATION_REQUEST_BODY_BYTES: usize = 1_048_576;
/// Maximum AWS SigV4 signing service or region bytes.
pub const MAX_AWS_SIGV4_SCOPE_COMPONENT_BYTES: usize = 64;
/// Maximum AWS access-key identifier bytes retained by this transport.
pub const MAX_AWS_SIGV4_ACCESS_KEY_ID_BYTES: usize = 128;
/// Maximum AWS secret-access-key bytes retained by this transport.
pub const MAX_AWS_SIGV4_SECRET_ACCESS_KEY_BYTES: usize = 128;
/// Maximum AWS session-token bytes retained by this transport.
pub const MAX_AWS_SIGV4_SESSION_TOKEN_BYTES: usize = 8_192;
/// Maximum `X-Amz-Target` bytes accepted by the bounded AWS JSON transport.
pub const MAX_AWS_JSON_ACTION_BYTES: usize = 256;
/// Maximum response-body ceiling accepted by the platform transport.
pub const MAX_DESTINATION_RESPONSE_BODY_BYTES: usize = 16_777_216;
/// Maximum configured private CA bundle bytes retained during TLS activation.
pub const MAX_DESTINATION_CA_BUNDLE_BYTES: usize =
    crate::MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES;
/// Maximum certificates accepted from one configured private CA bundle.
pub const MAX_DESTINATION_CA_CERTIFICATES: usize = crate::MAXIMUM_TRUSTED_ROOT_CERTIFICATES;
/// Maximum combined client certificate-chain and private-key PEM bytes.
pub const MAX_DESTINATION_CLIENT_IDENTITY_BYTES: usize = 524_288;
/// Frozen hard maximum for DNS, connect, send, and response body read together.
pub const MAX_DESTINATION_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Process-wide ceiling for concurrent destination DNS resolutions.
pub const MAX_CONCURRENT_DESTINATION_RESOLUTIONS: usize = 32;

// Pinned IANA registry snapshot: 2026-07-11.
//
// Classification below follows the IANA IPv4 and IPv6 Special-Purpose Address
// Registries and IPv6 unicast assignments as published on 2026-07-11. Updating
// this date requires reviewing the tables and their boundary tests together.
// See <https://www.iana.org/assignments/iana-ipv4-special-registry/>,
// <https://www.iana.org/assignments/iana-ipv6-special-registry/>, and
// <https://www.iana.org/assignments/ipv6-unicast-address-assignments/>.

static DESTINATION_DNS_PERMITS: Semaphore =
    Semaphore::const_new(MAX_CONCURRENT_DESTINATION_RESOLUTIONS);
static DESTINATION_SYSTEM_RESOLVER: OnceLock<Option<TokioResolver>> = OnceLock::new();
static DESTINATION_NATIVE_ROOTS: OnceLock<Vec<reqwest::Certificate>> = OnceLock::new();

/// An explicit caller-owned ceiling for one fixed-destination operation.
///
/// Ordinary product sends use [`MAX_DESTINATION_OPERATION_TIMEOUT`] through
/// [`FixedDestinationPolicy::send`]. A caller with a separate aggregate
/// deadline may opt into a different positive finite duration, while the same
/// checked absolute deadline continues to cover DNS, connect, send, and body
/// read. The policy carries no product semantics and grants no destination
/// authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DestinationOperationTimeoutPolicy {
    maximum: Duration,
}

impl DestinationOperationTimeoutPolicy {
    /// Construct an explicit positive operation ceiling.
    ///
    /// # Errors
    ///
    /// A zero duration is not a finite working budget. Whether the current
    /// monotonic clock can represent the eventual deadline is checked when a
    /// send begins, against the actual remaining duration.
    pub fn try_new(maximum: Duration) -> Result<Self, DestinationOperationTimeoutPolicyError> {
        if maximum.is_zero() {
            return Err(DestinationOperationTimeoutPolicyError);
        }
        Ok(Self { maximum })
    }

    /// The largest remaining duration this explicit policy admits.
    #[must_use]
    pub const fn maximum(self) -> Duration {
        self.maximum
    }
}

/// A zero explicit destination operation ceiling is refused.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("the destination operation timeout policy must be positive")]
pub struct DestinationOperationTimeoutPolicyError;

fn destination_native_roots() -> &'static [reqwest::Certificate] {
    DESTINATION_NATIVE_ROOTS
        .get_or_init(|| {
            rustls_native_certs::load_native_certs()
                .certs
                .into_iter()
                .filter_map(|certificate| reqwest::Certificate::from_der(certificate.as_ref()).ok())
                .collect()
        })
        .as_slice()
}

/// Allocated IPv6 global-unicast prefixes from the pinned IANA registry.
///
/// `2000::/3` is the assignable pool, not an assertion that every address in
/// that pool is allocated or publicly routable. Keep this list synchronized
/// with the pinned IANA registry snapshot (2026-07-11) and its boundary tests.
const IPV6_GLOBAL_UNICAST_ALLOCATIONS: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0x2001, 0x0200, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x0400, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x0600, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x0800, 0, 0, 0, 0, 0, 0), 22),
    (Ipv6Addr::new(0x2001, 0x0c00, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x0e00, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x1200, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x1400, 0, 0, 0, 0, 0, 0), 22),
    (Ipv6Addr::new(0x2001, 0x1800, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x1a00, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x1c00, 0, 0, 0, 0, 0, 0), 22),
    (Ipv6Addr::new(0x2001, 0x2000, 0, 0, 0, 0, 0, 0), 19),
    (Ipv6Addr::new(0x2001, 0x4000, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x4200, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x4400, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x4600, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x4800, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x4a00, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x4c00, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x5000, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0x2001, 0x8000, 0, 0, 0, 0, 0, 0), 19),
    (Ipv6Addr::new(0x2001, 0xa000, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0x2001, 0xb000, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0x2003, 0, 0, 0, 0, 0, 0, 0), 18),
    (Ipv6Addr::new(0x2400, 0, 0, 0, 0, 0, 0, 0), 12),
    (Ipv6Addr::new(0x2410, 0, 0, 0, 0, 0, 0, 0), 12),
    (Ipv6Addr::new(0x2600, 0, 0, 0, 0, 0, 0, 0), 12),
    (Ipv6Addr::new(0x2610, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2620, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2630, 0, 0, 0, 0, 0, 0, 0), 12),
    (Ipv6Addr::new(0x2800, 0, 0, 0, 0, 0, 0, 0), 12),
    (Ipv6Addr::new(0x2a00, 0, 0, 0, 0, 0, 0, 0), 12),
    (Ipv6Addr::new(0x2a10, 0, 0, 0, 0, 0, 0, 0), 12),
    (Ipv6Addr::new(0x2c00, 0, 0, 0, 0, 0, 0, 0), 12),
];

mod sealed {
    pub trait Sealed {}
}

/// Type-level slot separating registry-data destinations from credential endpoints.
pub trait DestinationSlot: sealed::Sealed {
    #[doc(hidden)]
    const DEBUG_NAME: &'static str;
    #[doc(hidden)]
    const CREDENTIAL_EXCHANGE: bool;
    #[doc(hidden)]
    const EVENT_DELIVERY: bool;
}

/// Registry-data destination marker.
pub enum DataDestination {}

impl sealed::Sealed for DataDestination {}
impl DestinationSlot for DataDestination {
    const DEBUG_NAME: &'static str = "data";
    const CREDENTIAL_EXCHANGE: bool = false;
    const EVENT_DELIVERY: bool = false;
}

/// Registry-data destination response selected for one reviewed host
/// protocol. Requests retain the ordinary data-destination authority; only
/// this sealed response slot may move the exact bounded wire bytes into a
/// protocol verifier before JSON decoding.
pub enum ProtocolDataDestination {}

impl sealed::Sealed for ProtocolDataDestination {}
impl DestinationSlot for ProtocolDataDestination {
    const DEBUG_NAME: &'static str = "protocol-data";
    const CREDENTIAL_EXCHANGE: bool = false;
    const EVENT_DELIVERY: bool = false;
}

/// Credential-exchange destination marker.
pub enum CredentialDestination {}

impl sealed::Sealed for CredentialDestination {}
impl DestinationSlot for CredentialDestination {
    const DEBUG_NAME: &'static str = "credential";
    const CREDENTIAL_EXCHANGE: bool = true;
    const EVENT_DELIVERY: bool = false;
}

/// Event-delivery destination marker.
pub enum EventDestination {}

impl sealed::Sealed for EventDestination {}
impl DestinationSlot for EventDestination {
    const DEBUG_NAME: &'static str = "event";
    const CREDENTIAL_EXCHANGE: bool = false;
    const EVENT_DELIVERY: bool = true;
}

/// Runtime class for a fixed outbound destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationProfile {
    /// HTTPS with production address controls.
    ProductionHttps,
    /// Plain HTTP for one signed service hop confined to private addresses.
    PrivateServiceHttp,
    /// Plain HTTP to an explicit loopback host: a loopback address literal or the
    /// exact name `localhost`. Valid in every posture.
    LoopbackHttp,
    /// HTTPS to an explicit loopback host, admitted to loopback addresses
    /// exactly as [`Self::LoopbackHttp`] is: a literal is sent as written, and
    /// `localhost` only when every answer is loopback. Valid in every posture,
    /// for event delivery destinations only: a data or credential policy
    /// refuses it. [`FixedDestinationPolicy::from_selected`] freezes an https
    /// event selection whose host explicitly denotes loopback with it.
    LoopbackHttps,
    /// Test-only plain HTTP to one exact, explicitly allowed private IP.
    #[cfg(any(test, feature = "test-support"))]
    LocalPrivateDevelopmentHttp,
    /// Test-only HTTPS profile that remains confined to loopback addresses.
    #[cfg(any(test, feature = "test-support"))]
    PinnedLoopbackHttpsTest,
}

/// Closed DNS address-family policy for one fixed destination.
///
/// The default remains strict dual-stack resolution. IPv4-only mode is an
/// explicit deployment restriction; it performs only an A lookup and never
/// falls back to or accepts an IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationDnsFamily {
    /// Require complete, independently successful A and AAAA lookups.
    DualStackStrict,
    /// Query, validate, and pin only the complete A answer set.
    Ipv4Only,
}

/// Fixed data or credential origin plus its exact private-network allowlist.
///
/// The slot parameter prevents data and credential policies from being
/// interchanged. This type intentionally exposes neither its origin URL nor
/// resolved addresses. Its `Debug` implementation redacts all binding values.
///
/// ```compile_fail
/// use registry_platform_httputil::destination::{
///     CredentialDestinationPolicy, DataDestinationRequest,
/// };
/// use std::time::Duration;
///
/// async fn cannot_cross_slots(
///     credential: &CredentialDestinationPolicy,
///     data_request: DataDestinationRequest,
/// ) {
///     credential
///         .send(data_request, Duration::from_secs(1))
///         .await
///         .unwrap();
/// }
/// ```
pub struct FixedDestinationPolicy<S: DestinationSlot> {
    origin_id: String,
    origin: Url,
    profile: DestinationProfile,
    allowed_private_cidrs: Vec<IpNet>,
    dns_family: DestinationDnsFamily,
    tls: DestinationTlsState,
    peer_policy: crate::PeerPolicy,
    slot: PhantomData<fn() -> S>,
}

/// Parsed TLS material for one exact fixed destination.
///
/// Callers load referenced files and secret values through their guarded
/// deployment boundary before constructing this value. `Debug` reports only
/// the non-secret material shape.
pub struct DestinationTlsMaterial {
    roots: Vec<reqwest::Certificate>,
    identity: Option<reqwest::Identity>,
}

impl DestinationTlsMaterial {
    /// Parse an optional private CA bundle and optional mTLS identity.
    ///
    /// The mTLS PEM is the client certificate chain followed by exactly one
    /// private key. System roots remain enabled when private roots are added.
    pub fn from_pem(
        ca_bundle: Option<&[u8]>,
        client_identity: Option<&[u8]>,
    ) -> Result<Self, DestinationTlsMaterialError> {
        if ca_bundle.is_none() && client_identity.is_none() {
            return Err(DestinationTlsMaterialError::Empty);
        }
        let roots = match ca_bundle {
            Some(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_DESTINATION_CA_BUNDLE_BYTES {
                    return Err(DestinationTlsMaterialError::InvalidCaBundle);
                }
                let roots = reqwest::Certificate::from_pem_bundle(bytes)
                    .map_err(|_| DestinationTlsMaterialError::InvalidCaBundle)?;
                if roots.is_empty() || roots.len() > MAX_DESTINATION_CA_CERTIFICATES {
                    return Err(DestinationTlsMaterialError::InvalidCaBundle);
                }
                roots
            }
            None => Vec::new(),
        };
        let identity = match client_identity {
            Some(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_DESTINATION_CLIENT_IDENTITY_BYTES {
                    return Err(DestinationTlsMaterialError::InvalidClientIdentity);
                }
                Some(
                    reqwest::Identity::from_pem(bytes)
                        .map_err(|_| DestinationTlsMaterialError::InvalidClientIdentity)?,
                )
            }
            None => None,
        };
        Ok(Self { roots, identity })
    }
}

impl fmt::Debug for DestinationTlsMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DestinationTlsMaterial")
            .field("configured_root_count", &self.roots.len())
            .field("client_identity", &self.identity.is_some())
            .finish()
    }
}

enum DestinationTlsState {
    System,
    ConfiguredRequired,
    Configured(DestinationTlsMaterial),
}

impl fmt::Debug for DestinationTlsState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::System => "system",
            Self::ConfiguredRequired => "configured-required",
            Self::Configured(_) => "configured",
        })
    }
}

/// Value-free configured TLS material failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DestinationTlsMaterialError {
    #[error("configured destination TLS material is empty")]
    Empty,
    #[error("configured destination CA bundle is invalid")]
    InvalidCaBundle,
    #[error("configured destination client identity is invalid")]
    InvalidClientIdentity,
    #[error("destination does not require configured TLS material")]
    NotRequired,
    #[error("configured destination TLS material requires an https origin")]
    RequiresHttps,
}

/// Registry-data fixed destination policy.
pub type DataDestinationPolicy = FixedDestinationPolicy<DataDestination>;
/// Credential-exchange fixed destination policy.
pub type CredentialDestinationPolicy = FixedDestinationPolicy<CredentialDestination>;
/// Event-delivery fixed destination policy.
pub type EventDestinationPolicy = FixedDestinationPolicy<EventDestination>;

impl<S: DestinationSlot> fmt::Debug for FixedDestinationPolicy<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FixedDestinationPolicy")
            .field("slot", &S::DEBUG_NAME)
            .field("origin_id", &"[REDACTED]")
            .field("origin", &"[REDACTED]")
            .field("profile", &self.profile)
            .field("private_cidr_count", &self.allowed_private_cidrs.len())
            .field("dns_family", &self.dns_family)
            .field("tls", &self.tls)
            .finish()
    }
}

impl<S: DestinationSlot> FixedDestinationPolicy<S> {
    /// Validate and freeze a destination binding.
    ///
    /// Length and count bounds are checked before URL parsing or policy-owned
    /// allocation. An origin id is canonical lowercase ASCII using alphanumeric
    /// characters with internal `.`, `_`, `:`, or `-` separators. Each CIDR
    /// must be wholly contained by RFC 1918, RFC 6598 CGNAT, or IPv6 ULA space.
    /// A [`DestinationProfile::PrivateServiceHttp`] destination needs at least
    /// one CIDR, since it sends only to addresses inside the listed ranges.
    /// A credential destination admits only https and loopback http.
    pub fn new(
        origin_id: &str,
        origin: &str,
        profile: DestinationProfile,
        allowed_private_cidrs: &[IpNet],
    ) -> Result<Self, DestinationPolicyError> {
        Self::new_with_dns_family(
            origin_id,
            origin,
            profile,
            allowed_private_cidrs,
            DestinationDnsFamily::DualStackStrict,
        )
    }

    /// Freeze a destination binding from a selection: its origin is the
    /// selected URL's scheme, host and port, and its profile and ranges are
    /// the selection's. For an event delivery destination only, an https
    /// selection whose host explicitly denotes loopback (a loopback literal or
    /// the exact name `localhost`) freezes as
    /// [`DestinationProfile::LoopbackHttps`], so a hook can reach a local TLS
    /// receiver. A data or credential selection keeps the production rule.
    /// Every check [`Self::new`] makes still applies.
    pub fn from_selected(
        origin_id: &str,
        selected: &crate::select::SelectedDestination,
    ) -> Result<Self, DestinationPolicyError> {
        let mut origin = selected.url().clone();
        origin.set_path("/");
        origin.set_query(None);
        origin.set_fragment(None);
        let profile = match selected.profile() {
            DestinationProfile::ProductionHttps
                if S::EVENT_DELIVERY && origin_explicitly_denotes_loopback(&origin) =>
            {
                DestinationProfile::LoopbackHttps
            }
            profile => profile,
        };
        Self::new(
            origin_id,
            origin.as_str(),
            profile,
            selected.allowed_private_cidrs(),
        )
    }

    /// Validate and freeze a destination binding with an explicit DNS family.
    ///
    /// IPv4-only mode requires a domain origin and rejects IPv6 private CIDRs
    /// at construction time instead of retaining no-op or unreachable
    /// configuration in its A-only resolution path.
    pub fn new_with_dns_family(
        origin_id: &str,
        origin: &str,
        profile: DestinationProfile,
        allowed_private_cidrs: &[IpNet],
        dns_family: DestinationDnsFamily,
    ) -> Result<Self, DestinationPolicyError> {
        if origin_id.len() > MAX_DESTINATION_ORIGIN_ID_BYTES {
            return Err(DestinationPolicyError::OriginIdTooLong);
        }
        if origin.len() > MAX_DESTINATION_ORIGIN_URL_BYTES {
            return Err(DestinationPolicyError::OriginUrlTooLong);
        }
        if allowed_private_cidrs.len() > MAX_DESTINATION_PRIVATE_CIDRS {
            return Err(DestinationPolicyError::TooManyPrivateCidrs);
        }
        if !is_canonical_origin_id(origin_id) {
            return Err(DestinationPolicyError::InvalidOriginId);
        }

        let origin = Url::parse(origin).map_err(|_| DestinationPolicyError::InvalidOriginUrl)?;
        if origin.as_str().len() > MAX_DESTINATION_ORIGIN_URL_BYTES {
            return Err(DestinationPolicyError::OriginUrlTooLong);
        }
        if crate::select::has_url_userinfo(&origin) {
            return Err(DestinationPolicyError::OriginUserInfoDenied);
        }
        if origin.host().is_none() {
            return Err(DestinationPolicyError::OriginMissingHost);
        }
        if dns_family == DestinationDnsFamily::Ipv4Only
            && !matches!(origin.host(), Some(::url::Host::Domain(_)))
        {
            return Err(DestinationPolicyError::Ipv4OnlyLiteralOriginDenied);
        }
        let port = origin
            .port_or_known_default()
            .ok_or(DestinationPolicyError::OriginMissingPort)?;
        if port == 0 {
            return Err(DestinationPolicyError::OriginPortZero);
        }
        if origin.path() != "/" || origin.query().is_some() || origin.fragment().is_some() {
            return Err(DestinationPolicyError::OriginHasResourceComponents);
        }

        // Loopback over https is a hook delivery exception: a data or
        // credential destination keeps the production rule for loopback.
        if profile == DestinationProfile::LoopbackHttps && !S::EVENT_DELIVERY {
            return Err(DestinationPolicyError::LoopbackHttpsRequiresEventDelivery);
        }
        // A credential exchange never runs over private plain text, whatever
        // the deployment declares for its data path.
        if S::CREDENTIAL_EXCHANGE && !profile_admits_credential_exchange(profile) {
            return Err(DestinationPolicyError::CredentialRequiresProtectedTransport);
        }
        match profile {
            DestinationProfile::ProductionHttps if origin.scheme() != "https" => {
                return Err(DestinationPolicyError::ProductionRequiresHttps);
            }
            DestinationProfile::PrivateServiceHttp if origin.scheme() != "http" => {
                return Err(DestinationPolicyError::PrivateServiceRequiresHttp);
            }
            DestinationProfile::LoopbackHttp => {
                if origin.scheme() != "http" {
                    return Err(DestinationPolicyError::DevelopmentRequiresHttp);
                }
                if !origin_explicitly_denotes_loopback(&origin) {
                    return Err(DestinationPolicyError::DevelopmentRequiresLoopbackHost);
                }
            }
            DestinationProfile::LoopbackHttps => {
                if origin.scheme() != "https" {
                    return Err(DestinationPolicyError::ProductionRequiresHttps);
                }
                if !origin_explicitly_denotes_loopback(&origin) {
                    return Err(DestinationPolicyError::DevelopmentRequiresLoopbackHost);
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            DestinationProfile::LocalPrivateDevelopmentHttp => {
                if origin.scheme() != "http" {
                    return Err(DestinationPolicyError::LocalPrivateDevelopmentRequiresHttp);
                }
                let Some(address) = origin_explicit_private_ip(&origin) else {
                    return Err(
                        DestinationPolicyError::LocalPrivateDevelopmentRequiresPrivateIpLiteral,
                    );
                };
                if is_cloud_metadata_ip(address)
                    || is_always_denied_in_production(address)
                    || !is_eligible_private_address(address)
                {
                    return Err(
                        DestinationPolicyError::LocalPrivateDevelopmentRequiresPrivateIpLiteral,
                    );
                }
                if !allowed_private_cidrs
                    .iter()
                    .any(|cidr| private_cidr_is_exact_host(*cidr, address))
                {
                    return Err(
                        DestinationPolicyError::LocalPrivateDevelopmentRequiresExactPrivateCidr,
                    );
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            DestinationProfile::PinnedLoopbackHttpsTest if origin.scheme() != "https" => {
                return Err(DestinationPolicyError::ProductionRequiresHttps);
            }
            DestinationProfile::ProductionHttps | DestinationProfile::PrivateServiceHttp => {
                if origin_uses_localhost_namespace(&origin) {
                    return Err(DestinationPolicyError::LocalhostNamespaceDenied);
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            DestinationProfile::PinnedLoopbackHttpsTest => {}
        }
        // A private service hop admits only addresses inside the listed
        // ranges, so with none it could never send. Refuse it here, at
        // activation, rather than at the first send.
        if profile == DestinationProfile::PrivateServiceHttp && allowed_private_cidrs.is_empty() {
            return Err(DestinationPolicyError::PrivateServiceRequiresPrivateCidr);
        }

        if dns_family == DestinationDnsFamily::Ipv4Only
            && allowed_private_cidrs
                .iter()
                .any(|cidr| matches!(cidr, IpNet::V6(_)))
        {
            return Err(DestinationPolicyError::Ipv4OnlyIpv6ConfigurationDenied);
        }
        let retained = retain_private_cidrs(allowed_private_cidrs)?;

        // Native trust discovery can require an expensive operating-system
        // trust-store traversal. Initialize it once while activating the
        // frozen destination, before any per-operation deadline exists.
        let _ = destination_native_roots();

        Ok(Self {
            origin_id: origin_id.to_owned(),
            origin,
            profile,
            allowed_private_cidrs: retained,
            dns_family,
            tls: DestinationTlsState::System,
            peer_policy: if S::EVENT_DELIVERY {
                crate::PeerPolicy::RefuseDevelopmentPeer
            } else {
                crate::PeerPolicy::AcceptDevelopmentPeer
            },
            slot: PhantomData,
        })
    }

    /// Set how this destination treats responses declaring the development
    /// posture. Event destinations refuse by default. Data and credential
    /// destinations accept by default.
    #[must_use]
    pub fn with_peer_policy(mut self, peer_policy: crate::PeerPolicy) -> Self {
        self.peer_policy = peer_policy;
        self
    }

    /// Check a configured request template against this destination before
    /// resolving credentials or a per-message signing key. Sending repeats
    /// the transport check on the rendered request.
    pub fn validate_request_template(
        &self,
        template: &BoundedDestinationRequestTemplate<S>,
    ) -> Result<(), DestinationSendError> {
        self.validate_transport()?;
        template.validate_transport(self.profile)
    }

    fn validate_transport(&self) -> Result<(), DestinationSendError> {
        if crate::select::has_url_userinfo(&self.origin) {
            return Err(DestinationSendError::InvalidFrozenPolicy);
        }
        if self.origin.scheme() != "https" && !matches!(self.tls, DestinationTlsState::System) {
            return Err(DestinationSendError::TlsMaterialUnavailable);
        }
        Ok(())
    }

    /// Mark this fixed destination as fail-closed until configured TLS
    /// material has been loaded by the deployment runtime. Plaintext policies
    /// in this state refuse preparation, installation and sending.
    #[must_use]
    pub fn require_configured_tls(mut self) -> Self {
        self.tls = DestinationTlsState::ConfiguredRequired;
        self
    }

    /// Install already parsed configured TLS material for this destination.
    pub fn install_configured_tls(
        &mut self,
        material: DestinationTlsMaterial,
    ) -> Result<(), DestinationTlsMaterialError> {
        if self.origin.scheme() != "https" {
            return Err(DestinationTlsMaterialError::RequiresHttps);
        }
        if !matches!(self.tls, DestinationTlsState::ConfiguredRequired) {
            return Err(DestinationTlsMaterialError::NotRequired);
        }
        self.tls = DestinationTlsState::Configured(material);
        Ok(())
    }

    /// Stable non-secret identifier suitable for restricted audit metadata.
    #[must_use]
    pub fn origin_id(&self) -> &str {
        &self.origin_id
    }

    /// Frozen non-secret DNS address-family policy.
    #[must_use]
    pub fn dns_family(&self) -> DestinationDnsFamily {
        self.dns_family
    }

    /// Resolve, validate, pin, and send exactly one bounded request.
    ///
    /// The caller supplies the remaining plan deadline. It must be positive and
    /// no greater than [`MAX_DESTINATION_OPERATION_TIMEOUT`]. DNS, connect, send,
    /// and the eventual bounded body read share one absolute deadline. The
    /// request is consumed, and neither a client nor request builder is exposed.
    pub async fn send(
        &self,
        request: BoundedDestinationRequest<S>,
        remaining: Duration,
    ) -> Result<BoundedDestinationResponse<S>, DestinationSendError> {
        let deadline = deadline_from_remaining(remaining, MAX_DESTINATION_OPERATION_TIMEOUT)?;
        self.send_with_deadline(request, deadline).await
    }

    /// Resolve, validate, pin, and send under an explicit caller-owned
    /// operation ceiling. This exceptional path does not alter the ordinary
    /// ten-second [`Self::send`] policy.
    pub async fn send_with_timeout_policy(
        &self,
        request: BoundedDestinationRequest<S>,
        remaining: Duration,
        policy: DestinationOperationTimeoutPolicy,
    ) -> Result<BoundedDestinationResponse<S>, DestinationSendError> {
        let deadline = deadline_from_remaining(remaining, policy.maximum)?;
        self.send_with_deadline_bounded(
            request,
            deadline,
            policy.maximum,
            &SystemResolver,
            TransportTrust::Policy,
        )
        .await
    }

    /// Resolve, validate, pin, and send under an existing absolute deadline.
    ///
    /// This is the exact-deadline primitive for callers that already hold a
    /// conservative operation deadline. DNS, connect, send, and the eventual
    /// bounded body read consume that same instant without reconstructing a
    /// later deadline from an observed remaining duration.
    pub async fn send_with_deadline(
        &self,
        request: BoundedDestinationRequest<S>,
        deadline: Instant,
    ) -> Result<BoundedDestinationResponse<S>, DestinationSendError> {
        self.send_with_deadline_bounded(
            request,
            deadline,
            MAX_DESTINATION_OPERATION_TIMEOUT,
            &SystemResolver,
            TransportTrust::Policy,
        )
        .await
    }

    #[cfg(test)]
    async fn send_with_resolver<R: Resolver>(
        &self,
        request: BoundedDestinationRequest<S>,
        remaining: Duration,
        resolver: &R,
        trust: TransportTrust,
    ) -> Result<BoundedDestinationResponse<S>, DestinationSendError> {
        let deadline = deadline_from_remaining(remaining, MAX_DESTINATION_OPERATION_TIMEOUT)?;
        self.send_with_deadline_bounded(
            request,
            deadline,
            MAX_DESTINATION_OPERATION_TIMEOUT,
            resolver,
            trust,
        )
        .await
    }

    async fn send_with_deadline_bounded<R: Resolver>(
        &self,
        request: BoundedDestinationRequest<S>,
        deadline: Instant,
        maximum_timeout: Duration,
        resolver: &R,
        trust: TransportTrust,
    ) -> Result<BoundedDestinationResponse<S>, DestinationSendError> {
        // Check the declaration and the rendered request before resolving or dialing.
        self.validate_transport()?;
        request.declared_transport.validate(self.profile)?;
        RequestTransportRequirement::classify(
            request.authorization.is_some() || request.aws_sigv4.is_some(),
            request.headers.iter().map(|header| &header.name),
        )
        .validate(self.profile)?;
        validate_absolute_deadline(deadline, maximum_timeout)?;
        let host = self
            .origin
            .host_str()
            .ok_or(DestinationSendError::InvalidFrozenPolicy)?;
        let port = self
            .origin
            .port_or_known_default()
            .ok_or(DestinationSendError::InvalidFrozenPolicy)?;

        let answers = match self.origin.host() {
            Some(::url::Host::Domain(domain)) => {
                let permit = timeout_at(deadline, DESTINATION_DNS_PERMITS.acquire())
                    .await
                    .map_err(|_| DestinationSendError::DeadlineExceeded)?
                    .map_err(|_| DestinationSendError::ResolutionCapacityUnavailable)?;
                let answers = timeout_at(deadline, resolver.resolve(domain, port, self.dns_family))
                    .await
                    .map_err(|_| DestinationSendError::DeadlineExceeded)??;
                drop(permit);
                answers
            }
            Some(::url::Host::Ipv4(ip)) => {
                ResolvedAnswers::try_collect([SocketAddr::new(IpAddr::V4(ip), port)])?
            }
            Some(::url::Host::Ipv6(ip)) => {
                ResolvedAnswers::try_collect([SocketAddr::new(IpAddr::V6(ip), port)])?
            }
            None => return Err(DestinationSendError::InvalidFrozenPolicy),
        };
        let pinned = self.classify_answers(answers)?;

        let request_remaining = deadline.saturating_duration_since(Instant::now());
        if request_remaining.is_zero() {
            return Err(DestinationSendError::DeadlineExceeded);
        }
        let connection = ConnectionObserverLayer::default();
        let client_builder = crate::try_reqwest_client_builder()
            .map_err(|_| DestinationSendError::ClientBuildFailed)?
            // Workspace feature unification can enable multiple TLS backends.
            // Keep this security transport on its reviewed rustls substrate.
            .use_rustls_tls()
            // Native roots are initialized once during policy construction
            // and added below. Prevent reqwest from traversing the operating
            // system trust store again inside every operation deadline.
            .tls_built_in_native_certs(false)
            .timeout(request_remaining)
            .connect_timeout(request_remaining.min(DEFAULT_VALIDATED_FETCH_CONNECT_TIMEOUT))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            // Freeze HTTP/1 so future feature unification cannot silently
            // introduce a different header-compression/allocation surface.
            // Hyper's HTTP/1 parser has its own finite pre-exposure limits;
            // `validate_response_headers` then enforces the tighter platform
            // acceptance bound before a response reaches the caller.
            .http1_only()
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .resolve_to_addrs(host, pinned.as_slice())
            .connector_layer(connection.clone());
        let mut client_builder = client_builder;
        for root in destination_native_roots() {
            client_builder = client_builder.add_root_certificate(root.clone());
        }
        let client_builder = match trust {
            TransportTrust::Policy => match &self.tls {
                DestinationTlsState::System => client_builder,
                DestinationTlsState::ConfiguredRequired => {
                    return Err(DestinationSendError::TlsMaterialUnavailable);
                }
                DestinationTlsState::Configured(material) => {
                    let mut builder = client_builder;
                    for root in &material.roots {
                        builder = builder.add_root_certificate(root.clone());
                    }
                    if let Some(identity) = &material.identity {
                        builder = builder.identity(identity.clone());
                    }
                    builder
                }
            },
            #[cfg(test)]
            TransportTrust::System => client_builder,
            #[cfg(test)]
            TransportTrust::TestRoot(root) => client_builder.add_root_certificate(root),
        };
        let client = client_builder
            .build()
            .map_err(|_| DestinationSendError::ClientBuildFailed)?;

        let BoundedDestinationRequest {
            method,
            target,
            headers,
            authorization,
            aws_sigv4,
            body,
            declared_transport: _,
            slot: _,
        } = request;
        let target = std::str::from_utf8(target.as_slice())
            .map_err(|_| DestinationSendError::InvalidFrozenRequest)?;
        let target = PathAndQuery::from_str(target)
            .map_err(|_| DestinationSendError::InvalidFrozenRequest)?;
        let mut operation_url = self.origin.clone();
        operation_url.set_path(target.path());
        operation_url.set_query(target.query());

        if authorization.is_some() && aws_sigv4.is_some() {
            return Err(DestinationSendError::InvalidFrozenRequest);
        }
        let signing_headers = match aws_sigv4.as_ref() {
            Some(signing) => Some(aws_sigv4_headers(
                method,
                &operation_url,
                &target,
                &headers,
                body.as_deref()
                    .ok_or(DestinationSendError::InvalidFrozenRequest)?,
                signing,
                Utc::now(),
            )?),
            None => None,
        };
        let mut reqwest_headers =
            HeaderMap::with_capacity(headers.len() + signing_headers.as_ref().map_or(0, Vec::len));
        for header in &headers {
            let mut value = HeaderValue::from_bytes(header.value.as_slice())
                .map_err(|_| DestinationSendError::InvalidFrozenRequest)?;
            value.set_sensitive(true);
            reqwest_headers.insert(header.name.clone(), value);
        }
        if let Some(signing_headers) = signing_headers {
            for (name, bytes) in signing_headers {
                let mut value = HeaderValue::from_bytes(bytes.as_slice())
                    .map_err(|_| DestinationSendError::InvalidFrozenRequest)?;
                value.set_sensitive(true);
                if reqwest_headers.insert(name, value).is_some() {
                    return Err(DestinationSendError::InvalidFrozenRequest);
                }
            }
        }

        let mut builder = client
            .request(method.as_reqwest(), operation_url)
            .headers(reqwest_headers);
        if let Some(authorization) = authorization {
            let mut value = HeaderValue::from_bytes(authorization.value.as_slice())
                .map_err(|_| DestinationSendError::InvalidFrozenRequest)?;
            value.set_sensitive(true);
            builder = builder.header(AUTHORIZATION, value);
        }
        if let Some(body) = body {
            builder = builder.body(sensitive_reqwest_body(body));
        }

        let response = timeout_at(deadline, builder.send()).await;
        let response = match response {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                return Err(match (connection.established(), error.is_timeout()) {
                    (false, _) => DestinationSendError::TransportFailed,
                    (true, true) => DestinationSendError::DeadlineExceededAfterConnect,
                    (true, false) => DestinationSendError::TransportFailedAfterConnect,
                });
            }
            Err(_) if connection.established() => {
                return Err(DestinationSendError::DeadlineExceededAfterConnect);
            }
            Err(_) => return Err(DestinationSendError::DeadlineExceeded),
        };
        validate_response_headers(response.headers(), self.peer_policy)?;

        Ok(BoundedDestinationResponse {
            response,
            deadline,
            slot: PhantomData,
        })
    }

    fn classify_answers(
        &self,
        answers: ResolvedAnswers,
    ) -> Result<PinnedAddresses, DestinationSendError> {
        if answers.is_empty() {
            return Err(DestinationSendError::NoResolverAnswers);
        }
        let literal_origin_ip = self.origin.host().and_then(|host| match host {
            ::url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
            ::url::Host::Ipv6(ip) => Some(normalize_ipv4_mapped(IpAddr::V6(ip))),
            ::url::Host::Domain(_) => None,
        });

        let mut pinned = PinnedAddresses::new();
        for &answer in answers.as_slice() {
            if self.dns_family == DestinationDnsFamily::Ipv4Only && answer.is_ipv6() {
                return Err(DestinationSendError::ResolverAddressFamilyMismatch);
            }
            let normalized = normalize_ipv4_mapped(answer.ip());
            if answer.port() != self.port() {
                return Err(DestinationSendError::ResolverPortMismatch);
            }
            if literal_origin_ip.is_some_and(|expected| expected != normalized) {
                return Err(DestinationSendError::LiteralOriginMismatch);
            }
            self.classify_address(normalized)?;
            pinned.push_unique(SocketAddr::new(normalized, answer.port()));
        }
        Ok(pinned)
    }

    fn classify_address(&self, ip: IpAddr) -> Result<(), DestinationSendError> {
        match self.profile {
            DestinationProfile::PrivateServiceHttp => {
                classify_private_service_address(ip, &self.allowed_private_cidrs)
            }
            DestinationProfile::LoopbackHttp | DestinationProfile::LoopbackHttps => {
                if is_loopback(ip) {
                    Ok(())
                } else {
                    Err(DestinationSendError::DevelopmentAddressDenied)
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            DestinationProfile::LocalPrivateDevelopmentHttp => {
                if is_cloud_metadata_ip(ip) {
                    return Err(DestinationSendError::CloudMetadataDenied);
                }
                if is_always_denied_in_production(ip) {
                    return Err(DestinationSendError::AlwaysDeniedAddress);
                }
                if is_eligible_private_address(ip)
                    && self
                        .allowed_private_cidrs
                        .iter()
                        .any(|cidr| private_cidr_is_exact_host(*cidr, ip))
                {
                    return Ok(());
                }
                Err(DestinationSendError::PrivateAddressNotAllowed)
            }
            #[cfg(any(test, feature = "test-support"))]
            DestinationProfile::PinnedLoopbackHttpsTest => {
                if is_loopback(ip) {
                    Ok(())
                } else {
                    Err(DestinationSendError::DevelopmentAddressDenied)
                }
            }
            DestinationProfile::ProductionHttps => {
                classify_production_address(ip, &self.allowed_private_cidrs)
            }
        }
    }

    fn port(&self) -> u16 {
        self.origin
            .port_or_known_default()
            .expect("fixed destination construction proves a port")
    }
}

impl FixedDestinationPolicy<DataDestination> {
    /// Send an ordinary reviewed data request while sealing its response for
    /// a host protocol that must verify the exact bounded wire bytes before
    /// decoding. This grants no new destination, request, redirect, TLS, or
    /// timeout authority.
    pub async fn send_protocol_with_timeout_policy(
        &self,
        request: BoundedDestinationRequest<DataDestination>,
        remaining: Duration,
        policy: DestinationOperationTimeoutPolicy,
    ) -> Result<BoundedDestinationResponse<ProtocolDataDestination>, DestinationSendError> {
        let response = self
            .send_with_timeout_policy(request, remaining, policy)
            .await?;
        Ok(BoundedDestinationResponse {
            response: response.response,
            deadline: response.deadline,
            slot: PhantomData,
        })
    }
}

/// The production address policy of a fixed destination, for a transport
/// that is not HTTP.
///
/// A product that opens its own connection over another protocol
/// resolves its configured host once, classifies every answer here, and
/// connects only to an address this policy admitted. The private-CIDR
/// validation and the classification are the ones a
/// [`DestinationProfile::ProductionHttps`] destination applies, not a copy:
/// globally routable addresses pass, cloud metadata, loopback, link-local,
/// unspecified, and multicast addresses never do, and an RFC 1918, RFC 6598,
/// or IPv6 ULA address passes only inside an allowed private CIDR.
/// IPv4-mapped and well-known NAT64 IPv6 addresses are classified as the IPv4
/// address they carry. `Debug` reports only the CIDR count.
#[derive(Clone, PartialEq, Eq)]
pub struct ProductionAddressPolicy {
    allowed_private_cidrs: Vec<IpNet>,
}

impl ProductionAddressPolicy {
    /// Validate and freeze the private-CIDR allowlist under the rules
    /// [`FixedDestinationPolicy::new`] applies: at most
    /// [`MAX_DESTINATION_PRIVATE_CIDRS`], each canonical and wholly inside
    /// RFC 1918, RFC 6598 CGNAT, or IPv6 ULA space, and never a cloud
    /// metadata singleton.
    pub fn new(allowed_private_cidrs: &[IpNet]) -> Result<Self, DestinationPolicyError> {
        if allowed_private_cidrs.len() > MAX_DESTINATION_PRIVATE_CIDRS {
            return Err(DestinationPolicyError::TooManyPrivateCidrs);
        }
        Ok(Self {
            allowed_private_cidrs: retain_private_cidrs(allowed_private_cidrs)?,
        })
    }

    /// Classify one resolved address. A caller refuses the connection unless
    /// every answer it resolved is admitted.
    pub fn classify(&self, ip: IpAddr) -> Result<(), DestinationSendError> {
        classify_production_address(normalize_ipv4_mapped(ip), &self.allowed_private_cidrs)
    }
}

impl fmt::Debug for ProductionAddressPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProductionAddressPolicy")
            .field("private_cidr_count", &self.allowed_private_cidrs.len())
            .finish()
    }
}

pub(crate) fn retain_private_cidrs(
    allowed_private_cidrs: &[IpNet],
) -> Result<Vec<IpNet>, DestinationPolicyError> {
    for cidr in allowed_private_cidrs {
        let canonical = cidr.trunc();
        if canonical != *cidr {
            return Err(DestinationPolicyError::PrivateCidrNotCanonical);
        }
        if !cidr_is_eligible_private(canonical) || cidr_is_metadata_singleton(canonical) {
            return Err(DestinationPolicyError::PrivateCidrDenied);
        }
    }
    let mut retained = Vec::with_capacity(allowed_private_cidrs.len());
    retained.extend(allowed_private_cidrs.iter().map(IpNet::trunc));
    retained.sort_unstable();
    retained.dedup();
    Ok(retained)
}

/// Whether a credential may use `profile`: https, or plain http to loopback.
/// Plain http beyond loopback never carries a credential. The one predicate
/// behind the credential slot, the data-path send, the client builder and the
/// selector.
pub(crate) fn profile_admits_credential_exchange(profile: DestinationProfile) -> bool {
    match profile {
        DestinationProfile::ProductionHttps
        | DestinationProfile::LoopbackHttp
        | DestinationProfile::LoopbackHttps => true,
        DestinationProfile::PrivateServiceHttp => false,
        #[cfg(any(test, feature = "test-support"))]
        DestinationProfile::PinnedLoopbackHttpsTest => true,
        #[cfg(any(test, feature = "test-support"))]
        DestinationProfile::LocalPrivateDevelopmentHttp => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestTransportRequirement {
    ReviewedMetadata,
    OtherHeaders,
    Credential,
}

impl RequestTransportRequirement {
    fn classify<'a>(credential: bool, headers: impl IntoIterator<Item = &'a HeaderName>) -> Self {
        if credential {
            Self::Credential
        } else if headers.into_iter().all(is_private_plaintext_metadata) {
            Self::ReviewedMetadata
        } else {
            Self::OtherHeaders
        }
    }

    fn validate(self, profile: DestinationProfile) -> Result<(), DestinationSendError> {
        if profile_admits_credential_exchange(profile) {
            return Ok(());
        }
        match self {
            Self::ReviewedMetadata => Ok(()),
            Self::OtherHeaders => Err(DestinationSendError::InvalidFrozenRequest),
            Self::Credential => Err(DestinationSendError::CredentialRequiresProtectedTransport),
        }
    }
}

/// The reviewed metadata names for fixed requests over private plain text.
/// Each request template still applies its own narrower header grammar.
fn is_private_plaintext_metadata(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "accept"
            | "content-type"
            | "content-length"
            | "user-agent"
            | "if-match"
            | "if-none-match"
            | "idempotency-key"
            | "traceparent"
            | "tracestate"
            | "webhook-id"
            | "webhook-timestamp"
            | "webhook-signature"
            | "registry-recipient-binding"
    )
}

/// Classify a normalized address under the private service profile, in this
/// order: cloud metadata, always denied, eligible private, inside a listed
/// range. The client family's resolver applies the same order.
pub(crate) fn classify_private_service_address(
    ip: IpAddr,
    allowed_private_cidrs: &[IpNet],
) -> Result<(), DestinationSendError> {
    if is_cloud_metadata_ip(ip) {
        return Err(DestinationSendError::CloudMetadataDenied);
    }
    if is_always_denied_in_production(ip) {
        return Err(DestinationSendError::AlwaysDeniedAddress);
    }
    if !is_eligible_private_address(ip) {
        return Err(DestinationSendError::PrivateAddressNotAllowed);
    }
    if allowed_private_cidrs.iter().any(|cidr| cidr.contains(&ip)) {
        Ok(())
    } else {
        Err(DestinationSendError::PrivateAddressNotAllowed)
    }
}

/// Classify a normalized address under the production profile. The
/// credential-free fetch of an https selection applies the same rule.
pub(crate) fn classify_production_address(
    ip: IpAddr,
    allowed_private_cidrs: &[IpNet],
) -> Result<(), DestinationSendError> {
    if let IpAddr::V6(ipv6) = ip {
        if let Some(embedded) = decode_well_known_nat64(ipv6) {
            return classify_production_address(IpAddr::V4(embedded), allowed_private_cidrs);
        }
    }
    if is_cloud_metadata_ip(ip) {
        return Err(DestinationSendError::CloudMetadataDenied);
    }
    if is_always_denied_in_production(ip) {
        return Err(DestinationSendError::AlwaysDeniedAddress);
    }
    if is_globally_routable(ip) {
        return Ok(());
    }
    if is_eligible_private_address(ip) {
        if allowed_private_cidrs.iter().any(|cidr| cidr.contains(&ip)) {
            return Ok(());
        }
        return Err(DestinationSendError::PrivateAddressNotAllowed);
    }
    Err(DestinationSendError::NonGlobalAddressDenied)
}

fn deadline_from_remaining(
    remaining: Duration,
    maximum_timeout: Duration,
) -> Result<Instant, DestinationSendError> {
    if remaining.is_zero() || remaining > maximum_timeout {
        return Err(DestinationSendError::InvalidRemainingTimeout);
    }
    Instant::now()
        .checked_add(remaining)
        .ok_or(DestinationSendError::InvalidRemainingTimeout)
}

fn validate_absolute_deadline(
    deadline: Instant,
    maximum_timeout: Duration,
) -> Result<(), DestinationSendError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(DestinationSendError::DeadlineExceeded);
    }
    if remaining > maximum_timeout {
        return Err(DestinationSendError::InvalidRemainingTimeout);
    }
    Ok(())
}

/// Connector layer recording whether this send established its connection.
///
/// The layer wraps reqwest's base connector, whose future resolves only after
/// TCP connect and, for HTTPS, the complete TLS handshake. Hyper writes the
/// first request byte after that future resolves, so a failure while the flag
/// is unset proves the request was not sent. Each send builds its own client
/// and observer, and the connection pool retains no idle connection, so the
/// flag belongs to exactly one request.
#[derive(Clone, Default)]
struct ConnectionObserverLayer {
    established: Arc<AtomicBool>,
}

impl ConnectionObserverLayer {
    fn established(&self) -> bool {
        self.established.load(Ordering::Acquire)
    }
}

impl<S> tower::Layer<S> for ConnectionObserverLayer {
    type Service = ConnectionObserver<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ConnectionObserver {
            inner,
            established: Arc::clone(&self.established),
        }
    }
}

#[derive(Clone)]
struct ConnectionObserver<S> {
    inner: S,
    established: Arc<AtomicBool>,
}

impl<S, Target> tower::Service<Target> for ConnectionObserver<S>
where
    S: tower::Service<Target>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, target: Target) -> Self::Future {
        let connecting = self.inner.call(target);
        let established = Arc::clone(&self.established);
        Box::pin(async move {
            let connection = connecting.await?;
            established.store(true, Ordering::Release);
            Ok(connection)
        })
    }
}

/// Owns the caller's zeroizing allocation while `Bytes` and reqwest retain it.
///
/// `Bytes::from_owner` lets the request body share this allocation without a
/// caller-created ordinary `Vec<u8>` copy. The owner zeroizes that allocation
/// when the last shared `Bytes` reference is dropped. Reqwest, hyper, TLS, and
/// operating-system transports may make additional internal copies whose
/// erasure this crate cannot control.
struct SensitiveRequestBodyOwner(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for SensitiveRequestBodyOwner {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for SensitiveRequestBodyOwner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SensitiveRequestBodyOwner([REDACTED])")
    }
}

fn sensitive_reqwest_body(body: Zeroizing<Vec<u8>>) -> reqwest::Body {
    reqwest::Body::from(Bytes::from_owner(SensitiveRequestBodyOwner(body)))
}

/// Value-free fixed-destination configuration failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DestinationPolicyError {
    #[error("destination origin id exceeds the platform bound")]
    OriginIdTooLong,
    #[error("destination origin id is not canonical lowercase ASCII")]
    InvalidOriginId,
    #[error("destination origin URL exceeds the platform bound")]
    OriginUrlTooLong,
    #[error("destination has too many private CIDRs")]
    TooManyPrivateCidrs,
    #[error("destination origin URL is invalid")]
    InvalidOriginUrl,
    #[error("destination origin userinfo is denied")]
    OriginUserInfoDenied,
    #[error("destination origin is missing a host")]
    OriginMissingHost,
    #[error("destination origin is missing a port")]
    OriginMissingPort,
    #[error("destination origin port zero is denied")]
    OriginPortZero,
    #[error("destination origin contains resource components")]
    OriginHasResourceComponents,
    #[error("production destination requires HTTPS")]
    ProductionRequiresHttps,
    #[error("private service destination requires HTTP")]
    PrivateServiceRequiresHttp,
    #[error(
        "private service destination requires at least one private CIDR; name the range that holds the service's addresses"
    )]
    PrivateServiceRequiresPrivateCidr,
    #[error("destination profile denies the localhost namespace")]
    LocalhostNamespaceDenied,
    #[error(
        "a credential destination requires https or loopback http; a credential never travels over private plain text"
    )]
    CredentialRequiresProtectedTransport,
    #[error("loopback development destination requires HTTP")]
    DevelopmentRequiresHttp,
    #[error("loopback development destination requires an explicit loopback host")]
    DevelopmentRequiresLoopbackHost,
    #[error("loopback HTTPS is admitted only for event delivery destinations")]
    LoopbackHttpsRequiresEventDelivery,
    #[error("local private development destination requires HTTP")]
    LocalPrivateDevelopmentRequiresHttp,
    #[error("local private development destination requires an eligible private IP literal")]
    LocalPrivateDevelopmentRequiresPrivateIpLiteral,
    #[error("local private development destination requires an exact private host CIDR")]
    LocalPrivateDevelopmentRequiresExactPrivateCidr,
    #[error(
        "private CIDR is outside eligible private address space; loopback, link-local and public ranges are never private CIDRs, and a local development service is reached over plain http://127.0.0.1 or http://localhost instead"
    )]
    PrivateCidrDenied,
    #[error("private CIDR contains host bits instead of an exact network")]
    PrivateCidrNotCanonical,
    #[error("IPv4-only destination configuration cannot contain IPv6 bindings")]
    Ipv4OnlyIpv6ConfigurationDenied,
    #[error("IPv4-only destination configuration requires a domain origin")]
    Ipv4OnlyLiteralOriginDenied,
}

/// Method class compiled into a bounded operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationMethod {
    Get,
    /// POST whose exact product operation has been independently reviewed as read-only.
    ReviewedReadOnlyPost,
    /// OAuth 2.0 client-credentials POST, valid only for a credential destination slot.
    OAuth2ClientCredentialsPost,
    /// Canonical JSON event POST, valid only for an event destination slot.
    EventPost,
    /// Request whose purpose is a side effect at the destination, such as
    /// submitting work the destination then carries out.
    ///
    /// Only [`BoundedDestinationRequestTemplate::new_script_send`] compiles
    /// this class, and every read-only constructor refuses it, so a send
    /// can never travel through a template reviewed as read-only.
    SideEffectingSend(SideEffectingSendMethod),
}

impl DestinationMethod {
    /// Whether a script template of this class carries a host-typed body.
    fn carries_script_body(self) -> bool {
        matches!(
            self,
            Self::ReviewedReadOnlyPost | Self::SideEffectingSend(SideEffectingSendMethod::Post)
        )
    }

    fn as_reqwest(self) -> reqwest::Method {
        match self {
            Self::Get | Self::SideEffectingSend(SideEffectingSendMethod::Get(_)) => {
                reqwest::Method::GET
            }
            Self::ReviewedReadOnlyPost
            | Self::OAuth2ClientCredentialsPost
            | Self::EventPost
            | Self::SideEffectingSend(SideEffectingSendMethod::Post) => reqwest::Method::POST,
        }
    }
}

/// HTTP method of one side-effecting send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideEffectingSendMethod {
    /// POST carrying the send in a JSON or form body.
    Post,
    /// GET carrying the send in the query string, for destinations that
    /// accept nothing else. The acknowledgement records that the send's
    /// content reaches the destination's access logs.
    Get(QueryStringContentAcknowledgement),
}

/// Explicit acknowledgement that a side-effecting GET places its content in
/// the request target, where the destination's access logs and
/// intermediaries retain it.
///
/// The private field means the value exists only where a caller named this
/// consequence:
///
/// ```compile_fail
/// use registry_platform_httputil::destination::QueryStringContentAcknowledgement;
///
/// let acknowledgement = QueryStringContentAcknowledgement(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryStringContentAcknowledgement(());

impl QueryStringContentAcknowledgement {
    /// Accept that the send's content reaches the destination's access logs.
    #[must_use]
    pub const fn acknowledge_content_in_access_logs() -> Self {
        Self(())
    }
}

/// Typed authorization injection. The header name cannot be caller-controlled.
pub struct DestinationAuthorization {
    value: Zeroizing<Vec<u8>>,
}

impl DestinationAuthorization {
    /// Retain a syntactically valid bounded authorization value in zeroizing memory.
    #[cfg(test)]
    fn new(value: Vec<u8>) -> Result<Self, DestinationRequestError> {
        let value = Zeroizing::new(value);
        if value.is_empty()
            || value.len() > MAX_DESTINATION_HEADER_VALUE_BYTES
            || !is_valid_header_value(&value)
        {
            return Err(DestinationRequestError::InvalidAuthorization);
        }
        Ok(Self { value })
    }
}

impl fmt::Debug for DestinationAuthorization {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DestinationAuthorization([REDACTED])")
    }
}

/// One declared authorization scheme, bounded inline so templates stay
/// `Copy`.
///
/// The frozen bytes are 1 to 32 RFC 9110 token bytes. The scheme is
/// declared configuration, never secret: `Debug` shows it, the wire form
/// is built by [`DestinationAuthorizationValue::scheme`] as the scheme,
/// one space, and the provider payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestinationAuthorizationScheme {
    bytes: [u8; DESTINATION_AUTHORIZATION_SCHEME_BYTES],
    len: u8,
}

/// The greatest declared authorization scheme length, in bytes.
pub const DESTINATION_AUTHORIZATION_SCHEME_BYTES: usize = 32;

impl DestinationAuthorizationScheme {
    /// Freeze one declared scheme: 1 to 32 RFC 9110 token bytes.
    pub fn new(scheme: &str) -> Result<Self, DestinationRequestError> {
        let bytes = scheme.as_bytes();
        if bytes.is_empty()
            || bytes.len() > DESTINATION_AUTHORIZATION_SCHEME_BYTES
            || !bytes.iter().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
        {
            return Err(DestinationRequestError::InvalidAuthorization);
        }
        let mut frozen = [0_u8; DESTINATION_AUTHORIZATION_SCHEME_BYTES];
        frozen[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: frozen,
            len: bytes.len() as u8,
        })
    }

    /// The scheme as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..usize::from(self.len)])
            .expect("a frozen scheme is ASCII token bytes")
    }
}

/// Authorization presence, scheme, and maximum rendered header bytes frozen by a template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationAuthorizationTemplate {
    Forbidden,
    Basic {
        max_value_bytes: usize,
    },
    Bearer {
        max_value_bytes: usize,
    },
    /// One declared scheme the provider froze at compile; the value must
    /// carry the same scheme.
    Scheme {
        scheme: DestinationAuthorizationScheme,
        max_value_bytes: usize,
    },
}

impl DestinationAuthorizationTemplate {
    fn max_value_bytes(self) -> usize {
        match self {
            Self::Forbidden => 0,
            Self::Basic { max_value_bytes }
            | Self::Bearer { max_value_bytes }
            | Self::Scheme {
                max_value_bytes, ..
            } => max_value_bytes,
        }
    }
}

/// Request-body presence and byte ceiling frozen by a template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationBodyTemplate {
    Forbidden,
    Required { max_bytes: usize },
}

impl DestinationBodyTemplate {
    fn max_bytes(self) -> usize {
        match self {
            Self::Forbidden => 0,
            Self::Required { max_bytes } => max_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DestinationAuthorizationKind {
    Basic,
    Bearer,
    Scheme(DestinationAuthorizationScheme),
}

/// Opaque typed authorization value produced by a credential provider.
///
/// Callers provide only scheme payload bytes. The fixed header name and scheme
/// prefix are constructed here, and `Debug` never exposes the retained value.
pub struct DestinationAuthorizationValue {
    kind: DestinationAuthorizationKind,
    value: Zeroizing<Vec<u8>>,
}

impl DestinationAuthorizationValue {
    /// Build a Basic value from a provider-produced base64 credential payload.
    pub fn basic(encoded_credentials: Vec<u8>) -> Result<Self, DestinationRequestError> {
        Self::basic_zeroizing(Zeroizing::new(encoded_credentials))
    }

    /// Build a Basic value while preserving an existing zeroizing owner.
    pub fn basic_zeroizing(
        encoded_credentials: Zeroizing<Vec<u8>>,
    ) -> Result<Self, DestinationRequestError> {
        Self::with_prefix(
            DestinationAuthorizationKind::Basic,
            b"Basic ",
            encoded_credentials,
        )
    }

    /// Build a Bearer value from a provider-produced token payload.
    pub fn bearer(token: Vec<u8>) -> Result<Self, DestinationRequestError> {
        Self::bearer_zeroizing(Zeroizing::new(token))
    }

    /// Build a Bearer value while preserving an existing zeroizing owner.
    pub fn bearer_zeroizing(token: Zeroizing<Vec<u8>>) -> Result<Self, DestinationRequestError> {
        Self::with_prefix(DestinationAuthorizationKind::Bearer, b"Bearer ", token)
    }

    /// Build a declared-scheme value from a provider-produced token payload.
    pub fn scheme(
        scheme: DestinationAuthorizationScheme,
        token: Vec<u8>,
    ) -> Result<Self, DestinationRequestError> {
        Self::scheme_zeroizing(scheme, Zeroizing::new(token))
    }

    /// Build a declared-scheme value while preserving an existing zeroizing owner.
    pub fn scheme_zeroizing(
        scheme: DestinationAuthorizationScheme,
        token: Zeroizing<Vec<u8>>,
    ) -> Result<Self, DestinationRequestError> {
        let scheme_bytes = scheme.as_str().as_bytes();
        let mut prefix = [0_u8; DESTINATION_AUTHORIZATION_SCHEME_BYTES + 1];
        prefix[..scheme_bytes.len()].copy_from_slice(scheme_bytes);
        prefix[scheme_bytes.len()] = b' ';
        Self::with_prefix(
            DestinationAuthorizationKind::Scheme(scheme),
            &prefix[..scheme_bytes.len() + 1],
            token,
        )
    }

    fn with_prefix(
        kind: DestinationAuthorizationKind,
        prefix: &[u8],
        payload: Zeroizing<Vec<u8>>,
    ) -> Result<Self, DestinationRequestError> {
        if payload.is_empty() {
            return Err(DestinationRequestError::InvalidAuthorization);
        }
        let mut value = Zeroizing::new(Vec::with_capacity(prefix.len() + payload.len()));
        value.extend_from_slice(prefix);
        value.extend_from_slice(payload.as_slice());
        if value.len() > MAX_DESTINATION_HEADER_VALUE_BYTES || !is_valid_header_value(&value) {
            return Err(DestinationRequestError::InvalidAuthorization);
        }
        Ok(Self { kind, value })
    }
}

impl fmt::Debug for DestinationAuthorizationValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DestinationAuthorizationValue([REDACTED])")
    }
}

/// AWS credentials retained only for one bounded SigV4 request.
///
/// Every credential component uses zeroizing storage. `Clone` supports a
/// runtime that resolves and validates credentials once at activation; each
/// clone preserves the same erasure and diagnostic-redaction behavior.
#[derive(Clone)]
pub struct AwsSigV4Credentials {
    access_key_id: Zeroizing<Vec<u8>>,
    secret_access_key: Zeroizing<Vec<u8>>,
    session_token: Option<Zeroizing<Vec<u8>>>,
}

impl AwsSigV4Credentials {
    /// Validate and copy one long-lived or temporary AWS credential set.
    ///
    /// The secret access key and session token must be printable ASCII
    /// without spaces. Whitespace, including a trailing line break from a
    /// secret file, is refused rather than trimmed: it would otherwise make
    /// every signature invalid.
    pub fn new(
        access_key_id: &[u8],
        secret_access_key: &[u8],
        session_token: Option<&[u8]>,
    ) -> Result<Self, DestinationRequestError> {
        if access_key_id.is_empty()
            || access_key_id.len() > MAX_AWS_SIGV4_ACCESS_KEY_ID_BYTES
            || !access_key_id.iter().all(u8::is_ascii_alphanumeric)
            || secret_access_key.is_empty()
            || secret_access_key.len() > MAX_AWS_SIGV4_SECRET_ACCESS_KEY_BYTES
            || !secret_access_key
                .iter()
                .all(|byte| matches!(byte, 0x21..=0x7e))
            || session_token.is_some_and(|token| {
                token.is_empty()
                    || token.len() > MAX_AWS_SIGV4_SESSION_TOKEN_BYTES
                    || !token.iter().all(|byte| matches!(byte, 0x21..=0x7e))
            })
        {
            return Err(DestinationRequestError::InvalidAwsSigV4Credentials);
        }
        Ok(Self {
            access_key_id: Zeroizing::new(access_key_id.to_vec()),
            secret_access_key: Zeroizing::new(secret_access_key.to_vec()),
            session_token: session_token.map(|token| Zeroizing::new(token.to_vec())),
        })
    }
}

impl fmt::Debug for AwsSigV4Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AwsSigV4Credentials([REDACTED])")
    }
}

struct AwsJsonSigningTemplate {
    service: Box<str>,
}

struct AwsSigV4RequestAuthorization {
    service: Box<str>,
    region: Box<str>,
    credentials: AwsSigV4Credentials,
}

struct QueryValueTemplate {
    name: String,
    max_value_bytes: usize,
}

enum HeaderValueTemplate {
    Dynamic {
        name: HeaderName,
        max_value_bytes: usize,
    },
    Exact {
        name: HeaderName,
        value: Box<[u8]>,
    },
}

impl HeaderValueTemplate {
    fn name(&self) -> &HeaderName {
        match self {
            Self::Dynamic { name, .. } | Self::Exact { name, .. } => name,
        }
    }

    fn max_value_bytes(&self) -> usize {
        match self {
            Self::Dynamic {
                max_value_bytes, ..
            } => *max_value_bytes,
            Self::Exact { value, .. } => value.len(),
        }
    }

    fn is_dynamic(&self) -> bool {
        matches!(self, Self::Dynamic { .. })
    }
}

#[derive(PartialEq)]
enum HeaderTemplateInput<'a> {
    Dynamic {
        name: &'a str,
        max_value_bytes: usize,
    },
    Exact {
        name: &'a str,
        value: &'a [u8],
    },
}

enum RequestTemplateKind {
    General(DestinationMethod),
    OAuth2ClientCredentials(OAuth2ClientCredentialsBodyFormat),
    SignedEventDelivery,
}

/// Slot-typed, immutable request shape compiled before any sensitive values exist.
///
/// The template freezes the method, fixed path, query/header names, and reviewed
/// worst-case sizes. Rendering accepts values only in that exact order, builds
/// the canonical target itself, rechecks the aggregate request budget, and is
/// the production constructor for the opaque request capability.
pub struct BoundedDestinationRequestTemplate<S: DestinationSlot> {
    method: DestinationMethod,
    fixed_path: String,
    query: Vec<QueryValueTemplate>,
    headers: Vec<HeaderValueTemplate>,
    authorization: DestinationAuthorizationTemplate,
    body: DestinationBodyTemplate,
    max_target_bytes: usize,
    max_request_bytes: usize,
    script_policy: Option<ScriptRequestPolicy>,
    aws_json_signing: Option<AwsJsonSigningTemplate>,
    slot: PhantomData<fn() -> S>,
}

struct ScriptRequestPolicy {
    path_rule: ScriptPathRule,
    request_headers: Vec<HeaderName>,
    api_key: Option<ScriptApiKeyPolicy>,
}

enum ScriptPathRule {
    Exact(Vec<String>),
    Segments(Vec<ScriptPathSegment>),
}

enum ScriptPathSegment {
    Exact(String),
    One,
    Descendants,
}

enum ScriptApiKeyPolicy {
    Header {
        name: HeaderName,
        max_value_bytes: usize,
    },
    Query {
        name: String,
        max_value_bytes: usize,
    },
}

/// Host-owned body encoding for one reviewed script source call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptRequestBodyFormat {
    Json,
    Form,
}

/// Reviewed data-destination request template.
pub type DataDestinationRequestTemplate = BoundedDestinationRequestTemplate<DataDestination>;
/// Reviewed credential-destination request template.
pub type CredentialDestinationRequestTemplate =
    BoundedDestinationRequestTemplate<CredentialDestination>;
/// Closed event-delivery request template.
pub type EventDestinationRequestTemplate = BoundedDestinationRequestTemplate<EventDestination>;

/// Caller-supplied Standard Webhooks header values.
pub struct SignedEventHeaders<'a> {
    pub id: &'a [u8],
    pub timestamp: &'a [u8],
    pub signature: &'a [u8],
}

impl fmt::Debug for SignedEventHeaders<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SignedEventHeaders([REDACTED])")
    }
}

/// Closed OAuth 2.0 client-credentials request-body encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuth2ClientCredentialsBodyFormat {
    JsonClientSecretBody,
    FormClientSecretBody,
}

impl BoundedDestinationRequestTemplate<CredentialDestination> {
    /// Compile the only credential-destination request shape accepted in v1.
    ///
    /// ```compile_fail
    /// use registry_platform_httputil::destination::{
    ///     CredentialDestinationRequestTemplate, DataDestinationRequest,
    ///     OAuth2ClientCredentialsBodyFormat,
    /// };
    ///
    /// fn data_only(_: DataDestinationRequest) {}
    ///
    /// let template = CredentialDestinationRequestTemplate::oauth2_client_credentials(
    ///     "/oauth/token",
    ///     OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody,
    ///     1024,
    ///     2048,
    /// ).unwrap();
    /// let request = template.render(&[], &[], None, Some(b"{}".to_vec())).unwrap();
    /// data_only(request);
    /// ```
    pub fn oauth2_client_credentials(
        fixed_path: &str,
        format: OAuth2ClientCredentialsBodyFormat,
        max_body_bytes: usize,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        let content_type: &[u8] = match format {
            OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody => b"application/json",
            OAuth2ClientCredentialsBodyFormat::FormClientSecretBody => {
                b"application/x-www-form-urlencoded"
            }
        };
        let headers = [
            HeaderTemplateInput::Exact {
                name: "accept",
                value: b"application/json",
            },
            HeaderTemplateInput::Exact {
                name: "content-type",
                value: content_type,
            },
        ];
        Self::new_with_headers(
            RequestTemplateKind::OAuth2ClientCredentials(format),
            fixed_path,
            &[],
            &headers,
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Required {
                max_bytes: max_body_bytes,
            },
            max_request_bytes,
        )
    }

    /// Compile the client-credentials shape that carries one Basic
    /// authorization value beside the url-encoded body.
    ///
    /// Some token endpoints take the client credential as
    /// `Authorization: Basic` rather than a body member. The Basic value
    /// rides the reviewed authorization slot, so its bytes stay in
    /// zeroizing storage and its bound is compiled, while the body keeps
    /// the reviewed url-encoded form shape. The pairing is closed: the
    /// JSON format carries no authorization, and a Bearer value is refused
    /// outright, so an access token can never be presented to a token
    /// endpoint as a client credential.
    ///
    /// # Errors
    /// [`DestinationRequestError`] when the path or any bound is unusable.
    pub fn oauth2_client_credentials_form_basic(
        fixed_path: &str,
        max_authorization_value_bytes: usize,
        max_body_bytes: usize,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        let headers = [
            HeaderTemplateInput::Exact {
                name: "accept",
                value: b"application/json",
            },
            HeaderTemplateInput::Exact {
                name: "content-type",
                value: b"application/x-www-form-urlencoded",
            },
        ];
        Self::new_with_headers(
            RequestTemplateKind::OAuth2ClientCredentials(
                OAuth2ClientCredentialsBodyFormat::FormClientSecretBody,
            ),
            fixed_path,
            &[],
            &headers,
            DestinationAuthorizationTemplate::Basic {
                max_value_bytes: max_authorization_value_bytes,
            },
            DestinationBodyTemplate::Required {
                max_bytes: max_body_bytes,
            },
            max_request_bytes,
        )
    }
}

impl BoundedDestinationRequestTemplate<EventDestination> {
    /// Compile a fixed JSON POST with the Standard Webhooks headers.
    pub fn signed_event_delivery(
        fixed_path: &str,
        max_body_bytes: usize,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        Self::new_with_headers(
            RequestTemplateKind::SignedEventDelivery,
            fixed_path,
            &[],
            &SIGNED_EVENT_HEADERS,
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Required {
                max_bytes: max_body_bytes,
            },
            max_request_bytes,
        )
    }

    /// Compile a fixed JSON POST with the Standard Webhooks headers and a
    /// `registry-recipient-binding` header. These six headers form a
    /// `ReviewedMetadata` declaration with no request authorization.
    pub fn signed_recipient_event_delivery(
        fixed_path: &str,
        max_body_bytes: usize,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        Self::new_with_headers(
            RequestTemplateKind::SignedEventDelivery,
            fixed_path,
            &[],
            &SIGNED_RECIPIENT_EVENT_HEADERS,
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Required {
                max_bytes: max_body_bytes,
            },
            max_request_bytes,
        )
    }

    /// Render Standard Webhooks headers and already-canonical JSON bytes.
    pub fn render_signed_event(
        &self,
        headers: SignedEventHeaders<'_>,
        body: Vec<u8>,
    ) -> Result<EventDestinationRequest, DestinationRequestError> {
        self.render_signed_event_zeroizing(headers, Zeroizing::new(body))
    }

    /// Render Standard Webhooks headers, `registry-recipient-binding`, and JSON
    /// bytes.
    pub fn render_signed_recipient_event(
        &self,
        headers: SignedEventHeaders<'_>,
        recipient_binding: &[u8],
        body: Vec<u8>,
    ) -> Result<EventDestinationRequest, DestinationRequestError> {
        self.render_zeroizing(
            &[],
            &[
                headers.id,
                headers.timestamp,
                headers.signature,
                recipient_binding,
            ],
            None,
            Some(Zeroizing::new(body)),
        )
    }

    /// Render a signed event with a body already held in zeroizing storage.
    pub fn render_signed_event_zeroizing(
        &self,
        headers: SignedEventHeaders<'_>,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<EventDestinationRequest, DestinationRequestError> {
        self.render_zeroizing(
            &[],
            &[headers.id, headers.timestamp, headers.signature],
            None,
            Some(body),
        )
    }
}

impl BoundedDestinationRequestTemplate<DataDestination> {
    /// Compile the closed AWS JSON 1.0 POST shape used by reviewed AWS APIs.
    ///
    /// This is deliberately not a general SigV4 signer. It admits only `POST
    /// /` with no query, fixes the signing service at activation, constructs
    /// `Content-Type` and `X-Amz-Target` itself, and requires typed SigV4
    /// credentials at render time.
    pub fn new_aws_json_send(
        service: &str,
        max_body_bytes: usize,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        if !valid_aws_scope_component(service)
            || !(1..=MAX_DESTINATION_REQUEST_BODY_BYTES).contains(&max_body_bytes)
        {
            return Err(DestinationRequestError::InvalidAwsSigV4Configuration);
        }
        let headers = vec![
            HeaderValueTemplate::Exact {
                name: CONTENT_TYPE,
                value: Box::from(b"application/x-amz-json-1.0".as_slice()),
            },
            HeaderValueTemplate::Dynamic {
                name: HeaderName::from_static("x-amz-target"),
                max_value_bytes: MAX_AWS_JSON_ACTION_BYTES,
            },
        ];
        let fixed_bytes = 1_usize
            + headers
                .iter()
                .map(|header| header.name().as_str().len() + header.max_value_bytes())
                .sum::<usize>()
            + aws_sigv4_reserved_request_bytes(service.len())
            + max_body_bytes;
        if fixed_bytes > max_request_bytes
            || max_request_bytes
                > MAX_DESTINATION_TARGET_BYTES
                    + MAX_DESTINATION_REQUEST_HEADER_BYTES
                    + MAX_DESTINATION_REQUEST_BODY_BYTES
        {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }
        Ok(Self {
            method: DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Post),
            fixed_path: "/".to_owned(),
            query: Vec::new(),
            headers,
            authorization: DestinationAuthorizationTemplate::Forbidden,
            body: DestinationBodyTemplate::Required {
                max_bytes: max_body_bytes,
            },
            max_target_bytes: 1,
            max_request_bytes,
            script_policy: None,
            aws_json_signing: Some(AwsJsonSigningTemplate {
                service: service.into(),
            }),
            slot: PhantomData,
        })
    }

    /// Render one bounded AWS JSON 1.0 call for signing at the final origin.
    pub fn render_aws_json(
        &self,
        region: &str,
        credentials: AwsSigV4Credentials,
        action: &str,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<DataDestinationRequest, DestinationRequestError> {
        let signing = self
            .aws_json_signing
            .as_ref()
            .ok_or(DestinationRequestError::AuthorizationShapeMismatch)?;
        if !valid_aws_scope_component(region) || !valid_aws_json_action(action) {
            return Err(DestinationRequestError::InvalidAwsSigV4Configuration);
        }
        let authorization = AwsSigV4RequestAuthorization {
            service: signing.service.clone(),
            region: region.into(),
            credentials,
        };
        self.render_zeroizing_parts(
            &[],
            &[action.as_bytes()],
            None,
            Some(body),
            Some(authorization),
        )
    }

    /// Compile the maximum request authority of one side-effecting send, such
    /// as submitting work the destination then carries out.
    ///
    /// The authority is a frozen path rule and header names, script-authored
    /// query members, and host-owned Basic, Bearer, API-key header, or API-key
    /// query authentication. A POST send
    /// requires a JSON or form body. A GET send forbids a body and exists only
    /// behind [`QueryStringContentAcknowledgement`].
    ///
    /// The method type admits only send classes, so a read-only class cannot
    /// be compiled here:
    ///
    /// ```compile_fail
    /// use registry_platform_httputil::destination::{
    ///     DataDestinationRequestTemplate, DestinationAuthorizationTemplate, DestinationMethod,
    /// };
    ///
    /// let template = DataDestinationRequestTemplate::new_script_send(
    ///     DestinationMethod::Get,
    ///     "/submissions",
    ///     &[],
    ///     DestinationAuthorizationTemplate::Forbidden,
    ///     None,
    ///     None,
    ///     1_024,
    /// );
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn new_script_send(
        method: SideEffectingSendMethod,
        path_rule: &str,
        request_headers: &[&str],
        authorization: DestinationAuthorizationTemplate,
        api_key_header: Option<(&str, usize)>,
        api_key_query: Option<(&str, usize)>,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        Self::compile_script(
            DestinationMethod::SideEffectingSend(method),
            path_rule,
            request_headers,
            authorization,
            api_key_header,
            api_key_query,
            max_request_bytes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_script(
        method: DestinationMethod,
        path_rule: &str,
        request_headers: &[&str],
        authorization: DestinationAuthorizationTemplate,
        api_key_header: Option<(&str, usize)>,
        api_key_query: Option<(&str, usize)>,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        if api_key_header.is_some() && api_key_query.is_some() {
            return Err(DestinationRequestError::InvalidAuthorization);
        }
        let path_rule = compile_script_path_rule(path_rule)?;
        let mut retained_headers = Vec::with_capacity(request_headers.len());
        for raw_name in request_headers {
            let name = HeaderName::from_str(raw_name)
                .map_err(|_| DestinationRequestError::ForbiddenHeader)?;
            if is_forbidden_static_request_header(&name)
                || name == CONTENT_TYPE
                || retained_headers.contains(&name)
            {
                return Err(DestinationRequestError::ForbiddenHeader);
            }
            retained_headers.push(name);
        }
        let api_key = match (api_key_header, api_key_query) {
            (Some((raw_name, max_value_bytes)), None) => {
                let name = HeaderName::from_str(raw_name)
                    .map_err(|_| DestinationRequestError::ForbiddenHeader)?;
                if is_forbidden_static_request_header(&name)
                    || retained_headers.contains(&name)
                    || !(1..=MAX_DESTINATION_HEADER_VALUE_BYTES).contains(&max_value_bytes)
                {
                    return Err(DestinationRequestError::InvalidAuthorization);
                }
                Some(ScriptApiKeyPolicy::Header {
                    name,
                    max_value_bytes,
                })
            }
            (None, Some((name, max_value_bytes))) => {
                validate_script_query_name(name)?;
                if !(1..=MAX_DESTINATION_HEADER_VALUE_BYTES).contains(&max_value_bytes) {
                    return Err(DestinationRequestError::InvalidAuthorization);
                }
                Some(ScriptApiKeyPolicy::Query {
                    name: name.to_owned(),
                    max_value_bytes,
                })
            }
            (None, None) => None,
            (Some(_), Some(_)) => unreachable!("both API-key placements rejected above"),
        };
        let header_count = retained_headers.len()
            + usize::from(matches!(api_key, Some(ScriptApiKeyPolicy::Header { .. })))
            + usize::from(authorization != DestinationAuthorizationTemplate::Forbidden)
            + usize::from(method.carries_script_body());
        if header_count > MAX_DESTINATION_REQUEST_HEADERS
            || max_request_bytes == 0
            || max_request_bytes
                > MAX_DESTINATION_TARGET_BYTES
                    + MAX_DESTINATION_REQUEST_HEADER_BYTES
                    + MAX_DESTINATION_REQUEST_BODY_BYTES
        {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }
        if matches!(
            method,
            DestinationMethod::OAuth2ClientCredentialsPost | DestinationMethod::EventPost
        ) {
            return Err(DestinationRequestError::MethodSlotMismatch);
        }
        Ok(Self {
            method,
            fixed_path: path_rule_display(&path_rule),
            query: Vec::new(),
            headers: Vec::new(),
            authorization,
            body: match method {
                DestinationMethod::Get
                | DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Get(_)) => {
                    DestinationBodyTemplate::Forbidden
                }
                DestinationMethod::ReviewedReadOnlyPost
                | DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Post) => {
                    DestinationBodyTemplate::Required {
                        max_bytes: MAX_DESTINATION_REQUEST_BODY_BYTES,
                    }
                }
                DestinationMethod::OAuth2ClientCredentialsPost => unreachable!(),
                DestinationMethod::EventPost => unreachable!(),
            },
            max_target_bytes: MAX_DESTINATION_TARGET_BYTES,
            max_request_bytes,
            script_policy: Some(ScriptRequestPolicy {
                path_rule,
                request_headers: retained_headers,
                api_key,
            }),
            aws_json_signing: None,
            slot: PhantomData,
        })
    }

    /// Render one canonical script-selected target under its compiled authority.
    pub fn validate_script_request_shape(
        &self,
        target: &str,
        header_names: &[&str],
        body_format: Option<ScriptRequestBodyFormat>,
    ) -> Result<(), DestinationRequestError> {
        let policy = self
            .script_policy
            .as_ref()
            .ok_or(DestinationRequestError::TemplateValueCountMismatch)?;
        validate_destination_target(target)?;
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if !script_path_matches(&policy.path_rule, path)? {
            return Err(DestinationRequestError::InvalidTarget);
        }
        let mut query_count = 0_usize;
        for member in query.split('&').filter(|member| !member.is_empty()) {
            let (name, _) = member.split_once('=').unwrap_or((member, ""));
            let name = decode_script_component(name)?;
            validate_script_query_name(&name)?;
            if matches!(&policy.api_key, Some(ScriptApiKeyPolicy::Query { name: key, .. }) if key == &name)
            {
                return Err(DestinationRequestError::InvalidTarget);
            }
            query_count += 1;
        }
        if query_count
            + usize::from(matches!(
                &policy.api_key,
                Some(ScriptApiKeyPolicy::Query { .. })
            ))
            > MAX_DESTINATION_REQUEST_QUERY_COMPONENTS
        {
            return Err(DestinationRequestError::TooManyQueryComponents);
        }
        let mut retained = Vec::with_capacity(header_names.len());
        for raw_name in header_names {
            let name = HeaderName::from_str(raw_name)
                .map_err(|_| DestinationRequestError::ForbiddenHeader)?;
            if !policy.request_headers.contains(&name) || retained.contains(&name) {
                return Err(DestinationRequestError::ForbiddenHeader);
            }
            retained.push(name);
        }
        match (self.method, body_format) {
            (
                DestinationMethod::Get
                | DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Get(_)),
                None,
            )
            | (
                DestinationMethod::ReviewedReadOnlyPost
                | DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Post),
                Some(_),
            ) => Ok(()),
            _ => Err(DestinationRequestError::BodyPresenceMismatch),
        }
    }

    /// Render one canonical script-selected target under its compiled authority.
    #[allow(clippy::too_many_arguments)]
    pub fn render_script(
        &self,
        target: &str,
        header_values: &[(&str, &[u8])],
        authorization: Option<DestinationAuthorizationValue>,
        api_key: Option<Zeroizing<Vec<u8>>>,
        body_format: Option<ScriptRequestBodyFormat>,
        body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<DataDestinationRequest, DestinationRequestError> {
        let policy = self
            .script_policy
            .as_ref()
            .ok_or(DestinationRequestError::TemplateValueCountMismatch)?;
        self.validate_script_request_shape(
            target,
            &header_values
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            body_format,
        )?;
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let _ = path;
        let mut query_count = 0_usize;
        for member in query.split('&').filter(|member| !member.is_empty()) {
            let (name, _) = member.split_once('=').unwrap_or((member, ""));
            let name = decode_script_component(name)?;
            validate_script_query_name(&name)?;
            if matches!(&policy.api_key, Some(ScriptApiKeyPolicy::Query { name: key, .. }) if key == &name)
            {
                return Err(DestinationRequestError::InvalidTarget);
            }
            query_count += 1;
        }
        let api_key_query = matches!(policy.api_key, Some(ScriptApiKeyPolicy::Query { .. }));
        if query_count + usize::from(api_key_query) > MAX_DESTINATION_REQUEST_QUERY_COMPONENTS {
            return Err(DestinationRequestError::TooManyQueryComponents);
        }
        let authorization_kind_valid = match (
            self.authorization,
            authorization.as_ref().map(|value| value.kind),
        ) {
            (DestinationAuthorizationTemplate::Forbidden, None) => true,
            (
                DestinationAuthorizationTemplate::Basic { .. },
                Some(DestinationAuthorizationKind::Basic),
            ) => true,
            (
                DestinationAuthorizationTemplate::Bearer { .. },
                Some(DestinationAuthorizationKind::Bearer),
            ) => true,
            (
                DestinationAuthorizationTemplate::Scheme { scheme, .. },
                Some(DestinationAuthorizationKind::Scheme(value_scheme)),
            ) => value_scheme == scheme,
            _ => false,
        };
        if !authorization_kind_valid
            || authorization
                .as_ref()
                .is_some_and(|value| value.value.len() > self.authorization.max_value_bytes())
        {
            return Err(DestinationRequestError::InvalidAuthorization);
        }
        let mut headers = Vec::with_capacity(header_values.len() + 2);
        for (raw_name, value) in header_values {
            let name = HeaderName::from_str(raw_name)
                .map_err(|_| DestinationRequestError::ForbiddenHeader)?;
            if !policy.request_headers.contains(&name)
                || headers.iter().any(|(prior, _)| prior == name)
            {
                return Err(DestinationRequestError::ForbiddenHeader);
            }
            headers.push((name, Zeroizing::new((*value).to_vec())));
        }
        match (self.method, body_format, body.as_ref()) {
            (
                DestinationMethod::Get
                | DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Get(_)),
                None,
                None,
            ) => {}
            (
                DestinationMethod::ReviewedReadOnlyPost
                | DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Post),
                Some(format),
                Some(value),
            ) if !value.is_empty() => {
                let value: &[u8] = match format {
                    ScriptRequestBodyFormat::Json => b"application/json",
                    ScriptRequestBodyFormat::Form => b"application/x-www-form-urlencoded",
                };
                headers.push((CONTENT_TYPE, Zeroizing::new(value.to_vec())));
            }
            _ => return Err(DestinationRequestError::BodyPresenceMismatch),
        }
        let mut target = Zeroizing::new(target.as_bytes().to_vec());
        match (&policy.api_key, api_key) {
            (None, None) => {}
            (
                Some(ScriptApiKeyPolicy::Header {
                    name,
                    max_value_bytes,
                }),
                Some(value),
            ) if !value.is_empty() && value.len() <= *max_value_bytes => {
                headers.push((name.clone(), value));
            }
            (
                Some(ScriptApiKeyPolicy::Query {
                    name,
                    max_value_bytes,
                }),
                Some(value),
            ) if !value.is_empty() && value.len() <= *max_value_bytes => {
                target.push(if query.is_empty() { b'?' } else { b'&' });
                append_rfc3986_component(&mut target, name.as_bytes())?;
                target.push(b'=');
                append_rfc3986_component(&mut target, value.as_slice())?;
            }
            _ => return Err(DestinationRequestError::InvalidAuthorization),
        }
        if target.len() > self.max_target_bytes {
            return Err(DestinationRequestError::TargetTooLong);
        }
        let actual_bytes = target.len()
            + headers
                .iter()
                .map(|(name, value)| name.as_str().len() + value.len())
                .sum::<usize>()
            + authorization
                .as_ref()
                .map_or(0, |value| AUTHORIZATION.as_str().len() + value.value.len())
            + body.as_ref().map_or(0, |value| value.len());
        if actual_bytes > self.max_request_bytes {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }
        BoundedDestinationRequest::new_sensitive(
            self.method,
            target,
            headers,
            authorization.map(|value| DestinationAuthorization { value: value.value }),
            body,
            self.transport_requirement(),
        )
    }
}

impl<S: DestinationSlot> fmt::Debug for BoundedDestinationRequestTemplate<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedDestinationRequestTemplate")
            .field("slot", &S::DEBUG_NAME)
            .field("method", &self.method)
            .field("fixed_path", &"[REDACTED]")
            .field("query_count", &self.query.len())
            .field("header_count", &self.headers.len())
            .field("authorization", &self.authorization)
            .field("body", &self.body)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("script_policy", &self.script_policy.is_some())
            .finish()
    }
}

impl<S: DestinationSlot> BoundedDestinationRequestTemplate<S> {
    fn transport_requirement(&self) -> RequestTransportRequirement {
        let credential = S::CREDENTIAL_EXCHANGE
            || self.authorization != DestinationAuthorizationTemplate::Forbidden
            || self.aws_json_signing.is_some()
            || self
                .script_policy
                .as_ref()
                .is_some_and(|script| script.api_key.is_some());
        let headers = self.headers.iter().map(HeaderValueTemplate::name).chain(
            self.script_policy
                .iter()
                .flat_map(|script| &script.request_headers),
        );
        RequestTransportRequirement::classify(credential, headers)
    }

    pub(crate) fn validate_transport(
        &self,
        profile: DestinationProfile,
    ) -> Result<(), DestinationSendError> {
        self.transport_requirement().validate(profile)
    }

    /// Validate and freeze a reviewed request shape.
    pub fn new(
        method: DestinationMethod,
        fixed_path: &str,
        query: &[(&str, usize)],
        headers: &[(&str, usize)],
        authorization: DestinationAuthorizationTemplate,
        body: DestinationBodyTemplate,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        if matches!(
            method,
            DestinationMethod::OAuth2ClientCredentialsPost
                | DestinationMethod::EventPost
                | DestinationMethod::SideEffectingSend(_)
        ) {
            return Err(DestinationRequestError::MethodSlotMismatch);
        }
        let headers = headers
            .iter()
            .map(|(name, max_value_bytes)| HeaderTemplateInput::Dynamic {
                name,
                max_value_bytes: *max_value_bytes,
            })
            .collect::<Vec<_>>();
        Self::new_with_headers(
            RequestTemplateKind::General(method),
            fixed_path,
            query,
            &headers,
            authorization,
            body,
            max_request_bytes,
        )
    }

    /// Validate and freeze a request whose non-authorization header values are exact.
    pub fn new_with_exact_headers(
        method: DestinationMethod,
        fixed_path: &str,
        query: &[(&str, usize)],
        headers: &[(&str, &[u8])],
        authorization: DestinationAuthorizationTemplate,
        body: DestinationBodyTemplate,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        if matches!(
            method,
            DestinationMethod::OAuth2ClientCredentialsPost
                | DestinationMethod::EventPost
                | DestinationMethod::SideEffectingSend(_)
        ) {
            return Err(DestinationRequestError::MethodSlotMismatch);
        }
        let headers = headers
            .iter()
            .map(|(name, value)| HeaderTemplateInput::Exact { name, value })
            .collect::<Vec<_>>();
        Self::new_with_headers(
            RequestTemplateKind::General(method),
            fixed_path,
            query,
            &headers,
            authorization,
            body,
            max_request_bytes,
        )
    }

    /// Which authorization template an OAuth2 client-credentials template
    /// may carry.
    ///
    /// The closed slot admits no authorization, as reviewed, or one Basic
    /// value riding the url-encoded form format: the Basic value carries
    /// the client credential, and the body carries the grant. The JSON
    /// format stays authorization-free, and Bearer is refused on
    /// the slot outright, so an access token can never be presented to a
    /// token endpoint as a client credential.
    fn oauth2_credential_authorization_admissible(
        authorization: DestinationAuthorizationTemplate,
        format: OAuth2ClientCredentialsBodyFormat,
    ) -> bool {
        match authorization {
            DestinationAuthorizationTemplate::Forbidden => true,
            DestinationAuthorizationTemplate::Basic { .. } => {
                format == OAuth2ClientCredentialsBodyFormat::FormClientSecretBody
            }
            DestinationAuthorizationTemplate::Bearer { .. } => false,
            DestinationAuthorizationTemplate::Scheme { .. } => false,
        }
    }

    fn new_with_headers(
        kind: RequestTemplateKind,
        fixed_path: &str,
        query: &[(&str, usize)],
        headers: &[HeaderTemplateInput<'_>],
        authorization: DestinationAuthorizationTemplate,
        body: DestinationBodyTemplate,
        max_request_bytes: usize,
    ) -> Result<Self, DestinationRequestError> {
        let (method, oauth_format) = match kind {
            RequestTemplateKind::General(method) => (method, None),
            RequestTemplateKind::OAuth2ClientCredentials(format) => {
                (DestinationMethod::OAuth2ClientCredentialsPost, Some(format))
            }
            RequestTemplateKind::SignedEventDelivery => (DestinationMethod::EventPost, None),
        };
        validate_fixed_destination_path(fixed_path)?;
        if query.len() > MAX_DESTINATION_REQUEST_QUERY_COMPONENTS {
            return Err(DestinationRequestError::TooManyQueryComponents);
        }
        if headers.len() + usize::from(authorization != DestinationAuthorizationTemplate::Forbidden)
            > MAX_DESTINATION_REQUEST_HEADERS
        {
            return Err(DestinationRequestError::TooManyHeaders);
        }
        if method == DestinationMethod::OAuth2ClientCredentialsPost
            && (!query.is_empty()
                || !closed_oauth_headers(
                    headers,
                    oauth_format.ok_or(DestinationRequestError::MethodSlotMismatch)?,
                ))
        {
            return Err(DestinationRequestError::MethodSlotMismatch);
        }
        if method == DestinationMethod::EventPost
            && (!query.is_empty() || !closed_signed_event_headers(headers))
        {
            return Err(DestinationRequestError::MethodSlotMismatch);
        }
        let max_body_bytes = body.max_bytes();
        if max_body_bytes > MAX_DESTINATION_REQUEST_BODY_BYTES {
            return Err(DestinationRequestError::BodyTooLarge);
        }
        match method {
            DestinationMethod::SideEffectingSend(_) => {
                return Err(DestinationRequestError::MethodSlotMismatch);
            }
            DestinationMethod::Get if S::CREDENTIAL_EXCHANGE || S::EVENT_DELIVERY => {
                return Err(DestinationRequestError::MethodSlotMismatch);
            }
            DestinationMethod::Get if body != DestinationBodyTemplate::Forbidden => {
                return Err(DestinationRequestError::GetBodyDenied);
            }
            DestinationMethod::ReviewedReadOnlyPost
                if S::CREDENTIAL_EXCHANGE
                    || S::EVENT_DELIVERY
                    || !matches!(body, DestinationBodyTemplate::Required { max_bytes } if max_bytes > 0) =>
            {
                return Err(DestinationRequestError::MethodSlotMismatch);
            }
            DestinationMethod::EventPost
                if !S::EVENT_DELIVERY
                    || authorization != DestinationAuthorizationTemplate::Forbidden
                    || !matches!(body, DestinationBodyTemplate::Required { max_bytes } if max_bytes > 0) =>
            {
                return Err(DestinationRequestError::MethodSlotMismatch);
            }
            DestinationMethod::OAuth2ClientCredentialsPost
                if !S::CREDENTIAL_EXCHANGE
                    || !Self::oauth2_credential_authorization_admissible(
                        authorization,
                        oauth_format.ok_or(DestinationRequestError::MethodSlotMismatch)?,
                    )
                    || !matches!(body, DestinationBodyTemplate::Required { max_bytes } if max_bytes > 0) =>
            {
                return Err(DestinationRequestError::MethodSlotMismatch);
            }
            _ => {}
        }
        let max_authorization_bytes = authorization.max_value_bytes();
        let authorization_bound_valid = match authorization {
            DestinationAuthorizationTemplate::Forbidden => true,
            DestinationAuthorizationTemplate::Basic { max_value_bytes } => {
                (7..=MAX_DESTINATION_HEADER_VALUE_BYTES).contains(&max_value_bytes)
            }
            DestinationAuthorizationTemplate::Bearer { max_value_bytes } => {
                (8..=MAX_DESTINATION_HEADER_VALUE_BYTES).contains(&max_value_bytes)
            }
            DestinationAuthorizationTemplate::Scheme {
                scheme,
                max_value_bytes,
            } => ((scheme.as_str().len() + 2)..=MAX_DESTINATION_HEADER_VALUE_BYTES)
                .contains(&max_value_bytes),
        };
        if !authorization_bound_valid {
            return Err(DestinationRequestError::InvalidAuthorization);
        }

        let mut target_bytes = fixed_path.len();
        let mut retained_query = Vec::with_capacity(query.len());
        for (index, (name, max_value_bytes)) in query.iter().copied().enumerate() {
            if name.is_empty()
                || name.len() > 128
                || !name.is_ascii()
                || name.chars().any(char::is_control)
            {
                return Err(DestinationRequestError::InvalidTarget);
            }
            target_bytes = target_bytes
                .checked_add(usize::from(index == 0))
                .and_then(|total| total.checked_add(usize::from(index > 0)))
                .and_then(|total| total.checked_add(name.len().saturating_mul(3)))
                .and_then(|total| total.checked_add(1))
                .and_then(|total| total.checked_add(max_value_bytes.saturating_mul(3)))
                .ok_or(DestinationRequestError::TemplateBoundsExceeded)?;
            retained_query.push(QueryValueTemplate {
                name: name.to_owned(),
                max_value_bytes,
            });
        }
        if target_bytes > MAX_DESTINATION_TARGET_BYTES {
            return Err(DestinationRequestError::TargetTooLong);
        }

        let mut header_bytes = if max_authorization_bytes == 0 {
            0
        } else {
            AUTHORIZATION.as_str().len() + max_authorization_bytes
        };
        let mut retained_headers = Vec::with_capacity(headers.len());
        for (index, header) in headers.iter().enumerate() {
            let (raw_name, max_value_bytes, exact_value) = match header {
                HeaderTemplateInput::Dynamic {
                    name,
                    max_value_bytes,
                } => (*name, *max_value_bytes, None),
                HeaderTemplateInput::Exact { name, value } => (*name, value.len(), Some(*value)),
            };
            let name = HeaderName::from_str(raw_name)
                .map_err(|_| DestinationRequestError::ForbiddenHeader)?;
            if is_forbidden_static_request_header(&name) {
                return Err(DestinationRequestError::ForbiddenHeader);
            }
            if retained_headers[..index]
                .iter()
                .any(|prior: &HeaderValueTemplate| prior.name() == name)
            {
                return Err(DestinationRequestError::DuplicateHeader);
            }
            if max_value_bytes > MAX_DESTINATION_HEADER_VALUE_BYTES {
                return Err(DestinationRequestError::HeaderValueTooLong);
            }
            if exact_value.is_some_and(|value| !is_valid_header_value(value)) {
                return Err(DestinationRequestError::InvalidHeaderValue);
            }
            header_bytes = header_bytes
                .checked_add(name.as_str().len())
                .and_then(|total| total.checked_add(max_value_bytes))
                .ok_or(DestinationRequestError::HeaderBytesExceeded)?;
            retained_headers.push(match exact_value {
                Some(value) => HeaderValueTemplate::Exact {
                    name,
                    value: value.into(),
                },
                None => HeaderValueTemplate::Dynamic {
                    name,
                    max_value_bytes,
                },
            });
        }
        if header_bytes > MAX_DESTINATION_REQUEST_HEADER_BYTES {
            return Err(DestinationRequestError::HeaderBytesExceeded);
        }
        let worst_case = target_bytes
            .checked_add(header_bytes)
            .and_then(|total| total.checked_add(max_body_bytes))
            .ok_or(DestinationRequestError::TemplateBoundsExceeded)?;
        if worst_case > max_request_bytes {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }

        Ok(Self {
            method,
            fixed_path: fixed_path.to_owned(),
            query: retained_query,
            headers: retained_headers,
            authorization,
            body,
            max_target_bytes: target_bytes,
            max_request_bytes,
            script_policy: None,
            aws_json_signing: None,
            slot: PhantomData,
        })
    }

    /// Render bounded values into the opaque slot-typed request capability.
    pub fn render(
        &self,
        query_values: &[&str],
        header_values: &[&[u8]],
        authorization: Option<DestinationAuthorizationValue>,
        body: Option<Vec<u8>>,
    ) -> Result<BoundedDestinationRequest<S>, DestinationRequestError> {
        self.render_zeroizing(
            query_values,
            header_values,
            authorization,
            body.map(Zeroizing::new),
        )
    }

    /// Render a request while retaining a caller-produced sensitive body in zeroizing storage.
    pub fn render_zeroizing(
        &self,
        query_values: &[&str],
        header_values: &[&[u8]],
        authorization: Option<DestinationAuthorizationValue>,
        body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<BoundedDestinationRequest<S>, DestinationRequestError> {
        self.render_zeroizing_parts(query_values, header_values, authorization, body, None)
    }

    fn render_zeroizing_parts(
        &self,
        query_values: &[&str],
        header_values: &[&[u8]],
        authorization: Option<DestinationAuthorizationValue>,
        body: Option<Zeroizing<Vec<u8>>>,
        aws_sigv4: Option<AwsSigV4RequestAuthorization>,
    ) -> Result<BoundedDestinationRequest<S>, DestinationRequestError> {
        if self.aws_json_signing.is_some() != aws_sigv4.is_some() {
            return Err(DestinationRequestError::AuthorizationShapeMismatch);
        }
        let dynamic_header_count = self
            .headers
            .iter()
            .filter(|header| header.is_dynamic())
            .count();
        if query_values.len() != self.query.len() || header_values.len() != dynamic_header_count {
            return Err(DestinationRequestError::TemplateValueCountMismatch);
        }
        if self.method == DestinationMethod::EventPost
            && header_values.iter().any(|value| value.is_empty())
        {
            return Err(DestinationRequestError::InvalidHeaderValue);
        }
        if self
            .query
            .iter()
            .zip(query_values)
            .any(|(template, value)| value.len() > template.max_value_bytes)
            || self
                .headers
                .iter()
                .filter(|header| header.is_dynamic())
                .zip(header_values)
                .any(|(template, value)| value.len() > template.max_value_bytes())
            || body
                .as_ref()
                .is_some_and(|value| value.len() > self.body.max_bytes())
        {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }
        match (self.authorization, authorization.as_ref()) {
            (DestinationAuthorizationTemplate::Forbidden, None) => {}
            (DestinationAuthorizationTemplate::Basic { .. }, Some(value))
                if value.kind == DestinationAuthorizationKind::Basic => {}
            (DestinationAuthorizationTemplate::Bearer { .. }, Some(value))
                if value.kind == DestinationAuthorizationKind::Bearer => {}
            (DestinationAuthorizationTemplate::Scheme { scheme, .. }, Some(value))
                if value.kind == DestinationAuthorizationKind::Scheme(scheme) => {}
            _ => return Err(DestinationRequestError::AuthorizationShapeMismatch),
        }
        if authorization
            .as_ref()
            .is_some_and(|value| value.value.len() > self.authorization.max_value_bytes())
        {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }
        match (self.body, body.as_ref()) {
            (DestinationBodyTemplate::Forbidden, None) => {}
            (DestinationBodyTemplate::Required { .. }, Some(value)) if !value.is_empty() => {}
            _ => return Err(DestinationRequestError::BodyPresenceMismatch),
        }
        if self.method == DestinationMethod::EventPost {
            let event_body = body
                .as_ref()
                .ok_or(DestinationRequestError::BodyPresenceMismatch)?;
            let value = parse_json_strict(event_body)
                .map_err(|_| DestinationRequestError::InvalidEventBody)?;
            let canonical =
                canonicalize_json(&value).map_err(|_| DestinationRequestError::InvalidEventBody)?;
            if canonical.as_slice() != event_body.as_slice() {
                return Err(DestinationRequestError::InvalidEventBody);
            }
        }

        let mut target = BoundedTargetWriter::new(self.max_target_bytes);
        target.extend_from_slice(self.fixed_path.as_bytes())?;
        for (index, (template, value)) in self.query.iter().zip(query_values).enumerate() {
            target.push(if index == 0 { b'?' } else { b'&' })?;
            append_form_component(&mut target, template.name.as_bytes())?;
            target.push(b'=')?;
            append_form_component(&mut target, value.as_bytes())?;
        }
        let target = target.into_inner();
        let mut dynamic_values = header_values.iter();
        let headers = self
            .headers
            .iter()
            .map(|template| match template {
                HeaderValueTemplate::Dynamic { name, .. } => {
                    let value = dynamic_values
                        .next()
                        .ok_or(DestinationRequestError::TemplateValueCountMismatch)?;
                    Ok((name.clone(), Zeroizing::new((*value).to_vec())))
                }
                HeaderValueTemplate::Exact { name, value } => {
                    Ok((name.clone(), Zeroizing::new(value.to_vec())))
                }
            })
            .collect::<Result<Vec<_>, DestinationRequestError>>()?;
        let actual_bytes = target
            .len()
            .checked_add(
                headers
                    .iter()
                    .map(|(name, value)| name.as_str().len() + value.len())
                    .sum::<usize>(),
            )
            .and_then(|total| {
                total.checked_add(
                    authorization
                        .as_ref()
                        .map_or(0, |value| AUTHORIZATION.as_str().len() + value.value.len()),
                )
            })
            .and_then(|total| total.checked_add(body.as_ref().map_or(0, |value| value.len())))
            .ok_or(DestinationRequestError::TemplateBoundsExceeded)?;
        if actual_bytes > self.max_request_bytes {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }
        let authorization =
            authorization.map(|value| DestinationAuthorization { value: value.value });
        let mut request = BoundedDestinationRequest::new_sensitive(
            self.method,
            target,
            headers,
            authorization,
            body,
            self.transport_requirement(),
        )?;
        request.aws_sigv4 = aws_sigv4;
        Ok(request)
    }
}

fn closed_oauth_headers(
    headers: &[HeaderTemplateInput<'_>],
    format: OAuth2ClientCredentialsBodyFormat,
) -> bool {
    if headers.len() != 2 {
        return false;
    }
    let mut accept = false;
    let mut content_type = false;
    for header in headers {
        let HeaderTemplateInput::Exact { name, value } = header else {
            return false;
        };
        match (*name, *value) {
            ("accept", b"application/json") => accept = true,
            ("content-type", b"application/json")
                if format == OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody =>
            {
                content_type = true;
            }
            ("content-type", b"application/x-www-form-urlencoded")
                if format == OAuth2ClientCredentialsBodyFormat::FormClientSecretBody =>
            {
                content_type = true;
            }
            _ => return false,
        }
    }
    accept && content_type
}

const SIGNED_RECIPIENT_EVENT_HEADERS: [HeaderTemplateInput<'static>; 6] = [
    HeaderTemplateInput::Exact {
        name: "accept",
        value: b"application/json",
    },
    HeaderTemplateInput::Exact {
        name: "content-type",
        value: b"application/json",
    },
    HeaderTemplateInput::Dynamic {
        name: "webhook-id",
        max_value_bytes: 128,
    },
    HeaderTemplateInput::Dynamic {
        name: "webhook-timestamp",
        max_value_bytes: 20,
    },
    HeaderTemplateInput::Dynamic {
        name: "webhook-signature",
        max_value_bytes: 256,
    },
    HeaderTemplateInput::Dynamic {
        name: "registry-recipient-binding",
        max_value_bytes: 256,
    },
];

const SIGNED_EVENT_HEADERS: [HeaderTemplateInput<'static>; 5] = [
    HeaderTemplateInput::Exact {
        name: "accept",
        value: b"application/json",
    },
    HeaderTemplateInput::Exact {
        name: "content-type",
        value: b"application/json",
    },
    HeaderTemplateInput::Dynamic {
        name: "webhook-id",
        max_value_bytes: 256,
    },
    HeaderTemplateInput::Dynamic {
        name: "webhook-timestamp",
        max_value_bytes: 20,
    },
    HeaderTemplateInput::Dynamic {
        name: "webhook-signature",
        max_value_bytes: 256,
    },
];

fn closed_signed_event_headers(headers: &[HeaderTemplateInput<'_>]) -> bool {
    headers == SIGNED_EVENT_HEADERS || headers == SIGNED_RECIPIENT_EVENT_HEADERS
}

struct BoundedTargetWriter {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl BoundedTargetWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(limit)),
            limit,
        }
    }

    fn push(&mut self, byte: u8) -> Result<(), DestinationRequestError> {
        if self.bytes.len() >= self.limit || self.bytes.len() >= self.bytes.capacity() {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }
        self.bytes.push(byte);
        Ok(())
    }

    fn extend_from_slice(&mut self, value: &[u8]) -> Result<(), DestinationRequestError> {
        let next_len = self
            .bytes
            .len()
            .checked_add(value.len())
            .ok_or(DestinationRequestError::TemplateBoundsExceeded)?;
        if next_len > self.limit || next_len > self.bytes.capacity() {
            return Err(DestinationRequestError::TemplateBoundsExceeded);
        }
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}

fn append_form_component(
    output: &mut BoundedTargetWriter,
    value: &[u8],
) -> Result<(), DestinationRequestError> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                output.push(*byte)?;
            }
            b' ' => output.push(b'+')?,
            _ => {
                output.push(b'%')?;
                output.push(HEX[usize::from(*byte >> 4)])?;
                output.push(HEX[usize::from(*byte & 0x0f)])?;
            }
        }
    }
    Ok(())
}

fn append_rfc3986_component(
    output: &mut Zeroizing<Vec<u8>>,
    value: &[u8],
) -> Result<(), DestinationRequestError> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value {
        let additional = if matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~')
        {
            1
        } else {
            3
        };
        if output.len() + additional > MAX_DESTINATION_TARGET_BYTES {
            return Err(DestinationRequestError::TargetTooLong);
        }
        if additional == 1 {
            output.push(*byte);
        } else {
            output.push(b'%');
            output.push(HEX[usize::from(*byte >> 4)]);
            output.push(HEX[usize::from(*byte & 0x0f)]);
        }
    }
    Ok(())
}

fn compile_script_path_rule(path: &str) -> Result<ScriptPathRule, DestinationRequestError> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > MAX_DESTINATION_TARGET_BYTES
        || !path.is_ascii()
        || path.contains(['?', '#', '\\', '%'])
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(DestinationRequestError::InvalidTarget);
    }
    let trailing_slash = path.len() > 1 && path.ends_with('/');
    let raw = path.strip_prefix('/').unwrap_or(path);
    if raw.contains("//") {
        return Err(DestinationRequestError::NonCanonicalTarget);
    }
    let mut segments = Vec::new();
    let mut wildcard = false;
    for (index, segment) in raw.split('/').enumerate() {
        if segment.is_empty() {
            continue;
        }
        match segment {
            "." | ".." => return Err(DestinationRequestError::NonCanonicalTarget),
            "*" => {
                wildcard = true;
                segments.push(ScriptPathSegment::One);
            }
            "**" if index + 1 == raw.split('/').count() => {
                wildcard = true;
                segments.push(ScriptPathSegment::Descendants);
            }
            "**" => return Err(DestinationRequestError::InvalidTarget),
            _ if segment.contains('*') => return Err(DestinationRequestError::InvalidTarget),
            _ => segments.push(ScriptPathSegment::Exact(segment.to_owned())),
        }
    }
    if wildcard {
        if trailing_slash {
            return Err(DestinationRequestError::InvalidTarget);
        }
        Ok(ScriptPathRule::Segments(segments))
    } else {
        Ok(ScriptPathRule::Exact(
            path.split('/').map(str::to_owned).collect(),
        ))
    }
}

/// Whether a reviewed script may set this ordinary request header name.
pub fn is_script_writable_request_header_name(name: &str) -> bool {
    HeaderName::from_str(name)
        .is_ok_and(|name| name != CONTENT_TYPE && !is_forbidden_static_request_header(&name))
}

fn path_rule_display(rule: &ScriptPathRule) -> String {
    match rule {
        ScriptPathRule::Exact(parts) => parts.join("/"),
        ScriptPathRule::Segments(segments) => format!(
            "/{}",
            segments
                .iter()
                .map(|segment| match segment {
                    ScriptPathSegment::Exact(value) => value.as_str(),
                    ScriptPathSegment::One => "*",
                    ScriptPathSegment::Descendants => "**",
                })
                .collect::<Vec<_>>()
                .join("/")
        ),
    }
}

fn script_path_matches(rule: &ScriptPathRule, path: &str) -> Result<bool, DestinationRequestError> {
    let decoded = path
        .split('/')
        .map(decode_script_component)
        .collect::<Result<Vec<_>, _>>()?;
    match rule {
        ScriptPathRule::Exact(expected) => Ok(&decoded == expected),
        ScriptPathRule::Segments(expected) => {
            let actual = decoded
                .iter()
                .skip(1)
                .filter(|segment| !segment.is_empty())
                .collect::<Vec<_>>();
            if path
                .strip_prefix('/')
                .is_some_and(|path| path.contains("//"))
            {
                return Ok(false);
            }
            let descendants = matches!(expected.last(), Some(ScriptPathSegment::Descendants));
            let fixed_len = expected.len() - usize::from(descendants);
            if actual.len() < fixed_len || (!descendants && actual.len() != fixed_len) {
                return Ok(false);
            }
            Ok(expected[..fixed_len]
                .iter()
                .zip(actual)
                .all(|(rule, value)| match rule {
                    ScriptPathSegment::Exact(expected) => expected.as_str() == value.as_str(),
                    ScriptPathSegment::One => !value.is_empty(),
                    ScriptPathSegment::Descendants => false,
                }))
        }
    }
}

fn validate_script_query_name(name: &str) -> Result<(), DestinationRequestError> {
    if name.is_empty() || name.len() > 128 || name.chars().any(|character| character.is_control()) {
        return Err(DestinationRequestError::InvalidTarget);
    }
    Ok(())
}

fn decode_script_component(value: &str) -> Result<String, DestinationRequestError> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            output.push(bytes[index]);
            index += 1;
            continue;
        }
        let high = bytes
            .get(index + 1)
            .copied()
            .and_then(|byte| byte.is_ascii_hexdigit().then_some(byte));
        let low = bytes
            .get(index + 2)
            .copied()
            .and_then(|byte| byte.is_ascii_hexdigit().then_some(byte));
        let decode = |byte: u8| match byte {
            b'0'..=b'9' => byte - b'0',
            b'A'..=b'F' => byte - b'A' + 10,
            b'a'..=b'f' => byte - b'a' + 10,
            _ => 0,
        };
        output.push(
            high.zip(low)
                .map(|(high, low)| decode(high) * 16 + decode(low))
                .ok_or(DestinationRequestError::InvalidTarget)?,
        );
        index += 3;
    }
    String::from_utf8(output).map_err(|_| DestinationRequestError::InvalidTarget)
}

/// Unicode controls and invisible format characters that cannot be part of a
/// reviewed path selector. In addition to Unicode `Control`, this closes the
/// bidi, zero-width, line/paragraph, annotation, and tag controls that could
/// make an upstream target render differently from its committed byte form.
pub fn disallowed_path_scalar(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}'
        )
}

/// One bounded operation request tied to a data or credential destination slot.
///
/// The type is intentionally not `Clone`. Its custom `Debug` implementation
/// reveals no target, header, authorization, or body value.
/// Production dependents cannot construct this capability directly; reviewed
/// request templates own its construction:
///
/// ```compile_fail
/// use registry_platform_httputil::destination::{
///     DataDestinationRequest, DestinationMethod,
/// };
///
/// let _ = DataDestinationRequest::new(
///     DestinationMethod::Get,
///     "/records",
///     Vec::new(),
///     None,
///     None,
/// );
/// ```
pub struct BoundedDestinationRequest<S: DestinationSlot> {
    method: DestinationMethod,
    target: Zeroizing<Vec<u8>>,
    headers: Vec<SensitiveHeader>,
    authorization: Option<DestinationAuthorization>,
    aws_sigv4: Option<AwsSigV4RequestAuthorization>,
    body: Option<Zeroizing<Vec<u8>>>,
    /// Transport requirement of the full compiled template, including
    /// capabilities that the rendered request did not use.
    declared_transport: RequestTransportRequirement,
    slot: PhantomData<fn() -> S>,
}

struct SensitiveHeader {
    name: HeaderName,
    value: Zeroizing<Vec<u8>>,
}

/// Registry-data operation request.
pub type DataDestinationRequest = BoundedDestinationRequest<DataDestination>;
/// Event-delivery operation request.
pub type EventDestinationRequest = BoundedDestinationRequest<EventDestination>;

impl<S: DestinationSlot> fmt::Debug for BoundedDestinationRequest<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedDestinationRequest")
            .field("slot", &S::DEBUG_NAME)
            .field("method", &self.method)
            .field("target", &"[REDACTED]")
            .field("headers", &"[REDACTED]")
            .field("authorization", &"[REDACTED]")
            .field("aws_sigv4", &"[REDACTED]")
            .field("body", &"[REDACTED]")
            .field("declared_transport", &self.declared_transport)
            .finish()
    }
}

impl<S: DestinationSlot> BoundedDestinationRequest<S> {
    /// Validate and consume a bounded operation shape.
    ///
    /// Static headers cannot set authority, framing, proxy, forwarding,
    /// cookie, or authorization fields. Authorization is accepted only through
    /// [`DestinationAuthorization`]. Header values are marked sensitive before
    /// retention.
    #[cfg(test)]
    fn new(
        method: DestinationMethod,
        target: &str,
        headers: Vec<(HeaderName, Vec<u8>)>,
        authorization: Option<DestinationAuthorization>,
        body: Option<Vec<u8>>,
    ) -> Result<Self, DestinationRequestError> {
        let declared_transport = RequestTransportRequirement::classify(
            S::CREDENTIAL_EXCHANGE || authorization.is_some(),
            headers.iter().map(|(name, _)| name),
        );
        let target = Zeroizing::new(target.as_bytes().to_vec());
        let headers = headers
            .into_iter()
            .map(|(name, value)| (name, Zeroizing::new(value)))
            .collect();
        let body = body.map(Zeroizing::new);
        Self::new_sensitive(
            method,
            target,
            headers,
            authorization,
            body,
            declared_transport,
        )
    }

    fn new_sensitive(
        method: DestinationMethod,
        target: Zeroizing<Vec<u8>>,
        headers: Vec<(HeaderName, Zeroizing<Vec<u8>>)>,
        authorization: Option<DestinationAuthorization>,
        body: Option<Zeroizing<Vec<u8>>>,
        declared_transport: RequestTransportRequirement,
    ) -> Result<Self, DestinationRequestError> {
        let target_text =
            std::str::from_utf8(&target).map_err(|_| DestinationRequestError::InvalidTarget)?;
        validate_destination_target(target_text)?;
        if headers.len() + usize::from(authorization.is_some()) > MAX_DESTINATION_REQUEST_HEADERS {
            return Err(DestinationRequestError::TooManyHeaders);
        }
        if body
            .as_ref()
            .is_some_and(|body| body.len() > MAX_DESTINATION_REQUEST_BODY_BYTES)
        {
            return Err(DestinationRequestError::BodyTooLarge);
        }
        if method.as_reqwest() == reqwest::Method::GET && body.is_some() {
            return Err(DestinationRequestError::GetBodyDenied);
        }
        PathAndQuery::from_str(target_text).map_err(|_| DestinationRequestError::InvalidTarget)?;

        let mut aggregate_bytes = authorization.as_ref().map_or(0, |authorization| {
            AUTHORIZATION.as_str().len() + authorization.value.len()
        });
        if aggregate_bytes > MAX_DESTINATION_REQUEST_HEADER_BYTES {
            return Err(DestinationRequestError::HeaderBytesExceeded);
        }
        for (index, (name, value)) in headers.iter().enumerate() {
            if is_forbidden_static_request_header(name) {
                return Err(DestinationRequestError::ForbiddenHeader);
            }
            if headers[..index]
                .iter()
                .any(|(prior_name, _)| prior_name == name)
            {
                return Err(DestinationRequestError::DuplicateHeader);
            }
            if value.len() > MAX_DESTINATION_HEADER_VALUE_BYTES {
                return Err(DestinationRequestError::HeaderValueTooLong);
            }
            if !is_valid_header_value(value) {
                return Err(DestinationRequestError::InvalidHeaderValue);
            }
            aggregate_bytes = aggregate_bytes
                .checked_add(name.as_str().len())
                .and_then(|total| total.checked_add(value.len()))
                .ok_or(DestinationRequestError::HeaderBytesExceeded)?;
            if aggregate_bytes > MAX_DESTINATION_REQUEST_HEADER_BYTES {
                return Err(DestinationRequestError::HeaderBytesExceeded);
            }
        }

        let retained_headers = headers
            .into_iter()
            .map(|(name, value)| SensitiveHeader { name, value })
            .collect();

        Ok(Self {
            method,
            target,
            headers: retained_headers,
            authorization,
            aws_sigv4: None,
            body,
            declared_transport,
            slot: PhantomData,
        })
    }
}

const AWS_SIGV4_ALGORITHM: &[u8] = b"AWS4-HMAC-SHA256";
const AWS_SIGV4_TERMINATOR: &[u8] = b"aws4_request";
const MAX_AWS_SIGV4_AUTHORIZATION_BYTES: usize = 1_024;
type AwsSigV4HeaderValues = Vec<(HeaderName, Zeroizing<Vec<u8>>)>;

fn valid_aws_scope_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_AWS_SIGV4_SCOPE_COMPONENT_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_aws_json_action(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_AWS_JSON_ACTION_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn aws_sigv4_reserved_request_bytes(service_bytes: usize) -> usize {
    let signed_header_names =
        b"content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target";
    let authorization_bytes = AWS_SIGV4_ALGORITHM.len()
        + b" Credential=".len()
        + MAX_AWS_SIGV4_ACCESS_KEY_ID_BYTES
        + 1
        + 8
        + 1
        + MAX_AWS_SIGV4_SCOPE_COMPONENT_BYTES
        + 1
        + service_bytes
        + 1
        + AWS_SIGV4_TERMINATOR.len()
        + b", SignedHeaders=".len()
        + signed_header_names.len()
        + b", Signature=".len()
        + 64;
    debug_assert!(authorization_bytes <= MAX_AWS_SIGV4_AUTHORIZATION_BYTES);
    HOST.as_str().len()
        + MAX_DESTINATION_ORIGIN_URL_BYTES
        + "x-amz-date".len()
        + 16
        + "x-amz-content-sha256".len()
        + 64
        + "x-amz-security-token".len()
        + MAX_AWS_SIGV4_SESSION_TOKEN_BYTES
        + AUTHORIZATION.as_str().len()
        + MAX_AWS_SIGV4_AUTHORIZATION_BYTES
}

fn aws_sigv4_headers(
    method: DestinationMethod,
    operation_url: &Url,
    target: &PathAndQuery,
    headers: &[SensitiveHeader],
    body: &[u8],
    signing: &AwsSigV4RequestAuthorization,
    now: DateTime<Utc>,
) -> Result<AwsSigV4HeaderValues, DestinationSendError> {
    if method != DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Post)
        || target.path() != "/"
        || target.query().is_some()
        || !valid_aws_scope_component(&signing.service)
        || !valid_aws_scope_component(&signing.region)
        || headers.len() != 2
    {
        return Err(DestinationSendError::InvalidFrozenRequest);
    }
    let content_type = headers
        .iter()
        .find(|header| header.name == CONTENT_TYPE)
        .map(|header| header.value.as_slice())
        .ok_or(DestinationSendError::InvalidFrozenRequest)?;
    let action = headers
        .iter()
        .find(|header| header.name.as_str() == "x-amz-target")
        .map(|header| header.value.as_slice())
        .ok_or(DestinationSendError::InvalidFrozenRequest)?;
    if content_type != b"application/x-amz-json-1.0"
        || std::str::from_utf8(action).map_or(true, |value| !valid_aws_json_action(value))
    {
        return Err(DestinationSendError::InvalidFrozenRequest);
    }

    let authority = &operation_url[::url::Position::BeforeHost..::url::Position::AfterPort];
    if authority.is_empty()
        || authority.len() > MAX_DESTINATION_ORIGIN_URL_BYTES
        || !is_valid_header_value(authority.as_bytes())
    {
        return Err(DestinationSendError::InvalidFrozenRequest);
    }
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let short_date = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(body);
    let signed_headers = if signing.credentials.session_token.is_some() {
        "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target"
    } else {
        "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target"
    };

    let mut canonical = Zeroizing::new(Vec::with_capacity(
        body.len().min(256) + authority.len() + action.len() + 512,
    ));
    canonical.extend_from_slice(b"POST\n/\n\ncontent-type:");
    canonical.extend_from_slice(content_type);
    canonical.extend_from_slice(b"\nhost:");
    canonical.extend_from_slice(authority.as_bytes());
    canonical.extend_from_slice(b"\nx-amz-content-sha256:");
    canonical.extend_from_slice(payload_hash.as_bytes());
    canonical.extend_from_slice(b"\nx-amz-date:");
    canonical.extend_from_slice(amz_date.as_bytes());
    canonical.push(b'\n');
    if let Some(token) = &signing.credentials.session_token {
        canonical.extend_from_slice(b"x-amz-security-token:");
        canonical.extend_from_slice(token.as_slice());
        canonical.push(b'\n');
    }
    canonical.extend_from_slice(b"x-amz-target:");
    canonical.extend_from_slice(action);
    canonical.push(b'\n');
    canonical.push(b'\n');
    canonical.extend_from_slice(signed_headers.as_bytes());
    canonical.push(b'\n');
    canonical.extend_from_slice(payload_hash.as_bytes());
    let canonical_hash = sha256_hex(canonical.as_slice());

    let mut credential_scope =
        String::with_capacity(short_date.len() + signing.region.len() + signing.service.len() + 16);
    credential_scope.push_str(&short_date);
    credential_scope.push('/');
    credential_scope.push_str(&signing.region);
    credential_scope.push('/');
    credential_scope.push_str(&signing.service);
    credential_scope.push('/');
    credential_scope.push_str("aws4_request");

    let mut string_to_sign = Vec::with_capacity(160);
    string_to_sign.extend_from_slice(AWS_SIGV4_ALGORITHM);
    string_to_sign.push(b'\n');
    string_to_sign.extend_from_slice(amz_date.as_bytes());
    string_to_sign.push(b'\n');
    string_to_sign.extend_from_slice(credential_scope.as_bytes());
    string_to_sign.push(b'\n');
    string_to_sign.extend_from_slice(canonical_hash.as_bytes());

    let mut initial_key = Zeroizing::new(Vec::with_capacity(
        4 + signing.credentials.secret_access_key.len(),
    ));
    initial_key.extend_from_slice(b"AWS4");
    initial_key.extend_from_slice(signing.credentials.secret_access_key.as_slice());
    let date_key = Zeroizing::new(hmac_sha256(initial_key.as_slice(), short_date.as_bytes()));
    let region_key = Zeroizing::new(hmac_sha256(date_key.as_slice(), signing.region.as_bytes()));
    let service_key = Zeroizing::new(hmac_sha256(
        region_key.as_slice(),
        signing.service.as_bytes(),
    ));
    let signing_key = Zeroizing::new(hmac_sha256(service_key.as_slice(), AWS_SIGV4_TERMINATOR));
    let signature = hex::encode(hmac_sha256(signing_key.as_slice(), &string_to_sign));

    let mut authorization = Zeroizing::new(Vec::with_capacity(
        MAX_AWS_SIGV4_AUTHORIZATION_BYTES.min(512),
    ));
    authorization.extend_from_slice(AWS_SIGV4_ALGORITHM);
    authorization.extend_from_slice(b" Credential=");
    authorization.extend_from_slice(signing.credentials.access_key_id.as_slice());
    authorization.push(b'/');
    authorization.extend_from_slice(credential_scope.as_bytes());
    authorization.extend_from_slice(b", SignedHeaders=");
    authorization.extend_from_slice(signed_headers.as_bytes());
    authorization.extend_from_slice(b", Signature=");
    authorization.extend_from_slice(signature.as_bytes());
    if authorization.len() > MAX_AWS_SIGV4_AUTHORIZATION_BYTES {
        return Err(DestinationSendError::InvalidFrozenRequest);
    }

    let mut signed = vec![
        (HOST, Zeroizing::new(authority.as_bytes().to_vec())),
        (
            HeaderName::from_static("x-amz-content-sha256"),
            Zeroizing::new(payload_hash.into_bytes()),
        ),
        (
            HeaderName::from_static("x-amz-date"),
            Zeroizing::new(amz_date.into_bytes()),
        ),
        (AUTHORIZATION, authorization),
    ];
    if let Some(token) = &signing.credentials.session_token {
        signed.push((
            HeaderName::from_static("x-amz-security-token"),
            Zeroizing::new(token.to_vec()),
        ));
    }
    let aggregate = headers
        .iter()
        .map(|header| header.name.as_str().len() + header.value.len())
        .chain(
            signed
                .iter()
                .map(|(name, value)| name.as_str().len() + value.len()),
        )
        .sum::<usize>();
    if headers.len() + signed.len() > MAX_DESTINATION_REQUEST_HEADERS
        || aggregate > MAX_DESTINATION_REQUEST_HEADER_BYTES
        || signed
            .iter()
            .any(|(_, value)| value.len() > MAX_DESTINATION_HEADER_VALUE_BYTES)
    {
        return Err(DestinationSendError::InvalidFrozenRequest);
    }
    Ok(signed)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Value-free operation-shape validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DestinationRequestError {
    #[error("operation target exceeds the platform bound")]
    TargetTooLong,
    #[error("operation target is invalid")]
    InvalidTarget,
    #[error("operation target is not canonical")]
    NonCanonicalTarget,
    #[error("operation has too many headers")]
    TooManyHeaders,
    #[error("operation has too many query components")]
    TooManyQueryComponents,
    #[error("operation header is forbidden")]
    ForbiddenHeader,
    #[error("operation header is duplicated")]
    DuplicateHeader,
    #[error("operation header value exceeds the platform bound")]
    HeaderValueTooLong,
    #[error("operation header value is invalid")]
    InvalidHeaderValue,
    #[error("operation aggregate header bytes exceed the platform bound")]
    HeaderBytesExceeded,
    #[error("authorization value is invalid")]
    InvalidAuthorization,
    #[error("GET request body is denied")]
    GetBodyDenied,
    #[error("operation method is not valid for the destination slot")]
    MethodSlotMismatch,
    #[error("operation request body exceeds the platform bound")]
    BodyTooLarge,
    #[error("operation values do not match the compiled request template")]
    TemplateValueCountMismatch,
    #[error("operation values exceed the compiled request-template bounds")]
    TemplateBoundsExceeded,
    #[error("operation authorization does not match the compiled request template")]
    AuthorizationShapeMismatch,
    #[error("operation body presence does not match the compiled request template")]
    BodyPresenceMismatch,
    #[error("event request body is not strict canonical JSON")]
    InvalidEventBody,
    #[error("AWS SigV4 credentials are invalid")]
    InvalidAwsSigV4Credentials,
    #[error("AWS SigV4 request configuration is invalid")]
    InvalidAwsSigV4Configuration,
}

/// Value-free resolve, destination-policy, and transport failures.
///
/// Every failure also answers whether the destination may have received the
/// request, through [`DestinationSendError::delivery_certainty`].
/// [`DestinationSendError::DeadlineExceeded`] and
/// [`DestinationSendError::TransportFailed`] mean the connection was never
/// established. Their `AfterConnect` counterparts mean it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DestinationSendError {
    #[error("remaining operation timeout is invalid")]
    InvalidRemainingTimeout,
    #[error("frozen destination policy is invalid")]
    InvalidFrozenPolicy,
    #[error("frozen destination request is invalid")]
    InvalidFrozenRequest,
    #[error("destination resolution failed")]
    ResolutionFailed,
    #[error("destination resolution capacity is unavailable")]
    ResolutionCapacityUnavailable,
    #[error("destination resolution returned too many answers")]
    TooManyResolverAnswers,
    #[error("destination resolution returned no answers")]
    NoResolverAnswers,
    #[error("destination resolver returned an unexpected port")]
    ResolverPortMismatch,
    #[error("destination resolver returned an unexpected address family")]
    ResolverAddressFamilyMismatch,
    #[error("literal destination did not resolve to itself")]
    LiteralOriginMismatch,
    #[error("cloud metadata destination is denied")]
    CloudMetadataDenied,
    #[error("destination is always denied in production")]
    AlwaysDeniedAddress,
    #[error("private destination is outside the exact allowlist")]
    PrivateAddressNotAllowed,
    #[error("non-global destination is denied")]
    NonGlobalAddressDenied,
    #[error("development destination is not loopback")]
    DevelopmentAddressDenied,
    #[error("configured destination TLS material is unavailable")]
    TlsMaterialUnavailable,
    #[error("destination client construction failed")]
    ClientBuildFailed,
    /// The deadline passed before a connection to the destination was
    /// established.
    #[error("destination operation deadline was exceeded")]
    DeadlineExceeded,
    /// Connecting failed: the connection was refused, reset, or unreachable,
    /// or the TLS handshake failed.
    #[error("destination transport failed")]
    TransportFailed,
    /// The deadline passed after the connection was established, while the
    /// request was being written or its response awaited.
    #[error("destination operation deadline was exceeded after the connection was established")]
    DeadlineExceededAfterConnect,
    /// The connection failed after it was established, while the request was
    /// being written or its response awaited.
    #[error("destination transport failed after the connection was established")]
    TransportFailedAfterConnect,
    #[error("upstream response has too many headers")]
    TooManyResponseHeaders,
    #[error("upstream response header bytes exceed the platform bound")]
    ResponseHeaderBytesExceeded,
    /// The response declared development posture and the sender refuses it.
    #[error("the destination declared the development posture")]
    DevelopmentPeer,
    /// The request carries a credential and the destination is private
    /// plain text. Refused before anything is resolved.
    #[error("the request carries a credential and the destination is private plain text")]
    CredentialRequiresProtectedTransport,
    /// A client confined to one selected destination was asked to resolve
    /// another name. Refused before the name is looked up.
    #[error("the client was asked to resolve a name other than its selected destination")]
    DestinationNameMismatch,
}

/// Whether a failed send may have reached the destination.
///
/// A side-effecting caller uses this to decide between retrying and
/// reconciling: a request that was not sent is safe to send again, while a
/// request that may have been sent could already have taken effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationDeliveryCertainty {
    /// The request never left this process: it was refused by policy, its
    /// resolution failed, or connecting and the TLS handshake failed.
    NotSent,
    /// The destination may have received the request.
    MaybeSent,
}

impl DestinationSendError {
    /// Classify whether the destination may have received the request.
    ///
    /// The boundary is the established connection. Resolution, address
    /// policy, TCP connect, and the TLS handshake all complete before the
    /// HTTP client writes a request byte, and TLS early data is never
    /// enabled, so a failure there is [`DestinationDeliveryCertainty::NotSent`].
    /// Once the connection is established the HTTP client cannot report how
    /// much of the request was written or whether the destination acted on
    /// it, so every later failure, including a response refused for its
    /// headers, is conservatively [`DestinationDeliveryCertainty::MaybeSent`].
    #[must_use]
    pub fn delivery_certainty(self) -> DestinationDeliveryCertainty {
        match self {
            Self::DeadlineExceededAfterConnect
            | Self::TransportFailedAfterConnect
            | Self::TooManyResponseHeaders
            | Self::ResponseHeaderBytesExceeded
            | Self::DevelopmentPeer => DestinationDeliveryCertainty::MaybeSent,
            Self::InvalidRemainingTimeout
            | Self::InvalidFrozenPolicy
            | Self::InvalidFrozenRequest
            | Self::ResolutionFailed
            | Self::ResolutionCapacityUnavailable
            | Self::TooManyResolverAnswers
            | Self::NoResolverAnswers
            | Self::ResolverPortMismatch
            | Self::ResolverAddressFamilyMismatch
            | Self::LiteralOriginMismatch
            | Self::CloudMetadataDenied
            | Self::AlwaysDeniedAddress
            | Self::PrivateAddressNotAllowed
            | Self::NonGlobalAddressDenied
            | Self::DevelopmentAddressDenied
            | Self::TlsMaterialUnavailable
            | Self::ClientBuildFailed
            | Self::DeadlineExceeded
            | Self::TransportFailed
            | Self::CredentialRequiresProtectedTransport
            | Self::DestinationNameMismatch => DestinationDeliveryCertainty::NotSent,
        }
    }
}

/// One response from a consumed bounded destination request.
///
/// This wrapper intentionally exposes no request URL, remote address, reusable
/// client, or raw response. The body must be consumed through the bounded read.
/// Buffers owned by this module are zeroized, but reqwest and hyper necessarily
/// create internal URL, header, TLS, and body copies that this module cannot
/// zeroize or guarantee are erased. Those copies are never exposed through this
/// API.
pub struct BoundedDestinationResponse<S: DestinationSlot> {
    response: reqwest::Response,
    deadline: Instant,
    slot: PhantomData<fn() -> S>,
}

impl<S: DestinationSlot> fmt::Debug for BoundedDestinationResponse<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedDestinationResponse")
            .field("slot", &S::DEBUG_NAME)
            .field("response", &"[REDACTED]")
            .finish()
    }
}

impl<S: DestinationSlot> BoundedDestinationResponse<S> {
    /// Upstream HTTP status without exposing request destination metadata.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    /// Select only explicitly reviewed, non-sensitive UTF-8 response headers.
    ///
    /// Names are returned in caller order. A missing selected header is `None`;
    /// duplicate upstream fields and the code-owned sensitive/infrastructure
    /// deny-list fail closed without exposing the upstream value.
    pub fn selected_script_response_headers<'a>(
        &self,
        names: impl ExactSizeIterator<Item = &'a str>,
    ) -> Result<Vec<Option<String>>, DestinationResponseHeaderError> {
        self.selected_response_headers(names, true)
    }

    /// Select bounded UTF-8 response headers for one trusted host-protocol
    /// verifier. These values never become script-visible: the protocol is
    /// code-owned and may require transport headers such as `traceparent`
    /// which the ordinary script-response deny-list intentionally hides.
    ///
    /// Names remain count-bounded and unique, and duplicate upstream fields
    /// fail closed before any value reaches the verifier.
    pub fn selected_host_protocol_response_headers<'a>(
        &self,
        names: impl ExactSizeIterator<Item = &'a str>,
    ) -> Result<Vec<Option<String>>, DestinationResponseHeaderError> {
        self.selected_response_headers(names, false)
    }

    /// Select every bounded field for headers owned by one trusted host
    /// protocol verifier. Repeated fields remain repeated so the protocol can
    /// apply its own exact cardinality and diagnostic rules. Values never
    /// become script-visible, and selected names remain bounded and unique.
    pub fn selected_host_protocol_response_header_fields<'a>(
        &self,
        names: impl ExactSizeIterator<Item = &'a str>,
    ) -> Result<Vec<(String, String)>, DestinationResponseHeaderError> {
        if names.len() > MAX_DESTINATION_REQUEST_HEADERS {
            return Err(DestinationResponseHeaderError::TooManySelectedHeaders);
        }
        let mut selected = Vec::new();
        let mut prior = Vec::<HeaderName>::with_capacity(names.len());
        for name in names {
            let name = HeaderName::from_str(name)
                .map_err(|_| DestinationResponseHeaderError::HeaderDenied)?;
            if prior.contains(&name) {
                return Err(DestinationResponseHeaderError::HeaderDenied);
            }
            prior.push(name.clone());
            for value in self.response.headers().get_all(&name) {
                selected.push((
                    name.as_str().to_owned(),
                    value
                        .to_str()
                        .map_err(|_| DestinationResponseHeaderError::InvalidHeaderValue)?
                        .to_owned(),
                ));
            }
        }
        Ok(selected)
    }

    fn selected_response_headers<'a>(
        &self,
        names: impl ExactSizeIterator<Item = &'a str>,
        script_visible: bool,
    ) -> Result<Vec<Option<String>>, DestinationResponseHeaderError> {
        if names.len() > MAX_DESTINATION_REQUEST_HEADERS {
            return Err(DestinationResponseHeaderError::TooManySelectedHeaders);
        }
        let mut selected = Vec::with_capacity(names.len());
        let mut prior = Vec::<HeaderName>::with_capacity(names.len());
        for name in names {
            let name = HeaderName::from_str(name)
                .map_err(|_| DestinationResponseHeaderError::HeaderDenied)?;
            if (script_visible && is_forbidden_script_response_header(&name))
                || prior.contains(&name)
            {
                return Err(DestinationResponseHeaderError::HeaderDenied);
            }
            prior.push(name.clone());
            let mut values = self.response.headers().get_all(&name).iter();
            let value = match (values.next(), values.next()) {
                (None, None) => None,
                (Some(value), None) => Some(
                    value
                        .to_str()
                        .map_err(|_| DestinationResponseHeaderError::InvalidHeaderValue)?
                        .to_owned(),
                ),
                _ => return Err(DestinationResponseHeaderError::DuplicateHeader),
            };
            selected.push(value);
        }
        Ok(selected)
    }

    /// Consume the response body under both the operation deadline and byte cap.
    pub async fn read_bounded(
        self,
        max_bytes: usize,
    ) -> Result<BoundedDestinationBody<S>, DestinationResponseError> {
        self.read_bounded_counted(max_bytes)
            .await
            .map_err(DestinationResponseReadError::kind)
    }

    /// Consume the response body under the operation deadline and byte cap,
    /// retaining the exact number of wire body bytes observed even when a
    /// later chunk, read failure, or deadline refuses the body.
    pub async fn read_bounded_counted(
        self,
        max_bytes: usize,
    ) -> Result<BoundedDestinationBody<S>, DestinationResponseReadError> {
        if max_bytes > MAX_DESTINATION_RESPONSE_BODY_BYTES {
            return Err(DestinationResponseReadError::new(
                DestinationResponseError::BodyLimitTooHigh,
                0,
            ));
        }
        let Self {
            mut response,
            deadline,
            slot: _,
        } = self;
        if response
            .content_length()
            .is_some_and(|length| length > max_bytes as u64)
        {
            return Err(DestinationResponseReadError::new(
                DestinationResponseError::BodyTooLarge,
                0,
            ));
        }

        let bytes_read = Arc::new(AtomicUsize::new(0));
        let read_count = Arc::clone(&bytes_read);
        let read = async move {
            let mut body = Zeroizing::new(Vec::with_capacity(max_bytes.min(8_192)));
            loop {
                let chunk = response
                    .chunk()
                    .await
                    .map_err(|_| DestinationResponseError::BodyReadFailed)?;
                let Some(chunk) = chunk else {
                    break;
                };
                let next_len = read_count
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                        Some(count.saturating_add(chunk.len()))
                    })
                    .unwrap_or_else(|count| count)
                    .saturating_add(chunk.len());
                if next_len > max_bytes {
                    return Err(DestinationResponseError::BodyTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(BoundedDestinationBody {
                bytes: body,
                slot: PhantomData,
            })
        };

        match timeout_at(deadline, read).await {
            Ok(Ok(body)) => Ok(body),
            Ok(Err(kind)) => Err(DestinationResponseReadError::new(
                kind,
                bytes_read.load(Ordering::Relaxed),
            )),
            Err(_) => Err(DestinationResponseReadError::new(
                DestinationResponseError::DeadlineExceeded,
                bytes_read.load(Ordering::Relaxed),
            )),
        }
    }
}

/// Value-free failure selecting script-visible response headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DestinationResponseHeaderError {
    #[error("too many response headers were selected")]
    TooManySelectedHeaders,
    #[error("a selected response header is denied")]
    HeaderDenied,
    #[error("a selected response header is duplicated upstream")]
    DuplicateHeader,
    #[error("a selected response header is not bounded UTF-8 text")]
    InvalidHeaderValue,
}

/// Value-free bounded response-read failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DestinationResponseError {
    #[error("response body limit exceeds the platform bound")]
    BodyLimitTooHigh,
    #[error("response body exceeds its bound")]
    BodyTooLarge,
    #[error("response body read failed")]
    BodyReadFailed,
    #[error("destination operation deadline was exceeded")]
    DeadlineExceeded,
}

/// A value-free bounded response-read failure plus the number of body bytes
/// already consumed from the wire. The count lets aggregate acquisition
/// budgets charge failed and retried attempts without exposing response data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("{kind}")]
pub struct DestinationResponseReadError {
    kind: DestinationResponseError,
    bytes_read: usize,
}

impl DestinationResponseReadError {
    fn new(kind: DestinationResponseError, bytes_read: usize) -> Self {
        Self { kind, bytes_read }
    }

    #[must_use]
    pub const fn kind(self) -> DestinationResponseError {
        self.kind
    }

    #[must_use]
    pub const fn bytes_read(self) -> usize {
        self.bytes_read
    }
}

/// Marker-typed bounded response bytes.
///
/// Production code cannot inspect these bytes through this transport
/// foundation. There is no borrowing accessor: a caller-supplied callback
/// could copy the raw body out of its zeroizing owner. The data slot stays
/// opaque behind the reviewed strict data decoder. The event and credential
/// slots and the explicitly selected host-protocol slot are the bodies whose
/// bytes are declared parts of their protocols. Each moves its whole buffer
/// out in zeroizing storage
/// ([`BoundedDestinationBody::to_event_answer`],
/// [`BoundedDestinationBody::into_credential_bytes`],
/// [`BoundedDestinationBody::into_protocol_bytes`]), never as an inspectable
/// borrow.
///
/// ```compile_fail
/// use registry_platform_httputil::destination::DataDestinationBody;
///
/// fn cannot_extract_registry_bytes(body: DataDestinationBody) -> Vec<u8> {
///     body.inspect_data(|bytes| bytes.to_vec())
/// }
/// ```
///
/// ```compile_fail
/// use registry_platform_httputil::destination::CredentialDestinationBody;
///
/// fn cannot_copy_credential_bytes(body: CredentialDestinationBody) -> Vec<u8> {
///     body.inspect_credential(|bytes| bytes.to_vec())
/// }
/// ```
pub struct BoundedDestinationBody<S: DestinationSlot> {
    // Intentionally opaque: no borrowing accessor exists. Only the declared
    // protocol slots move the whole zeroizing buffer out, and only for the
    // platform-owned decodes their protocols name.
    #[cfg_attr(not(test), allow(dead_code))]
    bytes: Zeroizing<Vec<u8>>,
    slot: PhantomData<fn() -> S>,
}

/// Registry-data response bytes.
pub type DataDestinationBody = BoundedDestinationBody<DataDestination>;
/// Exact bounded response bytes available only to a selected host protocol.
pub type ProtocolDataDestinationBody = BoundedDestinationBody<ProtocolDataDestination>;
/// Credential-exchange response bytes.
pub type CredentialDestinationBody = BoundedDestinationBody<CredentialDestination>;

impl<S: DestinationSlot> fmt::Debug for BoundedDestinationBody<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedDestinationBody")
            .field("slot", &S::DEBUG_NAME)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl<S: DestinationSlot> BoundedDestinationBody<S> {
    /// The bounded response size in bytes, without exposing the bytes.
    ///
    /// A caller that must distinguish an empty body from a non-empty one
    /// (an empty upstream reply is JSON null) reads the length instead of
    /// the content.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the bounded response carries no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[cfg(test)]
    #[must_use]
    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Borrow sensitive response bytes only for the duration of `inspect`.
    #[cfg(test)]
    #[must_use]
    fn with_bytes<T>(&self, inspect: impl FnOnce(&[u8]) -> T) -> T {
        inspect(self.bytes.as_slice())
    }
}

impl BoundedDestinationBody<ProtocolDataDestination> {
    /// Move the exact bounded wire bytes into the host protocol verifier.
    /// Ordinary registry-data bodies deliberately expose no equivalent.
    #[must_use]
    pub fn into_protocol_bytes(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}

impl BoundedDestinationBody<EventDestination> {
    /// Take the bounded event-delivery response bytes.
    ///
    /// The event slot is one of the two slots whose response body is a
    /// declared part of the protocol: a hook handler reached over HTTP
    /// answers in its response body, and the delivery worker reads that
    /// answer under the handler output ceiling the caller already passed to
    /// `read_bounded`. The data slot stays opaque, so this is not a general
    /// response-body extraction API.
    #[must_use]
    pub fn to_event_answer(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }
}

impl BoundedDestinationBody<CredentialDestination> {
    /// Take the bounded credential-exchange response bytes, moving the
    /// zeroizing buffer whole.
    ///
    /// The credential slot is the other slot whose response body is a
    /// declared part of the protocol: an OAuth 2.0 token answer the
    /// consuming runtime decodes with the platform's own token parser. The
    /// buffer moves, so no credential copy is made and the bytes stay in
    /// zeroizing storage; there is no borrowing accessor, and the data slot
    /// stays opaque, so this is not a general response-body extraction API.
    #[must_use]
    pub fn into_credential_bytes(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}

trait Resolver {
    async fn resolve(
        &self,
        host: &str,
        port: u16,
        dns_family: DestinationDnsFamily,
    ) -> Result<ResolvedAnswers, DestinationSendError>;
}

enum TransportTrust {
    Policy,
    #[cfg(test)]
    System,
    #[cfg(test)]
    TestRoot(reqwest::Certificate),
}

struct SystemResolver;

impl Resolver for SystemResolver {
    async fn resolve(
        &self,
        host: &str,
        port: u16,
        dns_family: DestinationDnsFamily,
    ) -> Result<ResolvedAnswers, DestinationSendError> {
        let resolver = destination_system_resolver()?;
        let absolute_name = absolute_dns_name(host)?;
        match dns_family {
            DestinationDnsFamily::DualStackStrict => {
                // These are deliberately independent RRset lookups. The
                // caller's timeout wraps this future and cancellation drops
                // both in-flight Hickory queries together.
                let (ipv4, ipv6) = tokio::join!(
                    resolver.ipv4_lookup(absolute_name.clone()),
                    resolver.ipv6_lookup(absolute_name)
                );
                let ipv4 = match ipv4 {
                    Ok(records) => {
                        FamilyResolution::from_addresses(records.answers().iter().filter_map(
                            |record| match &record.data {
                                RData::A(address) => Some(IpAddr::V4(address.0)),
                                _ => None,
                            },
                        ))
                    }
                    Err(error) => classify_hickory_family_error(&error),
                };
                let ipv6 = match ipv6 {
                    Ok(records) => {
                        FamilyResolution::from_addresses(records.answers().iter().filter_map(
                            |record| match &record.data {
                                RData::AAAA(address) => Some(IpAddr::V6(address.0)),
                                _ => None,
                            },
                        ))
                    }
                    Err(error) => classify_hickory_family_error(&error),
                };
                combine_family_resolutions(ipv4, ipv6, port)
            }
            DestinationDnsFamily::Ipv4Only => {
                let ipv4 = match resolver.ipv4_lookup(absolute_name).await {
                    Ok(records) => {
                        FamilyResolution::from_addresses(records.answers().iter().filter_map(
                            |record| match &record.data {
                                RData::A(address) => Some(IpAddr::V4(address.0)),
                                _ => None,
                            },
                        ))
                    }
                    Err(error) => classify_hickory_family_error(&error),
                };
                collect_family_resolution(ipv4, port)
            }
        }
    }
}

fn absolute_dns_name(host: &str) -> Result<Name, DestinationSendError> {
    let mut name = Name::from_ascii(host).map_err(|_| DestinationSendError::ResolutionFailed)?;
    // URL hosts are exact origins, never relative names. Marking the Hickory
    // query absolute prevents resolv.conf ndots/search expansion from
    // substituting `<host>.<search-domain>` in Kubernetes and other
    // search-domain environments while preserving the URL host for HTTP
    // authority and TLS identity.
    name.set_fqdn(true);
    Ok(name)
}

fn destination_system_resolver() -> Result<&'static TokioResolver, DestinationSendError> {
    DESTINATION_SYSTEM_RESOLVER
        .get_or_init(|| {
            let mut builder = TokioResolver::builder_tokio().ok()?;
            // Every outbound connection must query DNS, re-resolve, and
            // revalidate. Disabling both Hickory's cache and its process-wide
            // hosts-file snapshot prevents an earlier answer from becoming
            // input to a later connection.
            builder.options_mut().cache_size = 0;
            builder.options_mut().use_hosts_file = ResolveHosts::Never;
            builder.build().ok()
        })
        .as_ref()
        .ok_or(DestinationSendError::ResolutionFailed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FamilyResolutionKind {
    Answers,
    NoData,
    Failure,
    TooManyAnswers,
}

struct FamilyResolution {
    kind: FamilyResolutionKind,
    values: [IpAddr; MAX_DESTINATION_RESOLVER_ANSWERS],
    len: usize,
}

impl FamilyResolution {
    fn from_addresses(addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        let mut values = [IpAddr::V4(Ipv4Addr::UNSPECIFIED); MAX_DESTINATION_RESOLVER_ANSWERS];
        let mut len = 0;
        for address in addresses {
            if len == MAX_DESTINATION_RESOLVER_ANSWERS {
                return Self::without_answers(FamilyResolutionKind::TooManyAnswers);
            }
            values[len] = address;
            len += 1;
        }
        if len == 0 {
            Self::without_answers(FamilyResolutionKind::NoData)
        } else {
            Self {
                kind: FamilyResolutionKind::Answers,
                values,
                len,
            }
        }
    }

    fn without_answers(kind: FamilyResolutionKind) -> Self {
        Self {
            kind,
            values: [IpAddr::V4(Ipv4Addr::UNSPECIFIED); MAX_DESTINATION_RESOLVER_ANSWERS],
            len: 0,
        }
    }

    fn no_data() -> Self {
        Self::without_answers(FamilyResolutionKind::NoData)
    }

    fn failure() -> Self {
        Self::without_answers(FamilyResolutionKind::Failure)
    }

    fn as_slice(&self) -> &[IpAddr] {
        &self.values[..self.len]
    }
}

fn classify_hickory_family_error(error: &NetError) -> FamilyResolution {
    let legitimate_nodata = matches!(
        error,
        NetError::Dns(DnsError::NoRecordsFound(no_records))
            if no_records.response_code == ResponseCode::NoError
    );
    if legitimate_nodata {
        FamilyResolution::no_data()
    } else {
        FamilyResolution::failure()
    }
}

fn combine_family_resolutions(
    ipv4: FamilyResolution,
    ipv6: FamilyResolution,
    port: u16,
) -> Result<ResolvedAnswers, DestinationSendError> {
    if [ipv4.kind, ipv6.kind].contains(&FamilyResolutionKind::Failure) {
        return Err(DestinationSendError::ResolutionFailed);
    }
    if [ipv4.kind, ipv6.kind].contains(&FamilyResolutionKind::TooManyAnswers) {
        return Err(DestinationSendError::TooManyResolverAnswers);
    }

    let addresses = ipv4
        .as_slice()
        .iter()
        .chain(ipv6.as_slice())
        .copied()
        .map(|ip| SocketAddr::new(ip, port));
    ResolvedAnswers::try_collect(addresses)
}

fn collect_family_resolution(
    family: FamilyResolution,
    port: u16,
) -> Result<ResolvedAnswers, DestinationSendError> {
    match family.kind {
        FamilyResolutionKind::Failure => return Err(DestinationSendError::ResolutionFailed),
        FamilyResolutionKind::TooManyAnswers => {
            return Err(DestinationSendError::TooManyResolverAnswers);
        }
        FamilyResolutionKind::Answers | FamilyResolutionKind::NoData => {}
    }
    ResolvedAnswers::try_collect(
        family
            .as_slice()
            .iter()
            .copied()
            .map(|ip| SocketAddr::new(ip, port)),
    )
}

struct ResolvedAnswers {
    values: [SocketAddr; MAX_DESTINATION_RESOLVER_ANSWERS],
    len: usize,
}

impl ResolvedAnswers {
    fn try_collect(
        answers: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<Self, DestinationSendError> {
        let mut values = [empty_socket_address(); MAX_DESTINATION_RESOLVER_ANSWERS];
        let mut len = 0;
        for answer in answers {
            if len == MAX_DESTINATION_RESOLVER_ANSWERS {
                return Err(DestinationSendError::TooManyResolverAnswers);
            }
            values[len] = answer;
            len += 1;
        }
        Ok(Self { values, len })
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn as_slice(&self) -> &[SocketAddr] {
        &self.values[..self.len]
    }
}

struct PinnedAddresses {
    values: [SocketAddr; MAX_DESTINATION_RESOLVER_ANSWERS],
    len: usize,
}

impl PinnedAddresses {
    fn new() -> Self {
        Self {
            values: [empty_socket_address(); MAX_DESTINATION_RESOLVER_ANSWERS],
            len: 0,
        }
    }

    fn push_unique(&mut self, address: SocketAddr) {
        if !self.as_slice().contains(&address) {
            // A pinned set cannot exceed the already-bounded answer set.
            self.values[self.len] = address;
            self.len += 1;
        }
    }

    fn as_slice(&self) -> &[SocketAddr] {
        &self.values[..self.len]
    }
}

const fn empty_socket_address() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

fn is_canonical_origin_id(origin_id: &str) -> bool {
    let bytes = origin_id.as_bytes();
    if bytes.is_empty()
        || !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
    {
        return false;
    }
    bytes.iter().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'.' | b'_' | b':' | b'-')
    })
}

fn validate_destination_target(target: &str) -> Result<(), DestinationRequestError> {
    if target.len() > MAX_DESTINATION_TARGET_BYTES {
        return Err(DestinationRequestError::TargetTooLong);
    }
    if !target.starts_with('/')
        || target.starts_with("//")
        || target.contains(['#', '\\', '\r', '\n'])
    {
        return Err(DestinationRequestError::InvalidTarget);
    }
    let target =
        PathAndQuery::from_str(target).map_err(|_| DestinationRequestError::InvalidTarget)?;
    if !target_is_canonical(&target) || !path_percent_encoding_is_canonical(target.path()) {
        return Err(DestinationRequestError::NonCanonicalTarget);
    }
    Ok(())
}

/// Extract the written fixed path from an absolute HTTP(S) URL.
///
/// Pass the parsed form of the same URL. Callers enforce their own origin,
/// credential, query and fragment policy on that parsed URL. An omitted path
/// is the root. The written path must satisfy the fixed-path grammar and
/// match the parsed request target exactly.
pub fn authored_http_fixed_path<'a>(
    written: &'a str,
    parsed: &url::Url,
) -> Result<&'a str, DestinationRequestError> {
    let (scheme, remainder) = written
        .split_once("://")
        .ok_or(DestinationRequestError::InvalidTarget)?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return Err(DestinationRequestError::InvalidTarget);
    }
    let (authority_and_path, _) =
        remainder.split_at(remainder.find(['?', '#']).unwrap_or(remainder.len()));
    let (authority, path) = authority_and_path.split_at(
        authority_and_path
            .find('/')
            .unwrap_or(authority_and_path.len()),
    );
    if authority.is_empty()
        || authority.contains('\\')
        || authority
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(DestinationRequestError::InvalidTarget);
    }
    let path = if path.is_empty() { "/" } else { path };
    validate_fixed_destination_path(path)?;
    if path != parsed.path() {
        return Err(DestinationRequestError::NonCanonicalTarget);
    }
    Ok(path)
}

/// Validate one exact compiler-owned path as literal structural ASCII.
///
/// Percent escapes belong only to the typed dynamic-segment renderer. Keeping
/// them out of fixed paths prevents reviewed operation identities from hiding
/// control, delimiter, invalid UTF-8, or double-decoding aliases.
pub fn validate_fixed_destination_path(path: &str) -> Result<(), DestinationRequestError> {
    if path.len() > MAX_DESTINATION_TARGET_BYTES {
        return Err(DestinationRequestError::TargetTooLong);
    }
    if !path.is_ascii()
        || path.contains(['?', '#', '\\', '%'])
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(DestinationRequestError::InvalidTarget);
    }
    let path_without_root = path.strip_prefix('/').unwrap_or(path);
    if path_without_root.contains("//")
        || path_without_root
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(DestinationRequestError::NonCanonicalTarget);
    }
    validate_destination_target(path)
}

fn path_percent_encoding_is_canonical(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut decoded_path = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            if bytes[index] == b';' {
                return false;
            }
            decoded_path.push(bytes[index]);
            index += 1;
            continue;
        }
        let Some(high) = bytes.get(index + 1).copied() else {
            return false;
        };
        let Some(low) = bytes.get(index + 2).copied() else {
            return false;
        };
        if !matches!(high, b'0'..=b'9' | b'A'..=b'F') || !matches!(low, b'0'..=b'9' | b'A'..=b'F') {
            return false;
        }
        let hex = |byte| match byte {
            b'0'..=b'9' => byte - b'0',
            b'A'..=b'F' => byte - b'A' + 10,
            _ => 0,
        };
        let decoded = (hex(high) << 4) | hex(low);
        if decoded.is_ascii_control()
            || decoded.is_ascii_alphanumeric()
            || matches!(
                decoded,
                b'-' | b'.' | b'_' | b'~' | b':' | b'%' | b'/' | b'\\' | b'?' | b';'
            )
        {
            return false;
        }
        decoded_path.push(decoded);
        index += 3;
    }
    std::str::from_utf8(decoded_path.as_slice())
        .is_ok_and(|decoded| !decoded.chars().any(disallowed_path_scalar))
}

fn target_is_canonical(target: &PathAndQuery) -> bool {
    let mut canonical =
        Url::parse("https://bounded.invalid/").expect("constant canonicalization URL is valid");
    canonical.set_path(target.path());
    canonical.set_query(target.query());
    let serialized = match target.query() {
        Some(query) => format!("{}?{query}", canonical.path()),
        None => canonical.path().to_owned(),
    };
    serialized == target.as_str()
}

fn is_forbidden_static_request_header(name: &HeaderName) -> bool {
    name == AUTHORIZATION
        || name == ACCEPT_ENCODING
        || name == HOST
        || name == CONNECTION
        || name == CONTENT_LENGTH
        || name == COOKIE
        || name == FORWARDED
        || name == PROXY_AUTHENTICATE
        || name == PROXY_AUTHORIZATION
        || name == TE
        || name == TRAILER
        || name == TRANSFER_ENCODING
        || name == UPGRADE
        || matches!(
            name.as_str(),
            "keep-alive"
                | "proxy-connection"
                | "x-real-ip"
                | "x-amz-date"
                | "x-amz-security-token"
                | "x-amz-content-sha256"
        )
        || name.as_str().starts_with("x-forwarded-")
}

/// Whether a response header name is eligible for explicit script exposure.
///
/// Product tooling uses this to reject unsafe authored selections before
/// activation. Runtime selection repeats the same check.
pub fn is_script_visible_response_header_name(name: &str) -> bool {
    HeaderName::from_str(name).is_ok_and(|name| !is_forbidden_script_response_header(&name))
}

fn is_forbidden_script_response_header(name: &HeaderName) -> bool {
    name == AUTHORIZATION
        || name == COOKIE
        || name == SET_COOKIE
        || name == WWW_AUTHENTICATE
        || name == PROXY_AUTHENTICATE
        || name == PROXY_AUTHORIZATION
        || name == HOST
        || name == CONNECTION
        || name == CONTENT_LENGTH
        || name == FORWARDED
        || name == VIA
        || name == TE
        || name == TRAILER
        || name == TRANSFER_ENCODING
        || name == UPGRADE
        || matches!(
            name.as_str(),
            "keep-alive"
                | "proxy-connection"
                | "server"
                | "x-api-key"
                | "api-key"
                | "x-auth-token"
                | "x-access-token"
                | "x-real-ip"
                | "true-client-ip"
                | "traceparent"
                | "tracestate"
        )
        || name.as_str().starts_with("x-forwarded-")
        || name.as_str().starts_with("x-envoy-")
        || name.as_str().starts_with("x-amzn-")
        || name.as_str().starts_with("x-b3-")
        || name.as_str().starts_with("cf-")
}

fn is_valid_header_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|byte| *byte == b'\t' || (0x20..=0x7e).contains(byte) || *byte >= 0x80)
}

fn validate_response_headers(
    headers: &HeaderMap,
    peer_policy: crate::PeerPolicy,
) -> Result<(), DestinationSendError> {
    match crate::validate_response_headers(headers, peer_policy) {
        Ok(()) => Ok(()),
        Err(crate::ResponseHeaderError::TooManyFields) => {
            Err(DestinationSendError::TooManyResponseHeaders)
        }
        Err(crate::ResponseHeaderError::HeadersTooLarge) => {
            Err(DestinationSendError::ResponseHeaderBytesExceeded)
        }
        Err(crate::ResponseHeaderError::DevelopmentPeer) => {
            Err(DestinationSendError::DevelopmentPeer)
        }
    }
}

fn origin_explicitly_denotes_loopback(origin: &Url) -> bool {
    origin
        .host()
        .is_some_and(|host| crate::loopback::loopback_host(&host.to_string()).is_some())
}

/// RFC 6761 reserves `localhost.` and every name below it for loopback. A
/// production or private-service binding cannot make one of those names
/// reachable because their send-time address policies always deny loopback.
pub(crate) fn origin_uses_localhost_namespace(origin: &Url) -> bool {
    match origin.host() {
        Some(::url::Host::Domain(host)) => {
            let host = host.strip_suffix('.').unwrap_or(host);
            host.eq_ignore_ascii_case("localhost")
                || host.to_ascii_lowercase().ends_with(".localhost")
        }
        Some(::url::Host::Ipv4(_) | ::url::Host::Ipv6(_)) | None => false,
    }
}

#[cfg(any(test, feature = "test-support"))]
fn origin_explicit_private_ip(origin: &Url) -> Option<IpAddr> {
    match origin.host() {
        Some(::url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        Some(::url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
        Some(::url::Host::Domain(_)) | None => None,
    }
}

#[cfg(any(test, feature = "test-support"))]
fn private_cidr_is_exact_host(cidr: IpNet, address: IpAddr) -> bool {
    match (cidr, address) {
        (IpNet::V4(cidr), IpAddr::V4(address)) => {
            cidr.prefix_len() == 32 && cidr.network() == address
        }
        (IpNet::V6(cidr), IpAddr::V6(address)) => {
            cidr.prefix_len() == 128 && cidr.network() == address
        }
        (IpNet::V4(_), IpAddr::V6(_)) | (IpNet::V6(_), IpAddr::V4(_)) => false,
    }
}

fn is_loopback(ip: IpAddr) -> bool {
    crate::loopback::loopback_address(ip)
}

pub(crate) fn is_always_denied_in_production(ip: IpAddr) -> bool {
    match normalize_ipv4_mapped(ip) {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            octets[0] == 0
                || octets[0] == 127
                || (octets[0] == 169 && octets[1] == 254)
                || octets[0] >= 224
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_loopback()
                || is_ipv6_unicast_link_local(ip)
                || ip.is_multicast()
        }
    }
}

/// The one definition lives in `registry-platform-loopback`, shared with
/// configuration decoding.
fn is_eligible_private_address(ip: IpAddr) -> bool {
    crate::loopback::private_address_eligible(ip)
}

/// The one definition lives in `registry-platform-loopback`, shared with
/// configuration decoding.
fn cidr_is_eligible_private(cidr: IpNet) -> bool {
    crate::loopback::private_range_eligible(cidr.network(), cidr.prefix_len())
}

fn cidr_is_metadata_singleton(cidr: IpNet) -> bool {
    match cidr {
        IpNet::V4(cidr) if cidr.prefix_len() == 32 => {
            is_cloud_metadata_ip(IpAddr::V4(cidr.network()))
        }
        IpNet::V6(cidr) if cidr.prefix_len() == 128 => {
            is_cloud_metadata_ip(IpAddr::V6(cidr.network()))
        }
        _ => false,
    }
}

/// Pinned to the IANA registry snapshot of 2026-07-11.
fn is_globally_routable(ip: IpAddr) -> bool {
    match normalize_ipv4_mapped(ip) {
        IpAddr::V4(ip) => is_ipv4_globally_routable(ip),
        IpAddr::V6(ip) => decode_well_known_nat64(ip)
            .map(is_ipv4_globally_routable)
            .unwrap_or_else(|| is_ipv6_globally_routable(ip)),
    }
}

fn is_ipv4_globally_routable(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(octets[0] == 0
        || ip.is_private()
        || is_ipv4_shared(ip)
        || ip.is_loopback()
        || ip.is_link_local()
        || (octets[0] == 192
            && octets[1] == 0
            && octets[2] == 0
            && octets[3] != 9
            && octets[3] != 10)
        || is_ipv4_documentation(ip)
        || ipv4_in_prefix(ip, Ipv4Addr::new(192, 88, 99, 0), 24)
        || ipv4_in_prefix(ip, Ipv4Addr::new(198, 18, 0, 0), 15)
        || ip.is_multicast()
        || (octets[0] & 0xf0 == 0xf0 && ip != Ipv4Addr::BROADCAST)
        || ip == Ipv4Addr::BROADCAST)
}

fn is_ipv6_globally_routable(ip: Ipv6Addr) -> bool {
    let value = u128::from(ip);
    let special_global_exception = value == 0x2001_0001_0000_0000_0000_0000_0000_0001
        || value == 0x2001_0001_0000_0000_0000_0000_0000_0002
        || value == 0x2001_0001_0000_0000_0000_0000_0000_0003
        || ipv6_in_prefix(ip, Ipv6Addr::new(0x2001, 3, 0, 0, 0, 0, 0, 0), 32)
        || ipv6_in_prefix(ip, Ipv6Addr::new(0x2001, 4, 0x0112, 0, 0, 0, 0, 0), 48)
        || ipv6_in_prefix(ip, Ipv6Addr::new(0x2001, 0x20, 0, 0, 0, 0, 0, 0), 28)
        || ipv6_in_prefix(ip, Ipv6Addr::new(0x2001, 0x30, 0, 0, 0, 0, 0, 0), 28);
    if special_global_exception {
        return true;
    }

    IPV6_GLOBAL_UNICAST_ALLOCATIONS
        .iter()
        .any(|(network, prefix_len)| ipv6_in_prefix(ip, *network, *prefix_len))
        && !is_ipv6_documentation(ip)
}

pub(crate) fn decode_well_known_nat64(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if !ipv6_in_prefix(ip, Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96) {
        return None;
    }
    let octets = ip.octets();
    Some(Ipv4Addr::new(
        octets[12], octets[13], octets[14], octets[15],
    ))
}

fn is_ipv4_shared(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && octets[1] & 0b1100_0000 == 0b0100_0000
}

fn is_ipv4_documentation(ip: Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
    )
}

fn is_ipv6_documentation(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x3fff && segments[1] <= 0x0fff)
}

fn ipv4_in_prefix(ip: Ipv4Addr, network: Ipv4Addr, prefix_len: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - prefix_len).unwrap_or(0);
    u32::from(ip) & mask == u32::from(network) & mask
}

fn ipv6_in_prefix(ip: Ipv6Addr, network: Ipv6Addr, prefix_len: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - prefix_len).unwrap_or(0);
    u128::from(ip) & mask == u128::from(network) & mask
}

fn is_ipv6_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::extract::OriginalUri;
    use axum::routing::{get, post};
    use axum::Router;
    use proptest::prelude::*;
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;
    use tokio::task::JoinHandle;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    const MAX_TEST_EVENT_REQUEST_BYTES: usize = 16_384;

    const AWS_FIXTURE_BODY: &[u8] = br#"{"DestinationPhoneNumber":"+12065550100","MessageBody":"hello","OriginationIdentity":"+12065550101"}"#;
    const AWS_FIXTURE_ACTION: &str = "PinpointSMSVoiceV2.SendTextMessage";

    fn aws_fixture_credentials(session_token: Option<&[u8]>) -> AwsSigV4Credentials {
        AwsSigV4Credentials::new(
            b"AKIDEXAMPLE",
            b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token,
        )
        .expect("AWS fixture credentials validate")
    }

    fn aws_fixture_signing(session_token: Option<&[u8]>) -> AwsSigV4RequestAuthorization {
        AwsSigV4RequestAuthorization {
            service: "sms-voice".into(),
            region: "us-east-1".into(),
            credentials: aws_fixture_credentials(session_token),
        }
    }

    fn aws_fixture_headers(action: &str) -> Vec<SensitiveHeader> {
        vec![
            SensitiveHeader {
                name: CONTENT_TYPE,
                value: Zeroizing::new(b"application/x-amz-json-1.0".to_vec()),
            },
            SensitiveHeader {
                name: HeaderName::from_static("x-amz-target"),
                value: Zeroizing::new(action.as_bytes().to_vec()),
            },
        ]
    }

    fn aws_header<'a>(headers: &'a [(HeaderName, Zeroizing<Vec<u8>>)], name: &str) -> &'a [u8] {
        headers
            .iter()
            .find(|(candidate, _)| candidate.as_str() == name)
            .map(|(_, value)| value.as_slice())
            .expect("signed header exists")
    }

    fn sign_aws_fixture(
        authority: &str,
        action: &str,
        body: &[u8],
        session_token: Option<&[u8]>,
    ) -> AwsSigV4HeaderValues {
        let url = Url::parse(&format!("https://{authority}/")).expect("fixture URL parses");
        let target = PathAndQuery::from_static("/");
        aws_sigv4_headers(
            DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Post),
            &url,
            &target,
            &aws_fixture_headers(action),
            body,
            &aws_fixture_signing(session_token),
            DateTime::parse_from_rfc3339("2015-08-30T12:36:00Z")
                .expect("fixture time parses")
                .with_timezone(&Utc),
        )
        .expect("fixture signs")
    }

    #[test]
    fn aws_json_sigv4_matches_botocore_1_40_0() {
        // Generated independently by botocore 1.40.0 `SigV4Auth` from the
        // fixed request inputs above and timestamp 2015-08-30T12:36:00Z.
        // Its canonical-request hash is
        // 61c4b0687df543e111afecbda8d35facda28f94d8551878e350088208b70df43.
        let headers = sign_aws_fixture(
            "sms-voice.us-east-1.amazonaws.com",
            AWS_FIXTURE_ACTION,
            AWS_FIXTURE_BODY,
            None,
        );
        assert_eq!(
            aws_header(&headers, "x-amz-content-sha256"),
            b"cc471d8d3a4d43648fb165f51ab1444bbfc9523a9cac82fedcc4920f6f32e9ac"
        );
        assert_eq!(
            aws_header(&headers, "authorization"),
            concat!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/",
                "sms-voice/aws4_request, SignedHeaders=content-type;host;",
                "x-amz-content-sha256;x-amz-date;x-amz-target, Signature=",
                "b87e542efc6dfbd860e905b15c2b3db7dccafeb2060cec63f68f204ae837c8e5"
            )
            .as_bytes()
        );
    }

    #[test]
    fn aws_json_sigv4_binds_body_action_authority_and_session_token() {
        let baseline = sign_aws_fixture(
            "sms-voice.us-east-1.amazonaws.com",
            AWS_FIXTURE_ACTION,
            AWS_FIXTURE_BODY,
            None,
        );
        let authorization = aws_header(&baseline, "authorization");
        for changed in [
            sign_aws_fixture(
                "sms-voice.us-east-1.amazonaws.com",
                AWS_FIXTURE_ACTION,
                b"{}",
                None,
            ),
            sign_aws_fixture(
                "sms-voice.us-east-1.amazonaws.com",
                "PinpointSMSVoiceV2.SendVoiceMessage",
                AWS_FIXTURE_BODY,
                None,
            ),
            sign_aws_fixture(
                "sms-voice.us-west-2.amazonaws.com",
                AWS_FIXTURE_ACTION,
                AWS_FIXTURE_BODY,
                None,
            ),
        ] {
            assert_ne!(aws_header(&changed, "authorization"), authorization);
        }

        let temporary = sign_aws_fixture(
            "sms-voice.us-east-1.amazonaws.com",
            AWS_FIXTURE_ACTION,
            AWS_FIXTURE_BODY,
            Some(b"temporary-session-token"),
        );
        assert_eq!(
            aws_header(&temporary, "x-amz-security-token"),
            b"temporary-session-token"
        );
        assert!(std::str::from_utf8(aws_header(&temporary, "authorization"))
            .expect("authorization is ASCII")
            .contains("x-amz-security-token"));
        assert_ne!(aws_header(&temporary, "authorization"), authorization);
    }

    #[test]
    fn aws_json_requires_the_typed_template_and_redacts_credentials() {
        let template =
            DataDestinationRequestTemplate::new_aws_json_send("sms-voice", 4_096, 32_768)
                .expect("AWS JSON template compiles");
        let credentials = aws_fixture_credentials(Some(b"temporary-session-token"));
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("AKIDEXAMPLE"));
        assert!(!debug.contains("EXAMPLEKEY"));
        assert!(!debug.contains("temporary-session-token"));

        assert!(matches!(
            template.render_zeroizing(
                &[],
                &[AWS_FIXTURE_ACTION.as_bytes()],
                None,
                Some(Zeroizing::new(AWS_FIXTURE_BODY.to_vec()))
            ),
            Err(DestinationRequestError::AuthorizationShapeMismatch)
        ));
        let request = template
            .render_aws_json(
                "us-east-1",
                credentials,
                AWS_FIXTURE_ACTION,
                Zeroizing::new(AWS_FIXTURE_BODY.to_vec()),
            )
            .expect("typed AWS request renders");
        let debug = format!("{request:?}");
        assert!(!debug.contains("AKIDEXAMPLE"));
        assert!(!debug.contains("EXAMPLEKEY"));
        assert!(!debug.contains("temporary-session-token"));
        assert!(!debug.contains("+12065550100"));
    }

    #[test]
    fn aws_json_and_script_auth_inputs_are_bounded_and_closed() {
        assert!(matches!(
            AwsSigV4Credentials::new(b"bad/key", b"secret", None),
            Err(DestinationRequestError::InvalidAwsSigV4Credentials)
        ));
        assert!(matches!(
            AwsSigV4Credentials::new(
                b"AKIDEXAMPLE",
                b"secret",
                Some(&vec![b'x'; MAX_AWS_SIGV4_SESSION_TOKEN_BYTES + 1])
            ),
            Err(DestinationRequestError::InvalidAwsSigV4Credentials)
        ));
        for secret_access_key in [
            &b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY\n"[..],
            b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY\r\n",
            b" wJalrXUtnFEMI",
            b"wJalr\tXUtnFEMI",
            b"wJalr\x7fXUtnFEMI",
            "wJalr\u{e9}XUtnFEMI".as_bytes(),
            b"wJalr\0XUtnFEMI",
        ] {
            assert!(matches!(
                AwsSigV4Credentials::new(b"AKIDEXAMPLE", secret_access_key, None),
                Err(DestinationRequestError::InvalidAwsSigV4Credentials)
            ));
        }
        AwsSigV4Credentials::new(
            b"AKIDEXAMPLE",
            b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
        )
        .expect("a printable ASCII secret access key is accepted");
        assert!(matches!(
            DataDestinationRequestTemplate::new_aws_json_send("SMS-Voice", 1, 32_768),
            Err(DestinationRequestError::InvalidAwsSigV4Configuration)
        ));
        let template =
            DataDestinationRequestTemplate::new_aws_json_send("sms-voice", 4_096, 32_768)
                .expect("AWS JSON template compiles");
        assert!(matches!(
            template.render_aws_json(
                "US-EAST-1",
                aws_fixture_credentials(None),
                AWS_FIXTURE_ACTION,
                Zeroizing::new(AWS_FIXTURE_BODY.to_vec()),
            ),
            Err(DestinationRequestError::InvalidAwsSigV4Configuration)
        ));
        for header in [
            "authorization",
            "host",
            "x-amz-date",
            "x-amz-security-token",
            "x-amz-content-sha256",
        ] {
            assert!(!is_script_writable_request_header_name(header), "{header}");
        }
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("test IP parses")
    }

    fn cidr(raw: &str) -> IpNet {
        raw.parse().expect("test CIDR parses")
    }

    fn answer(raw: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip(raw), port)
    }

    fn production(cidrs: &[&str]) -> DataDestinationPolicy {
        let cidrs: Vec<_> = cidrs.iter().map(|raw| cidr(raw)).collect();
        DataDestinationPolicy::new(
            "registry-data",
            "https://registry.example.test/",
            DestinationProfile::ProductionHttps,
            &cidrs,
        )
        .expect("production policy validates")
    }

    fn signed_event_headers<'a>() -> SignedEventHeaders<'a> {
        SignedEventHeaders {
            id: b"018f1f47-a922-7e31-8000-000000000001",
            timestamp: b"1788055385",
            signature: b"v1,caller-owned-signature",
        }
    }

    fn pem(label: &str, der: &[u8]) -> String {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;

        let encoded = STANDARD.encode(der);
        let body = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).expect("base64 is UTF-8"))
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    #[test]
    fn configured_tls_material_accepts_private_roots_and_client_identity_without_debug_leakage() {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["registry.example.test".to_owned()])
                .expect("generate TLS fixture");
        let certificate_pem = pem("CERTIFICATE", cert.der().as_ref());
        let identity_pem = format!(
            "{}{}",
            certificate_pem,
            pem("PRIVATE KEY", &signing_key.serialize_der())
        );
        let material = DestinationTlsMaterial::from_pem(
            Some(certificate_pem.as_bytes()),
            Some(identity_pem.as_bytes()),
        )
        .expect("valid private CA and mTLS identity");
        let diagnostic = format!("{material:?}");
        assert!(diagnostic.contains("configured_root_count: 1"));
        assert!(diagnostic.contains("client_identity: true"));
        assert!(!diagnostic.contains("BEGIN CERTIFICATE"));
        assert!(!diagnostic.contains("PRIVATE KEY"));

        let mut policy = production(&[]).require_configured_tls();
        policy
            .install_configured_tls(material)
            .expect("required material installs once");
        assert!(format!("{policy:?}").contains("tls: configured"));
    }

    #[test]
    fn configured_tls_material_rejects_empty_malformed_and_unrequested_material() {
        assert_eq!(
            DestinationTlsMaterial::from_pem(None, None).unwrap_err(),
            DestinationTlsMaterialError::Empty
        );
        assert_eq!(
            DestinationTlsMaterial::from_pem(Some(b"not a certificate"), None).unwrap_err(),
            DestinationTlsMaterialError::InvalidCaBundle
        );
        assert_eq!(
            DestinationTlsMaterial::from_pem(None, Some(b"not an identity")).unwrap_err(),
            DestinationTlsMaterialError::InvalidClientIdentity
        );

        let CertifiedKey { cert, .. } =
            generate_simple_self_signed(vec!["registry.example.test".to_owned()])
                .expect("generate TLS fixture");
        let certificate_pem = pem("CERTIFICATE", cert.der().as_ref());
        let material = DestinationTlsMaterial::from_pem(Some(certificate_pem.as_bytes()), None)
            .expect("valid private root");
        assert_eq!(
            production(&[]).install_configured_tls(material),
            Err(DestinationTlsMaterialError::NotRequired)
        );
    }

    #[tokio::test]
    async fn plaintext_tls_configuration_is_refused_before_resolution() {
        let CertifiedKey { cert, .. } =
            generate_simple_self_signed(vec!["registry.example.test".to_owned()]).unwrap();
        let root = pem("CERTIFICATE", cert.der().as_ref());
        let template = DataDestinationRequestTemplate::new(
            DestinationMethod::Get,
            "/records",
            &[],
            &[],
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Forbidden,
            4_096,
        )
        .unwrap();
        for (origin, profile, ranges) in [
            (
                "http://localhost/",
                DestinationProfile::LoopbackHttp,
                vec![],
            ),
            (
                "http://records.example.test/",
                DestinationProfile::PrivateServiceHttp,
                vec![cidr("10.0.0.0/8")],
            ),
            (
                "http://10.1.2.3/",
                DestinationProfile::LocalPrivateDevelopmentHttp,
                vec![cidr("10.1.2.3/32")],
            ),
        ] {
            let mut policy = DataDestinationPolicy::new("records", origin, profile, &ranges)
                .unwrap()
                .require_configured_tls();
            let material = DestinationTlsMaterial::from_pem(Some(root.as_bytes()), None).unwrap();
            assert_eq!(
                policy.install_configured_tls(material),
                Err(DestinationTlsMaterialError::RequiresHttps)
            );
            assert_eq!(
                policy.validate_request_template(&template),
                Err(DestinationSendError::TlsMaterialUnavailable)
            );

            let resolver = FakeResolver {
                answers: vec![],
                calls: AtomicUsize::new(0),
            };
            let error = policy
                .send_with_resolver(
                    template.render(&[], &[], None, None).unwrap(),
                    Duration::from_secs(1),
                    &resolver,
                    TransportTrust::Policy,
                )
                .await
                .unwrap_err();
            assert_eq!(error, DestinationSendError::TlsMaterialUnavailable);
            assert_eq!(
                error.delivery_certainty(),
                DestinationDeliveryCertainty::NotSent
            );
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn configured_tls_destination_fails_closed_before_network_when_material_is_absent() {
        let policy = DataDestinationPolicy::new(
            "private-data",
            "http://127.0.0.1:9443/",
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("loopback policy")
        .require_configured_tls();
        let request =
            DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                .expect("request");
        let resolver = FakeResolver {
            answers: vec!["127.0.0.1:9443".parse().expect("test address")],
            calls: AtomicUsize::new(0),
        };
        assert_eq!(
            policy
                .send_with_resolver(
                    request,
                    Duration::from_secs(1),
                    &resolver,
                    TransportTrust::Policy,
                )
                .await
                .unwrap_err(),
            DestinationSendError::TlsMaterialUnavailable
        );
    }

    #[test]
    fn response_bodies_remain_opaque_and_redacted() {
        let data = BoundedDestinationBody::<DataDestination> {
            bytes: Zeroizing::new(b"registry-record".to_vec()),
            slot: PhantomData,
        };
        let credential = BoundedDestinationBody::<CredentialDestination> {
            bytes: Zeroizing::new(b"credential-token".to_vec()),
            slot: PhantomData,
        };

        assert_eq!(data.with_bytes(<[u8]>::len), b"registry-record".len());
        assert!(credential.with_bytes(|bytes| bytes == b"credential-token"));
        assert!(!format!("{data:?}").contains("registry-record"));
        assert!(!format!("{credential:?}").contains("credential-token"));
    }

    #[test]
    fn production_address_policy_classifies_exactly_like_a_production_destination() {
        let allowlist = ["10.20.0.0/16", "fd00:1::/64"];
        let destination = production(&allowlist);
        let cidrs: Vec<_> = allowlist.iter().map(|raw| cidr(raw)).collect();
        let addresses =
            ProductionAddressPolicy::new(&cidrs).expect("production address policy validates");
        for raw in [
            "93.184.216.34",
            "2606:4700::1111",
            "10.20.3.4",
            "10.21.3.4",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "169.254.169.254",
            "100.100.100.200",
            "192.0.2.1",
            "224.0.0.1",
            "fd00:1::5",
            "fd00:2::5",
            "fe80::1",
            "2001:db8::1",
            "::ffff:10.20.3.4",
            "::ffff:127.0.0.1",
            "64:ff9b::a14:304",
            "64:ff9b::7f00:1",
        ] {
            let ip: IpAddr = raw.parse().expect("test address parses");
            assert_eq!(
                addresses.classify(ip),
                destination.classify_address(normalize_ipv4_mapped(ip)),
                "{raw}"
            );
        }
        assert_eq!(addresses.classify("10.20.3.4".parse().unwrap()), Ok(()));
        assert_eq!(
            addresses.classify("10.21.3.4".parse().unwrap()),
            Err(DestinationSendError::PrivateAddressNotAllowed)
        );
        assert_eq!(
            addresses.classify("::ffff:127.0.0.1".parse().unwrap()),
            Err(DestinationSendError::AlwaysDeniedAddress)
        );
    }

    #[test]
    fn a_denied_private_cidr_says_loopback_is_never_one_and_names_the_local_route() {
        let message = DestinationPolicyError::PrivateCidrDenied.to_string();
        assert!(message.contains("loopback"), "{message}");
        assert!(message.contains("http://127.0.0.1"), "{message}");
    }

    #[test]
    fn production_address_policy_refuses_the_private_cidrs_a_destination_refuses() {
        for (raw, refusal) in [
            (
                "10.0.0.1/8",
                DestinationPolicyError::PrivateCidrNotCanonical,
            ),
            ("8.8.8.0/24", DestinationPolicyError::PrivateCidrDenied),
            ("127.0.0.0/8", DestinationPolicyError::PrivateCidrDenied),
            (
                "169.254.169.254/32",
                DestinationPolicyError::PrivateCidrDenied,
            ),
            ("0.0.0.0/0", DestinationPolicyError::PrivateCidrDenied),
        ] {
            assert_eq!(
                ProductionAddressPolicy::new(&[cidr(raw)]).map(|_| ()),
                Err(refusal),
                "{raw}"
            );
        }
        let too_many: Vec<_> = (0..=MAX_DESTINATION_PRIVATE_CIDRS)
            .map(|index| cidr(&format!("10.{index}.0.0/16")))
            .collect();
        assert_eq!(
            ProductionAddressPolicy::new(&too_many).map(|_| ()),
            Err(DestinationPolicyError::TooManyPrivateCidrs)
        );
        assert!(ProductionAddressPolicy::new(&[]).is_ok());
    }

    #[test]
    fn script_visible_response_header_deny_list_is_code_owned() {
        for allowed in ["location", "link", "etag", "x-next-page"] {
            assert!(is_script_visible_response_header_name(allowed), "{allowed}");
        }
        for denied in [
            "set-cookie",
            "www-authenticate",
            "proxy-authenticate",
            "authorization",
            "x-api-key",
            "forwarded",
            "x-forwarded-host",
            "connection",
            "content-length",
            "transfer-encoding",
            "server",
            "x-envoy-upstream-service-time",
            "x-amzn-trace-id",
            "cf-ray",
        ] {
            assert!(!is_script_visible_response_header_name(denied), "{denied}");
        }
    }

    fn classify<S: DestinationSlot>(
        policy: &FixedDestinationPolicy<S>,
        addresses: &[&str],
    ) -> Result<(), DestinationSendError> {
        let answers = ResolvedAnswers::try_collect(
            addresses
                .iter()
                .map(|address| answer(address, policy.port())),
        )?;
        policy.classify_answers(answers).map(|_| ())
    }

    fn selection(
        raw: &str,
        declared: Option<crate::select::TransportClass>,
        ranges: &[&str],
    ) -> crate::select::SelectedDestination {
        let ranges: Vec<crate::loopback::PrivateRange> = ranges
            .iter()
            .map(|raw| raw.parse().expect("test range parses"))
            .collect();
        crate::select::select_destination(&Url::parse(raw).expect("url"), declared, &ranges)
            .expect("the destination selects")
    }

    /// The send rows of the shared destination table, through a fixed
    /// destination frozen from each row's selection.
    #[test]
    fn every_send_row_of_the_selection_table_is_decided_by_the_frozen_policy() {
        let mut rows = 0;
        for case in crate::select::select_cases() {
            let Some(expected) = case.send else { continue };
            let selected = case.select().expect("a send row selects");
            let policy = DataDestinationPolicy::from_selected("table-row", &selected)
                .unwrap_or_else(|error| panic!("row {} freezes: {error}", case.row));
            assert_eq!(
                classify(&policy, case.answers),
                expected,
                "row {}",
                case.row
            );
            rows += 1;
        }
        assert_eq!(rows, 10, "T1 to T5, T8 to T11 and T23");
    }

    #[test]
    fn a_frozen_selection_keeps_the_origin_profile_and_ranges_only() {
        let selected = selection(
            "http://receiver:9000/hooks/events?ignored=1#fragment",
            Some(crate::select::TransportClass::PrivateNetworkPlaintext),
            &["172.16.0.0/12"],
        );
        let policy = EventDestinationPolicy::from_selected("receiver", &selected)
            .expect("a selection freezes on its origin");
        assert_eq!(policy.profile, DestinationProfile::PrivateServiceHttp);
        assert_eq!(policy.origin.as_str(), "http://receiver:9000/");
        assert_eq!(policy.allowed_private_cidrs, [cidr("172.16.0.0/12")]);
        assert_eq!(policy.port(), 9000);

        let loopback = selection("http://localhost:8080/", None, &[]);
        let policy = DataDestinationPolicy::from_selected("loopback", &loopback)
            .expect("a loopback selection freezes");
        assert_eq!(policy.profile, DestinationProfile::LoopbackHttp);

        assert_eq!(
            DataDestinationPolicy::from_selected("Not Canonical", &loopback).unwrap_err(),
            DestinationPolicyError::InvalidOriginId,
            "every check of new still applies"
        );
        assert_eq!(
            DataDestinationPolicy::new(
                "registry",
                "https://user:secret@registry.example.test/",
                DestinationProfile::ProductionHttps,
                &[],
            )
            .unwrap_err(),
            DestinationPolicyError::OriginUserInfoDenied
        );
        let localhost_name = selection("https://receiver.localhost/", None, &[]);
        assert_eq!(
            DataDestinationPolicy::from_selected("registry", &localhost_name).unwrap_err(),
            DestinationPolicyError::LocalhostNamespaceDenied
        );
    }

    /// N2: an https event selection whose host explicitly denotes loopback
    /// freezes to loopback addresses, as a loopback plain-text selection does:
    /// a literal is admitted, `localhost` is admitted only when every answer
    /// is loopback, and any other name answering loopback stays refused.
    #[test]
    fn a_frozen_https_loopback_event_selection_admits_only_loopback_answers() {
        for (raw, answers) in [
            ("https://127.0.0.1:8443/", &["127.0.0.1"][..]),
            ("https://127.0.0.2:8443/", &["127.0.0.2"][..]),
            ("https://[::1]:8443/", &["::1"][..]),
            ("https://localhost:8443/", &["127.0.0.1", "::1"][..]),
            ("https://localhost/", &["127.0.0.1"][..]),
        ] {
            let event =
                EventDestinationPolicy::from_selected("loopback", &selection(raw, None, &[]))
                    .unwrap_or_else(|error| panic!("{raw} freezes for an event: {error}"));
            assert_eq!(event.origin.as_str(), raw);
            assert_eq!(classify(&event, answers), Ok(()), "{raw}");
        }

        let localhost = EventDestinationPolicy::from_selected(
            "loopback",
            &selection("https://localhost:8443/", None, &[]),
        )
        .expect("https localhost freezes for an event");
        for answers in [
            &["93.184.216.34"][..],
            &["10.1.2.3"][..],
            &["127.0.0.1", "192.0.2.1"][..],
        ] {
            assert_eq!(
                classify(&localhost, answers),
                Err(DestinationSendError::DevelopmentAddressDenied),
                "localhost answering {answers:?}"
            );
        }

        // Any other name keeps the production rule, loopback answers refused.
        let named = EventDestinationPolicy::from_selected(
            "registry",
            &selection("https://registry.example.test:8443/", None, &[]),
        )
        .expect("a named https selection freezes");
        assert_eq!(
            classify(&named, &["127.0.0.1"]),
            Err(DestinationSendError::AlwaysDeniedAddress)
        );
        assert_eq!(classify(&named, &["93.184.216.34"]), Ok(()));

        for (raw, refusal) in [
            (
                "https://localhost.:8443/",
                DestinationPolicyError::LocalhostNamespaceDenied,
            ),
            (
                "https://receiver.localhost:8443/",
                DestinationPolicyError::LocalhostNamespaceDenied,
            ),
            (
                "https://localhost:0/",
                DestinationPolicyError::OriginPortZero,
            ),
            (
                "https://127.0.0.1:0/",
                DestinationPolicyError::OriginPortZero,
            ),
        ] {
            assert_eq!(
                EventDestinationPolicy::from_selected("loopback", &selection(raw, None, &[]))
                    .unwrap_err(),
                refusal,
                "{raw}"
            );
        }
    }

    /// N2 is a hook delivery ruling only. A data or credential selection over
    /// https keeps the production rule: `localhost` is refused when the
    /// policy is built, a loopback literal is refused at send, and the
    /// loopback https profile cannot be named for either slot.
    #[test]
    fn https_loopback_stays_refused_for_data_and_credential_slots() {
        let localhost = selection("https://localhost:9443/", None, &[]);
        assert_eq!(
            DataDestinationPolicy::from_selected("loopback", &localhost).unwrap_err(),
            DestinationPolicyError::LocalhostNamespaceDenied
        );
        assert_eq!(
            CredentialDestinationPolicy::from_selected("loopback", &localhost).unwrap_err(),
            DestinationPolicyError::LocalhostNamespaceDenied
        );

        let literal = selection("https://127.0.0.1:9443/", None, &[]);
        let data = DataDestinationPolicy::from_selected("loopback", &literal)
            .expect("an https loopback literal builds a data policy");
        assert_eq!(
            classify(&data, &["127.0.0.1"]),
            Err(DestinationSendError::AlwaysDeniedAddress)
        );
        let credential = CredentialDestinationPolicy::from_selected("loopback", &literal)
            .expect("an https loopback literal builds a credential policy");
        assert_eq!(
            classify(&credential, &["127.0.0.1"]),
            Err(DestinationSendError::AlwaysDeniedAddress)
        );

        for origin in ["https://127.0.0.1:9443/", "https://localhost:9443/"] {
            assert_eq!(
                DataDestinationPolicy::new(
                    "loopback",
                    origin,
                    DestinationProfile::LoopbackHttps,
                    &[]
                )
                .unwrap_err(),
                DestinationPolicyError::LoopbackHttpsRequiresEventDelivery,
                "{origin}"
            );
            assert_eq!(
                CredentialDestinationPolicy::new(
                    "loopback",
                    origin,
                    DestinationProfile::LoopbackHttps,
                    &[]
                )
                .unwrap_err(),
                DestinationPolicyError::LoopbackHttpsRequiresEventDelivery,
                "{origin}"
            );
        }
    }

    /// N2 at send: an https loopback event selection delivers to a local TLS
    /// receiver, a literal without asking the resolver, and `localhost` only
    /// through loopback answers. An answer off loopback is refused before
    /// dialling, and a data selection to the same literal is refused at send.
    #[tokio::test]
    async fn a_frozen_https_loopback_event_selection_delivers_over_tls_to_loopback() {
        let template = EventDestinationRequestTemplate::signed_event_delivery(
            "/hooks/registry",
            1_024,
            MAX_TEST_EVENT_REQUEST_BYTES,
        )
        .expect("closed event template");
        let expected = br#"{"event":"widget.tombstoned","generation":42}"#;
        for host in ["127.0.0.1", "localhost"] {
            let (address, root, server) = spawn_tls_event_server(host).await;
            let origin = format!("https://{host}:{}/", address.port());
            let policy =
                EventDestinationPolicy::from_selected("loopback", &selection(&origin, None, &[]))
                    .expect("an https loopback event selection freezes");
            let resolver = FakeResolver {
                answers: vec![address],
                calls: AtomicUsize::new(0),
            };
            let response = policy
                .send_with_resolver(
                    template
                        .render_signed_event(signed_event_headers(), expected.to_vec())
                        .expect("event request renders"),
                    Duration::from_secs(2),
                    &resolver,
                    TransportTrust::TestRoot(root),
                )
                .await
                .unwrap_or_else(|error| panic!("{host}: {error}"));
            assert_eq!(response.status(), StatusCode::NO_CONTENT, "{host}");
            let expected_calls = usize::from(host == "localhost");
            assert_eq!(
                resolver.calls.load(Ordering::SeqCst),
                expected_calls,
                "{host}"
            );
            let received = server
                .await
                .expect("TLS server task completed")
                .expect("TLS server completed");
            assert_eq!(received, expected.to_vec(), "{host}");
        }

        let (address, root, server) = spawn_tls_event_server("localhost").await;
        let policy = EventDestinationPolicy::from_selected(
            "loopback",
            &selection(&format!("https://localhost:{}/", address.port()), None, &[]),
        )
        .expect("https localhost freezes for an event");
        let resolver = FakeResolver {
            answers: vec![SocketAddr::new(ip("192.0.2.1"), address.port())],
            calls: AtomicUsize::new(0),
        };
        let refused = policy
            .send_with_resolver(
                template
                    .render_signed_event(signed_event_headers(), expected.to_vec())
                    .expect("event request renders"),
                Duration::from_secs(2),
                &resolver,
                TransportTrust::TestRoot(root.clone()),
            )
            .await
            .expect_err("localhost answering off loopback is refused");
        assert_eq!(refused, DestinationSendError::DevelopmentAddressDenied);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

        let data = DataDestinationPolicy::from_selected(
            "loopback",
            &selection(&format!("https://127.0.0.1:{}/", address.port()), None, &[]),
        )
        .expect("an https loopback literal builds a data policy");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };
        let refused = data
            .send_with_resolver(
                DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                    .expect("request validates"),
                Duration::from_secs(2),
                &resolver,
                TransportTrust::TestRoot(root),
            )
            .await
            .expect_err("a data send to a loopback literal is refused");
        assert_eq!(refused, DestinationSendError::AlwaysDeniedAddress);
        server.abort();
    }

    /// T22: a credential exchange never runs over private plain text, and
    /// the refusal lives here, beside the slot, for every product.
    #[test]
    fn the_credential_slot_refuses_private_plain_text_and_admits_protected_transports() {
        assert_eq!(
            CredentialDestinationPolicy::new(
                "token-endpoint",
                "http://idp:8080/",
                DestinationProfile::PrivateServiceHttp,
                &[cidr("10.0.0.0/8")],
            )
            .unwrap_err(),
            DestinationPolicyError::CredentialRequiresProtectedTransport
        );
        let selected = selection(
            "http://idp:8080/token",
            Some(crate::select::TransportClass::PrivateNetworkPlaintext),
            &["10.0.0.0/8"],
        );
        assert_eq!(
            CredentialDestinationPolicy::from_selected("token-endpoint", &selected).unwrap_err(),
            DestinationPolicyError::CredentialRequiresProtectedTransport
        );
        assert_eq!(
            CredentialDestinationPolicy::new(
                "token-endpoint",
                "http://10.0.0.5/",
                DestinationProfile::LocalPrivateDevelopmentHttp,
                &[cidr("10.0.0.5/32")],
            )
            .unwrap_err(),
            DestinationPolicyError::CredentialRequiresProtectedTransport,
            "the test-only private profile carries no credential either"
        );
        for (origin, profile) in [
            (
                "https://idp.example.test/",
                DestinationProfile::ProductionHttps,
            ),
            ("http://127.0.0.1:8080/", DestinationProfile::LoopbackHttp),
            ("http://localhost:8080/", DestinationProfile::LoopbackHttp),
            (
                "https://127.0.0.1:8443/",
                DestinationProfile::PinnedLoopbackHttpsTest,
            ),
        ] {
            CredentialDestinationPolicy::new("token-endpoint", origin, profile, &[])
                .unwrap_or_else(|error| panic!("{origin}: {error}"));
        }
        let rendered = DestinationPolicyError::CredentialRequiresProtectedTransport.to_string();
        assert!(rendered.contains("private plain text"), "{rendered}");

        for profile_slot in [
            DataDestinationPolicy::new(
                "data",
                "http://records:8080/",
                DestinationProfile::PrivateServiceHttp,
                &[cidr("10.0.0.0/8")],
            )
            .map(|_| ()),
            EventDestinationPolicy::new(
                "event",
                "http://receiver:8080/",
                DestinationProfile::PrivateServiceHttp,
                &[cidr("10.0.0.0/8")],
            )
            .map(|_| ()),
        ] {
            profile_slot.expect("the data and event slots keep the private service profile");
        }
    }

    #[tokio::test]
    async fn private_plaintext_send_admits_only_reviewed_credential_free_headers() {
        let selected = selection(
            "http://records:8080/",
            Some(crate::select::TransportClass::PrivateNetworkPlaintext),
            &["10.0.0.0/8"],
        );
        let policy = DataDestinationPolicy::from_selected("records", &selected)
            .expect("private service destination");
        assert_eq!(
            DataDestinationRequestTemplate::new_with_exact_headers(
                DestinationMethod::Get,
                "/records",
                &[],
                &[("content-length", b"0")],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Forbidden,
                4_096,
            )
            .unwrap_err(),
            DestinationRequestError::ForbiddenHeader,
        );
        for (header, expected, lookups) in [
            ("accept", DestinationSendError::PrivateAddressNotAllowed, 1),
            (
                "content-type",
                DestinationSendError::PrivateAddressNotAllowed,
                1,
            ),
            (
                "user-agent",
                DestinationSendError::PrivateAddressNotAllowed,
                1,
            ),
            (
                "if-match",
                DestinationSendError::PrivateAddressNotAllowed,
                1,
            ),
            (
                "if-none-match",
                DestinationSendError::PrivateAddressNotAllowed,
                1,
            ),
            (
                "idempotency-key",
                DestinationSendError::PrivateAddressNotAllowed,
                1,
            ),
            (
                "traceparent",
                DestinationSendError::PrivateAddressNotAllowed,
                1,
            ),
            (
                "tracestate",
                DestinationSendError::PrivateAddressNotAllowed,
                1,
            ),
            (
                "registry-recipient-binding",
                DestinationSendError::PrivateAddressNotAllowed,
                1,
            ),
            (
                "registry-source-authorization",
                DestinationSendError::InvalidFrozenRequest,
                0,
            ),
            ("x-fixture", DestinationSendError::InvalidFrozenRequest, 0),
        ] {
            let template = DataDestinationRequestTemplate::new_with_exact_headers(
                DestinationMethod::Get,
                "/records",
                &[],
                &[(header, b"fixture")],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Forbidden,
                4_096,
            )
            .expect("valid request template");
            let expected_preflight = if lookups == 0 { Err(expected) } else { Ok(()) };
            assert_eq!(
                selected.validate_request_template(&template),
                expected_preflight
            );
            assert_eq!(
                policy.validate_request_template(&template),
                expected_preflight
            );
            let request = template
                .render(&[], &[], None, None)
                .expect("valid request");
            let resolver = FakeResolver {
                answers: vec!["172.16.0.5:8080".parse().expect("test answer")],
                calls: AtomicUsize::new(0),
            };
            assert_eq!(
                policy
                    .send_with_resolver(
                        request,
                        Duration::from_secs(2),
                        &resolver,
                        TransportTrust::System,
                    )
                    .await
                    .unwrap_err(),
                expected
            );
            assert_eq!(resolver.calls.load(Ordering::SeqCst), lookups);
        }
    }

    #[tokio::test]
    async fn private_plaintext_send_retains_unused_declared_header_permissions() {
        let selected = selection(
            "http://records.example.test:8080/",
            Some(crate::select::TransportClass::PrivateNetworkPlaintext),
            &["10.0.0.0/8"],
        );
        let policy = DataDestinationPolicy::from_selected("records", &selected).unwrap();
        let template = DataDestinationRequestTemplate::new_script_send(
            SideEffectingSendMethod::Get(
                QueryStringContentAcknowledgement::acknowledge_content_in_access_logs(),
            ),
            "/records",
            &["x-fixture"],
            DestinationAuthorizationTemplate::Forbidden,
            None,
            None,
            16 * 1024,
        )
        .unwrap();
        let refusal = Err(DestinationSendError::InvalidFrozenRequest);
        assert_eq!(selected.validate_request_template(&template), refusal);
        assert_eq!(policy.validate_request_template(&template), refusal);

        let resolver = FakeResolver {
            answers: vec![],
            calls: AtomicUsize::new(0),
        };
        for request in [
            template
                .render_script("/records", &[], None, None, None, None)
                .unwrap(),
            template.render(&[], &[], None, None).unwrap(),
        ] {
            assert!(request.headers.is_empty());
            let error = policy
                .send_with_resolver(
                    request,
                    Duration::from_secs(1),
                    &resolver,
                    TransportTrust::System,
                )
                .await
                .unwrap_err();
            assert_eq!(error, DestinationSendError::InvalidFrozenRequest);
            assert_eq!(
                error.delivery_certainty(),
                DestinationDeliveryCertainty::NotSent
            );
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn private_plaintext_template_checks_credentials_before_values_exist() {
        let selected = selection(
            "http://records:8080/",
            Some(crate::select::TransportClass::PrivateNetworkPlaintext),
            &["10.0.0.0/8"],
        );
        let private = DataDestinationPolicy::from_selected("records", &selected)
            .expect("private service destination");
        let tls_selection = selection("https://records.example.test/", None, &[]);
        let tls = DataDestinationPolicy::from_selected("records", &tls_selection)
            .expect("TLS destination");
        let loopback_selection = selection("http://127.0.0.1:8080/", None, &[]);
        let loopback = DataDestinationPolicy::from_selected("records", &loopback_selection)
            .expect("loopback destination");
        let script = |headers: &[&str], api_key_header, api_key_query| {
            DataDestinationRequestTemplate::new_script_send(
                SideEffectingSendMethod::Post,
                "/messages",
                headers,
                DestinationAuthorizationTemplate::Forbidden,
                api_key_header,
                api_key_query,
                16 * 1024,
            )
            .expect("script template compiles")
        };
        let fixed = |authorization| {
            DataDestinationRequestTemplate::new(
                DestinationMethod::Get,
                "/records",
                &[],
                &[],
                authorization,
                DestinationBodyTemplate::Forbidden,
                4_096,
            )
            .expect("authorization template compiles")
        };
        let aws = DataDestinationRequestTemplate::new_aws_json_send(
            "sms-voice",
            4_096,
            MAX_DESTINATION_REQUEST_HEADER_BYTES + 4_097,
        )
        .expect("AWS template compiles");
        for template in [
            fixed(DestinationAuthorizationTemplate::Basic {
                max_value_bytes: 64,
            }),
            fixed(DestinationAuthorizationTemplate::Bearer {
                max_value_bytes: 64,
            }),
            fixed(DestinationAuthorizationTemplate::Scheme {
                scheme: DestinationAuthorizationScheme::new("ApiToken").unwrap(),
                max_value_bytes: 64,
            }),
            aws,
            script(&[], Some(("x-api-key", 64)), None),
            script(&[], None, Some(("api_key", 64))),
        ] {
            assert_eq!(
                selected.validate_request_template(&template),
                Err(DestinationSendError::CredentialRequiresProtectedTransport)
            );
            assert_eq!(
                private.validate_request_template(&template),
                Err(DestinationSendError::CredentialRequiresProtectedTransport)
            );
            assert_eq!(tls_selection.validate_request_template(&template), Ok(()));
            assert_eq!(tls.validate_request_template(&template), Ok(()));
            assert_eq!(
                loopback_selection.validate_request_template(&template),
                Ok(())
            );
            assert_eq!(loopback.validate_request_template(&template), Ok(()));
        }
        let custom = script(&["x-fixture"], None, None);
        assert_eq!(
            private.validate_request_template(&custom),
            Err(DestinationSendError::InvalidFrozenRequest)
        );
        assert_eq!(tls.validate_request_template(&custom), Ok(()));
        let token = CredentialDestinationRequestTemplate::oauth2_client_credentials(
            "/token",
            OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody,
            256,
            4_096,
        )
        .unwrap();
        assert_eq!(
            selected.validate_request_template(&token),
            Err(DestinationSendError::CredentialRequiresProtectedTransport)
        );
    }

    #[tokio::test]
    async fn private_plaintext_keeps_the_closed_signed_event_shape() {
        let selected = selection(
            "http://receiver:9000/hooks",
            Some(crate::select::TransportClass::PrivateNetworkPlaintext),
            &["172.16.0.0/12"],
        );
        let policy = EventDestinationPolicy::from_selected("receiver", &selected)
            .expect("private event destination");
        let template = EventDestinationRequestTemplate::signed_event_delivery("/hooks", 64, 4_096)
            .expect("closed event template");
        assert_eq!(selected.validate_request_template(&template), Ok(()));
        assert_eq!(policy.validate_request_template(&template), Ok(()));
        let request = template
            .render_signed_event(signed_event_headers(), br#"{"generation":42}"#.to_vec())
            .expect("signed event fixture renders");
        let resolver = FakeResolver {
            answers: vec!["10.0.0.5:9000".parse().expect("test answer")],
            calls: AtomicUsize::new(0),
        };
        assert_eq!(
            policy
                .send_with_resolver(
                    request,
                    Duration::from_secs(2),
                    &resolver,
                    TransportTrust::System
                )
                .await
                .unwrap_err(),
            DestinationSendError::PrivateAddressNotAllowed
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    }

    /// Every credential a data request can carry: an authorization value of
    /// each kind, an AWS signature, and a script API key in a header or the
    /// query.
    fn credential_bearing_requests() -> Vec<(&'static str, DataDestinationRequest)> {
        let general = |authorization, value| {
            DataDestinationRequestTemplate::new(
                DestinationMethod::Get,
                "/records",
                &[],
                &[],
                authorization,
                DestinationBodyTemplate::Forbidden,
                4_096,
            )
            .expect("credential template compiles")
            .render(&[], &[], Some(value), None)
            .expect("credential request renders")
        };
        let script = |api_key_header, api_key_query| {
            DataDestinationRequestTemplate::new_script_send(
                SideEffectingSendMethod::Post,
                "/messages",
                &[],
                DestinationAuthorizationTemplate::Forbidden,
                api_key_header,
                api_key_query,
                16 * 1024,
            )
            .expect("API key template compiles")
            .render_script(
                "/messages",
                &[],
                None,
                Some(Zeroizing::new(b"api-key-value".to_vec())),
                Some(ScriptRequestBodyFormat::Json),
                Some(Zeroizing::new(br#"{"text":"hello"}"#.to_vec())),
            )
            .expect("API key request renders")
        };
        let scheme = DestinationAuthorizationScheme::new("ApiToken").expect("scheme freezes");
        vec![
            (
                "bearer",
                general(
                    DestinationAuthorizationTemplate::Bearer {
                        max_value_bytes: 64,
                    },
                    DestinationAuthorizationValue::bearer(b"bearer-token".to_vec())
                        .expect("bearer value"),
                ),
            ),
            (
                "basic",
                general(
                    DestinationAuthorizationTemplate::Basic {
                        max_value_bytes: 64,
                    },
                    DestinationAuthorizationValue::basic(b"dXNlcjpwYXNz".to_vec())
                        .expect("basic value"),
                ),
            ),
            (
                "scheme",
                general(
                    DestinationAuthorizationTemplate::Scheme {
                        scheme,
                        max_value_bytes: 64,
                    },
                    DestinationAuthorizationValue::scheme(scheme, b"scheme-payload".to_vec())
                        .expect("scheme value"),
                ),
            ),
            (
                "aws-sigv4",
                DataDestinationRequestTemplate::new_aws_json_send(
                    "sms-voice",
                    4_096,
                    MAX_DESTINATION_REQUEST_HEADER_BYTES + 4_097,
                )
                .expect("AWS JSON template compiles")
                .render_aws_json(
                    "us-east-1",
                    aws_fixture_credentials(Some(b"temporary-session-token")),
                    AWS_FIXTURE_ACTION,
                    Zeroizing::new(AWS_FIXTURE_BODY.to_vec()),
                )
                .expect("AWS JSON request renders"),
            ),
            ("api-key-header", script(Some(("x-api-key", 64)), None)),
            ("api-key-query", script(None, Some(("api_key", 64)))),
        ]
    }

    /// D2 (b) on the data path: a request that carries a credential is
    /// refused over private plain text before anything is resolved, whatever
    /// the deployment declared. Over https and loopback http the same request
    /// passes the credential rule and reaches the address checks.
    #[tokio::test]
    async fn a_data_request_carrying_a_credential_never_travels_over_private_plain_text() {
        let resolver_answering = |answer: &str| FakeResolver {
            answers: vec![answer.parse().expect("test answer parses")],
            calls: AtomicUsize::new(0),
        };
        let private = DataDestinationPolicy::new(
            "records",
            "http://records:8080/",
            DestinationProfile::PrivateServiceHttp,
            &[cidr("10.0.0.0/8")],
        )
        .expect("private service destination");
        let tls = DataDestinationPolicy::new(
            "records",
            "https://records.example.test/",
            DestinationProfile::ProductionHttps,
            &[],
        )
        .expect("https destination");
        let loopback = DataDestinationPolicy::new(
            "records",
            "http://localhost:8080/",
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("loopback destination");
        let mut kinds = 0;
        for (kind, request) in credential_bearing_requests() {
            let resolver = resolver_answering("10.0.0.5:8080");
            assert_eq!(
                private
                    .send_with_resolver(
                        request,
                        Duration::from_secs(2),
                        &resolver,
                        TransportTrust::System,
                    )
                    .await
                    .map(|_| ())
                    .unwrap_err(),
                DestinationSendError::CredentialRequiresProtectedTransport,
                "{kind}"
            );
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 0, "{kind}");
            kinds += 1;
        }
        assert_eq!(kinds, 6, "every credential kind is covered");

        for (kind, request) in credential_bearing_requests() {
            let resolver = resolver_answering("127.0.0.1:443");
            assert_eq!(
                tls.send_with_resolver(
                    request,
                    Duration::from_secs(2),
                    &resolver,
                    TransportTrust::System,
                )
                .await
                .map(|_| ())
                .unwrap_err(),
                DestinationSendError::AlwaysDeniedAddress,
                "{kind} passes the credential rule over https"
            );
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1, "{kind}");
        }
        for (kind, request) in credential_bearing_requests() {
            let resolver = resolver_answering("10.0.0.5:8080");
            assert_eq!(
                loopback
                    .send_with_resolver(
                        request,
                        Duration::from_secs(2),
                        &resolver,
                        TransportTrust::System,
                    )
                    .await
                    .map(|_| ())
                    .unwrap_err(),
                DestinationSendError::DevelopmentAddressDenied,
                "{kind} passes the credential rule over loopback http"
            );
        }

        let resolver = resolver_answering("172.16.0.5:8080");
        let credential_free =
            DataDestinationRequest::new(DestinationMethod::Get, "/records", vec![], None, None)
                .expect("credential-free request");
        assert_eq!(
            private
                .send_with_resolver(
                    credential_free,
                    Duration::from_secs(2),
                    &resolver,
                    TransportTrust::System,
                )
                .await
                .map(|_| ())
                .unwrap_err(),
            DestinationSendError::PrivateAddressNotAllowed,
            "a credential-free request reaches the address checks"
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            DestinationSendError::CredentialRequiresProtectedTransport.delivery_certainty(),
            DestinationDeliveryCertainty::NotSent
        );
    }

    async fn spawn_tls_server(
        subject_alt_name: &str,
    ) -> (
        SocketAddr,
        reqwest::Certificate,
        String,
        JoinHandle<Result<(), ()>>,
    ) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![subject_alt_name.to_owned()])
                .expect("generate test certificate");
        let certificate_der = cert.der().clone();
        let request_certificate = reqwest::Certificate::from_der(certificate_der.as_ref())
            .expect("parse test root certificate");
        let certificate_pem = pem("CERTIFICATE", certificate_der.as_ref());
        let private_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        let server_config =
            ServerConfig::builder_with_provider(registry_platform_crypto::tls::provider())
                .with_safe_default_protocol_versions()
                .expect("TLS protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der], private_key)
                .expect("build test TLS configuration");
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind TLS test server");
        let address = listener.local_addr().expect("TLS test server address");
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|_| ())?;
            let mut stream = acceptor.accept(stream).await.map_err(|_| ())?;
            let mut request = Vec::with_capacity(1_024);
            loop {
                let mut chunk = [0_u8; 512];
                let read = stream.read(&mut chunk).await.map_err(|_| ())?;
                if read == 0 {
                    return Err(());
                }
                request.extend_from_slice(&chunk[..read]);
                if request.len() > 8_192 {
                    return Err(());
                }
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ntls-pinned",
                )
                .await
                .map_err(|_| ())?;
            stream.shutdown().await.map_err(|_| ())?;
            Ok(())
        });
        (address, request_certificate, certificate_pem, handle)
    }

    /// A one-shot TLS receiver that reads one request with its
    /// `content-length` body, answers 204, and returns the body it read.
    async fn spawn_tls_event_server(
        subject_alt_name: &str,
    ) -> (
        SocketAddr,
        reqwest::Certificate,
        JoinHandle<Result<Vec<u8>, ()>>,
    ) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![subject_alt_name.to_owned()])
                .expect("generate test certificate");
        let certificate_der = cert.der().clone();
        let request_certificate = reqwest::Certificate::from_der(certificate_der.as_ref())
            .expect("parse test root certificate");
        let private_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        let server_config =
            ServerConfig::builder_with_provider(registry_platform_crypto::tls::provider())
                .with_safe_default_protocol_versions()
                .expect("TLS protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der], private_key)
                .expect("build test TLS configuration");
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind TLS test server");
        let address = listener.local_addr().expect("TLS test server address");
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|_| ())?;
            let mut stream = acceptor.accept(stream).await.map_err(|_| ())?;
            let mut request = Vec::with_capacity(2_048);
            let header_end = loop {
                let mut chunk = [0_u8; 512];
                let read = stream.read(&mut chunk).await.map_err(|_| ())?;
                if read == 0 {
                    return Err(());
                }
                request.extend_from_slice(&chunk[..read]);
                if request.len() > 16_384 {
                    return Err(());
                }
                if let Some(at) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let head = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse().ok())
                .ok_or(())?;
            while request.len() < header_end + length {
                let mut chunk = [0_u8; 512];
                let read = stream.read(&mut chunk).await.map_err(|_| ())?;
                if read == 0 {
                    return Err(());
                }
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .map_err(|_| ())?;
            stream.shutdown().await.map_err(|_| ())?;
            Ok(request[header_end..header_end + length].to_vec())
        });
        (address, request_certificate, handle)
    }

    #[test]
    fn origin_id_url_and_cidr_bounds_are_checked_and_canonical() {
        let max_id = format!("a{}z", "b".repeat(MAX_DESTINATION_ORIGIN_ID_BYTES - 2));
        DataDestinationPolicy::new(
            &max_id,
            "https://registry.example.test/",
            DestinationProfile::ProductionHttps,
            &[],
        )
        .expect("identifier at bound accepted");

        for invalid in ["", "Registry", "registry data", "-registry", "registry-"] {
            assert_eq!(
                DataDestinationPolicy::new(
                    invalid,
                    "https://registry.example.test/",
                    DestinationProfile::ProductionHttps,
                    &[],
                )
                .unwrap_err(),
                DestinationPolicyError::InvalidOriginId
            );
        }

        let too_long_id = "a".repeat(MAX_DESTINATION_ORIGIN_ID_BYTES + 1);
        assert_eq!(
            DataDestinationPolicy::new(
                &too_long_id,
                "not parsed",
                DestinationProfile::ProductionHttps,
                &[],
            )
            .unwrap_err(),
            DestinationPolicyError::OriginIdTooLong
        );
        let too_long_url = "x".repeat(MAX_DESTINATION_ORIGIN_URL_BYTES + 1);
        assert_eq!(
            DataDestinationPolicy::new(
                "data",
                &too_long_url,
                DestinationProfile::ProductionHttps,
                &[],
            )
            .unwrap_err(),
            DestinationPolicyError::OriginUrlTooLong
        );
        let too_many = vec![cidr("10.0.0.0/8"); MAX_DESTINATION_PRIVATE_CIDRS + 1];
        assert_eq!(
            DataDestinationPolicy::new(
                "data",
                "https://registry.example.test/",
                DestinationProfile::ProductionHttps,
                &too_many,
            )
            .unwrap_err(),
            DestinationPolicyError::TooManyPrivateCidrs
        );
        assert_eq!(
            DataDestinationPolicy::new(
                "data",
                "https://registry.example.test/",
                DestinationProfile::ProductionHttps,
                &[cidr("10.20.30.40/16")],
            )
            .unwrap_err(),
            DestinationPolicyError::PrivateCidrNotCanonical
        );
    }

    #[test]
    fn origin_shape_and_runtime_profile_are_closed() {
        for (raw, error) in [
            (
                "http://registry.example.test/",
                DestinationPolicyError::ProductionRequiresHttps,
            ),
            (
                "https://user@registry.example.test/",
                DestinationPolicyError::OriginUserInfoDenied,
            ),
            (
                "https://registry.example.test/path",
                DestinationPolicyError::OriginHasResourceComponents,
            ),
            (
                "https://registry.example.test/?query=x",
                DestinationPolicyError::OriginHasResourceComponents,
            ),
            (
                "https://registry.example.test/#fragment",
                DestinationPolicyError::OriginHasResourceComponents,
            ),
        ] {
            assert_eq!(
                DataDestinationPolicy::new("data", raw, DestinationProfile::ProductionHttps, &[],)
                    .unwrap_err(),
                error
            );
        }

        for raw in [
            "http://localhost:8080/",
            "http://127.42.0.1:8080/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]:8080/",
        ] {
            DataDestinationPolicy::new("dev-data", raw, DestinationProfile::LoopbackHttp, &[])
                .unwrap_or_else(|error| panic!("{raw} should validate: {error}"));
        }
        assert_eq!(
            DataDestinationPolicy::new(
                "dev-data",
                "http://service.test:8080/",
                DestinationProfile::LoopbackHttp,
                &[],
            )
            .unwrap_err(),
            DestinationPolicyError::DevelopmentRequiresLoopbackHost
        );
    }

    #[test]
    fn local_private_http_requires_an_exact_ip_literal_and_host_cidr() {
        let policy = DataDestinationPolicy::new(
            "local-relay",
            "http://10.89.0.4:8080/",
            DestinationProfile::LocalPrivateDevelopmentHttp,
            &[cidr("10.89.0.4/32")],
        )
        .expect("exact local private destination validates");
        assert_eq!(classify(&policy, &["10.89.0.4"]), Ok(()));
        assert_eq!(
            classify(&policy, &["10.89.0.5"]),
            Err(DestinationSendError::LiteralOriginMismatch)
        );

        for (origin, allowed, expected) in [
            (
                "https://10.89.0.4:8080/",
                "10.89.0.4/32",
                DestinationPolicyError::LocalPrivateDevelopmentRequiresHttp,
            ),
            (
                "http://relay.internal.example:8080/",
                "10.89.0.4/32",
                DestinationPolicyError::LocalPrivateDevelopmentRequiresPrivateIpLiteral,
            ),
            (
                "http://10.89.0.4:8080/",
                "10.89.0.0/24",
                DestinationPolicyError::LocalPrivateDevelopmentRequiresExactPrivateCidr,
            ),
            (
                "http://10.89.0.4:8080/",
                "10.89.0.5/32",
                DestinationPolicyError::LocalPrivateDevelopmentRequiresExactPrivateCidr,
            ),
            (
                "http://169.254.169.254:8080/",
                "169.254.169.254/32",
                DestinationPolicyError::LocalPrivateDevelopmentRequiresPrivateIpLiteral,
            ),
            (
                "http://100.100.100.200:8080/",
                "100.100.100.200/32",
                DestinationPolicyError::LocalPrivateDevelopmentRequiresPrivateIpLiteral,
            ),
            (
                "http://0.0.0.0:8080/",
                "0.0.0.0/32",
                DestinationPolicyError::LocalPrivateDevelopmentRequiresPrivateIpLiteral,
            ),
        ] {
            assert_eq!(
                DataDestinationPolicy::new(
                    "local-relay",
                    origin,
                    DestinationProfile::LocalPrivateDevelopmentHttp,
                    &[cidr(allowed)],
                )
                .unwrap_err(),
                expected,
                "unexpected result for {origin} with {allowed}"
            );
        }

        assert_eq!(
            DataDestinationPolicy::new(
                "local-service",
                "http://10.89.0.4:8080/",
                DestinationProfile::LocalPrivateDevelopmentHttp,
                &[],
            )
            .unwrap_err(),
            DestinationPolicyError::LocalPrivateDevelopmentRequiresExactPrivateCidr
        );
        assert_eq!(
            DataDestinationPolicy::new(
                "production-service",
                "http://10.89.0.4:8080/",
                DestinationProfile::ProductionHttps,
                &[cidr("10.89.0.4/32")],
            )
            .unwrap_err(),
            DestinationPolicyError::ProductionRequiresHttps
        );
    }

    #[test]
    fn private_service_http_is_dns_pinned_to_private_address_space() {
        let error = DataDestinationPolicy::new(
            "private-service",
            "http://registry-service:8080/",
            DestinationProfile::PrivateServiceHttp,
            &[],
        )
        .expect_err("an empty private range list is refused at activation, not at the first send");
        assert_eq!(
            error,
            DestinationPolicyError::PrivateServiceRequiresPrivateCidr
        );
        assert!(error.to_string().contains("private CIDR"), "{error}");
        for profile in [
            DestinationProfile::ProductionHttps,
            DestinationProfile::LoopbackHttp,
        ] {
            let origin = match profile {
                DestinationProfile::ProductionHttps => "https://registry.example/",
                _ => "http://127.0.0.1:8080/",
            };
            DataDestinationPolicy::new("destination", origin, profile, &[])
                .expect("a public or loopback destination needs no private range");
        }

        let listed = DataDestinationPolicy::new(
            "private-service",
            "http://registry-service:8080/",
            DestinationProfile::PrivateServiceHttp,
            &[cidr("10.0.0.0/8")],
        )
        .expect("listed private service destination validates");
        assert_eq!(classify(&listed, &["10.0.0.5"]), Ok(()));
        assert_eq!(
            classify(&listed, &["fd42::4"]),
            Err(DestinationSendError::PrivateAddressNotAllowed),
            "a private address outside the listed ranges stays refused at send"
        );
        for address in ["127.0.0.1", "8.8.8.8", "::1"] {
            assert!(
                classify(&listed, &[address]).is_err(),
                "private service accepted {address}"
            );
        }
        assert_eq!(
            classify(&listed, &["169.254.169.254"]),
            Err(DestinationSendError::CloudMetadataDenied),
            "a metadata address stays refused beside a listed range"
        );

        let narrowed = DataDestinationPolicy::new(
            "private-service",
            "http://registry-service:8080/",
            DestinationProfile::PrivateServiceHttp,
            &[cidr("10.89.0.0/24")],
        )
        .expect("narrowed private service destination validates");
        assert_eq!(classify(&narrowed, &["10.89.0.4"]), Ok(()));
        assert_eq!(
            classify(&narrowed, &["10.90.0.4"]),
            Err(DestinationSendError::PrivateAddressNotAllowed)
        );
        assert_eq!(
            DataDestinationPolicy::new(
                "private-service",
                "https://registry-service:8080/",
                DestinationProfile::PrivateServiceHttp,
                &[],
            )
            .unwrap_err(),
            DestinationPolicyError::PrivateServiceRequiresHttp
        );
    }

    #[test]
    fn non_loopback_profiles_refuse_the_reserved_localhost_namespace_at_binding_time() {
        for (origin, profile) in [
            ("https://localhost/", DestinationProfile::ProductionHttps),
            ("https://LOCALHOST./", DestinationProfile::ProductionHttps),
            (
                "https://receiver.example.localhost/",
                DestinationProfile::ProductionHttps,
            ),
            (
                "https://receiver.example.LOCALHOST./",
                DestinationProfile::ProductionHttps,
            ),
            (
                "http://localhost:8080/",
                DestinationProfile::PrivateServiceHttp,
            ),
            (
                "http://receiver.example.localhost:8080/",
                DestinationProfile::PrivateServiceHttp,
            ),
        ] {
            assert_eq!(
                DataDestinationPolicy::new(
                    "destination",
                    origin,
                    profile,
                    &[cidr("10.89.0.0/24")],
                )
                .unwrap_err(),
                DestinationPolicyError::LocalhostNamespaceDenied,
                "{origin} must fail before the first delivery attempt"
            );
        }

        assert_eq!(
            DataDestinationPolicy::new(
                "destination",
                "http://receiver.localhost.:8080/",
                DestinationProfile::PrivateServiceHttp,
                &[cidr("127.0.0.0/8")],
            )
            .unwrap_err(),
            DestinationPolicyError::LocalhostNamespaceDenied,
            "an allowlisted loopback range cannot make the reserved namespace deliverable"
        );

        DataDestinationPolicy::new(
            "destination",
            "https://localhost.example.test/",
            DestinationProfile::ProductionHttps,
            &[],
        )
        .expect("an ordinary domain containing the label is not in the localhost namespace");
    }

    #[test]
    fn dns_family_default_and_ipv4_only_configuration_are_closed_and_redacted() {
        let default = DataDestinationPolicy::new(
            "data",
            "https://registry.example.test/",
            DestinationProfile::ProductionHttps,
            &[],
        )
        .expect("default destination validates");
        assert_eq!(default.dns_family(), DestinationDnsFamily::DualStackStrict);

        let ipv4_only = DataDestinationPolicy::new_with_dns_family(
            "data",
            "https://registry.example.test/",
            DestinationProfile::ProductionHttps,
            &[],
            DestinationDnsFamily::Ipv4Only,
        )
        .expect("domain origin is compatible with IPv4-only mode");
        assert_eq!(ipv4_only.dns_family(), DestinationDnsFamily::Ipv4Only);

        for origin in [
            "https://192.0.0.9/",
            "https://[2001:db8::feed]/",
            "https://[::ffff:192.0.2.10]/",
        ] {
            let error = DataDestinationPolicy::new_with_dns_family(
                "data",
                origin,
                DestinationProfile::ProductionHttps,
                &[],
                DestinationDnsFamily::Ipv4Only,
            )
            .unwrap_err();
            assert_eq!(error, DestinationPolicyError::Ipv4OnlyLiteralOriginDenied);
            let rendered = error.to_string();
            assert!(!rendered.contains("192.0.0.9"));
            assert!(!rendered.contains("2001:db8::feed"));
            assert!(!rendered.contains("::ffff:192.0.2.10"));
        }

        for cidrs in [
            vec![cidr("fd12:3456::/32")],
            vec![cidr("10.0.0.0/8"), cidr("fd12:3456::/32")],
        ] {
            let error = DataDestinationPolicy::new_with_dns_family(
                "data",
                "https://registry.example.test/",
                DestinationProfile::ProductionHttps,
                &cidrs,
                DestinationDnsFamily::Ipv4Only,
            )
            .unwrap_err();
            assert_eq!(
                error,
                DestinationPolicyError::Ipv4OnlyIpv6ConfigurationDenied
            );
            let rendered = error.to_string();
            assert!(!rendered.contains("fd12:3456"));
        }

        let debug = format!("{ipv4_only:?}");
        assert!(debug.contains("Ipv4Only"));
        assert!(!debug.contains("registry.example.test"));
    }

    #[test]
    fn only_rfc1918_cgnat_and_ula_subnets_are_configurable() {
        for allowed in [
            "10.0.0.0/8",
            "10.1.2.0/24",
            "172.16.0.0/12",
            "172.31.255.255/32",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "100.127.255.255/32",
            "fc00::/7",
            "fd12:3456::/32",
        ] {
            DataDestinationPolicy::new(
                "data",
                "https://registry.example.test/",
                DestinationProfile::ProductionHttps,
                &[cidr(allowed)],
            )
            .unwrap_or_else(|error| panic!("{allowed} should validate: {error}"));
        }

        for denied in [
            "0.0.0.0/0",
            "10.0.0.0/7",
            "100.0.0.0/9",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "192.0.2.0/24",
            "198.18.0.0/15",
            "224.0.0.0/4",
            "::/0",
            "fe80::/10",
            "2001:2::/48",
            "2001:db8::/32",
            "3fff::/20",
            "ff00::/8",
            "100.100.100.200/32",
            "fd00:ec2::254/128",
        ] {
            assert_eq!(
                DataDestinationPolicy::new(
                    "data",
                    "https://registry.example.test/",
                    DestinationProfile::ProductionHttps,
                    &[cidr(denied)],
                )
                .unwrap_err(),
                DestinationPolicyError::PrivateCidrDenied,
                "unexpected result for {denied}"
            );
        }
    }

    #[test]
    fn complete_always_denied_sets_and_metadata_override_private_allowlists() {
        let policy = production(&["100.64.0.0/10", "fc00::/7"]);
        for raw in [
            "0.1.2.3",
            "127.42.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "febf::1",
            "ff00::1",
            "ffff::1",
        ] {
            assert_eq!(
                classify(&policy, &[raw]),
                Err(DestinationSendError::AlwaysDeniedAddress),
                "unexpected result for {raw}"
            );
        }
        for raw in ["169.254.169.254", "100.100.100.200", "fd00:ec2::254"] {
            assert_eq!(
                classify(&policy, &[raw]),
                Err(DestinationSendError::CloudMetadataDenied),
                "unexpected result for {raw}"
            );
        }
    }

    #[test]
    fn current_global_routing_boundaries_are_applied() {
        let policy = production(&[]);
        for allowed in [
            "8.8.8.8",
            "192.0.0.9",
            "192.0.0.10",
            "64:ff9b::808:808",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2606:4700::1111",
        ] {
            classify(&policy, &[allowed])
                .unwrap_or_else(|error| panic!("{allowed} should be global: {error}"));
        }
        for denied in [
            "::2",
            "100:0:0:1::1",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.2",
            "198.18.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2001:2::1",
            "2001:db8::1",
            "2001:1000::1",
            "2001:6000::1",
            "2004::1",
            "2002::1",
            "2420::1",
            "2640::1",
            "2b00::1",
            "2d00::1",
            "3000::1",
            "3800::1",
            "3fff::1",
            "4000::1",
            "5f00::1",
        ] {
            assert_eq!(
                classify(&policy, &[denied]),
                Err(DestinationSendError::NonGlobalAddressDenied),
                "unexpected result for {denied}"
            );
        }
    }

    #[test]
    fn every_pinned_ipv6_global_unicast_allocation_has_a_routable_representative() {
        for (network, prefix_len) in IPV6_GLOBAL_UNICAST_ALLOCATIONS {
            let representative = Ipv6Addr::from(u128::from(*network) + 1);
            assert!(
                is_ipv6_globally_routable(representative),
                "{network}/{prefix_len} representative should be globally routable"
            );
        }
    }

    #[test]
    fn well_known_nat64_recursively_applies_embedded_ipv4_policy() {
        let public_only = production(&[]);
        classify(&public_only, &["64:ff9b::808:808"])
            .expect("NAT64 embedding a public IPv4 address is accepted");

        for (raw, expected) in [
            ("64:ff9b::1:203", DestinationSendError::AlwaysDeniedAddress),
            ("64:ff9b::7f00:1", DestinationSendError::AlwaysDeniedAddress),
            (
                "64:ff9b::a00:1",
                DestinationSendError::PrivateAddressNotAllowed,
            ),
            (
                "64:ff9b::6440:1",
                DestinationSendError::PrivateAddressNotAllowed,
            ),
            (
                "64:ff9b::a9fe:a9fe",
                DestinationSendError::CloudMetadataDenied,
            ),
            (
                "64:ff9b::6464:64c8",
                DestinationSendError::CloudMetadataDenied,
            ),
        ] {
            assert_eq!(classify(&public_only, &[raw]), Err(expected), "{raw}");
        }

        let private = production(&["10.0.0.0/8", "100.64.0.0/10"]);
        classify(&private, &["64:ff9b::a00:1"])
            .expect("embedded RFC1918 address uses exact IPv4 CIDR");
        classify(&private, &["64:ff9b::6440:1"])
            .expect("embedded CGNAT address uses exact IPv4 CIDR");
    }

    #[test]
    fn private_addresses_require_exact_cidr_and_mixed_answers_fail_closed() {
        let none = production(&[]);
        assert_eq!(
            classify(&none, &["10.20.1.4"]),
            Err(DestinationSendError::PrivateAddressNotAllowed)
        );

        let exact = production(&["10.20.0.0/16"]);
        classify(&exact, &["10.20.1.4"]).expect("exact private CIDR accepted");
        assert_eq!(
            classify(&exact, &["10.21.1.4"]),
            Err(DestinationSendError::PrivateAddressNotAllowed)
        );
        assert_eq!(
            classify(&none, &["93.184.216.34", "192.168.1.10"]),
            Err(DestinationSendError::PrivateAddressNotAllowed)
        );
    }

    #[test]
    fn mapped_ipv4_and_literal_origins_are_bound_before_use() {
        let exact = production(&["10.20.0.0/16"]);
        classify(&exact, &["::ffff:10.20.1.4"])
            .expect("mapped address uses canonical IPv4 allowlist");
        assert_eq!(
            classify(&exact, &["::ffff:127.0.0.1"]),
            Err(DestinationSendError::AlwaysDeniedAddress)
        );

        let literal = DataDestinationPolicy::new(
            "data",
            "https://93.184.216.34/",
            DestinationProfile::ProductionHttps,
            &[],
        )
        .expect("literal policy validates");
        assert_eq!(
            classify(&literal, &["93.184.216.35"]),
            Err(DestinationSendError::LiteralOriginMismatch)
        );
    }

    #[test]
    fn answer_count_empty_set_and_port_are_bounded() {
        assert_eq!(
            ResolvedAnswers::try_collect(std::iter::empty())
                .map(|answers| answers.as_slice().len()),
            Ok(0)
        );
        let over_limit = (0..=MAX_DESTINATION_RESOLVER_ANSWERS)
            .map(|index| answer("93.184.216.34", u16::try_from(index + 1).unwrap()));
        assert!(matches!(
            ResolvedAnswers::try_collect(over_limit),
            Err(DestinationSendError::TooManyResolverAnswers)
        ));

        let policy = production(&[]);
        let empty = ResolvedAnswers::try_collect(std::iter::empty()).unwrap();
        assert!(matches!(
            policy.classify_answers(empty),
            Err(DestinationSendError::NoResolverAnswers)
        ));
        let wrong_port = ResolvedAnswers::try_collect([answer("93.184.216.34", 444)]).unwrap();
        assert!(matches!(
            policy.classify_answers(wrong_port),
            Err(DestinationSendError::ResolverPortMismatch)
        ));
    }

    #[test]
    fn independent_dns_family_results_fail_on_partial_uncertainty() {
        let ipv4 = FamilyResolution::from_addresses([ip("93.184.216.34")]);
        let ipv6_failure = FamilyResolution::failure();
        assert!(matches!(
            combine_family_resolutions(ipv4, ipv6_failure, 443),
            Err(DestinationSendError::ResolutionFailed)
        ));

        let ipv4_nodata = FamilyResolution::no_data();
        let ipv6 = FamilyResolution::from_addresses([ip("2606:4700::1111")]);
        let combined = combine_family_resolutions(ipv4_nodata, ipv6, 443)
            .expect("legitimate family NODATA combines with complete other family");
        assert_eq!(combined.as_slice(), &[answer("2606:4700::1111", 443)]);

        let empty = combine_family_resolutions(
            FamilyResolution::no_data(),
            FamilyResolution::no_data(),
            443,
        )
        .expect("two legitimate NODATA results form a complete empty answer set");
        assert!(empty.is_empty());

        let ipv4_only = collect_family_resolution(
            FamilyResolution::from_addresses([ip("93.184.216.34"), ip("93.184.216.35")]),
            443,
        )
        .expect("complete A answer set is retained independently of AAAA");
        assert_eq!(
            ipv4_only.as_slice(),
            &[answer("93.184.216.34", 443), answer("93.184.216.35", 443)]
        );
        assert!(matches!(
            collect_family_resolution(FamilyResolution::failure(), 443),
            Err(DestinationSendError::ResolutionFailed)
        ));
    }

    #[test]
    fn ipv4_only_rejects_resolver_injected_ipv6_answers() {
        let policy = DataDestinationPolicy::new_with_dns_family(
            "data",
            "https://registry.example.test/",
            DestinationProfile::ProductionHttps,
            &[],
            DestinationDnsFamily::Ipv4Only,
        )
        .expect("IPv4-only domain destination validates");

        for raw in ["2606:4700::1111", "::ffff:93.184.216.34"] {
            let answers = ResolvedAnswers::try_collect([answer(raw, 443)])
                .expect("single resolver answer is bounded");
            let error = match policy.classify_answers(answers) {
                Ok(_) => panic!("IPv4-only policy accepted an IPv6 answer"),
                Err(error) => error,
            };
            assert_eq!(error, DestinationSendError::ResolverAddressFamilyMismatch);
            assert!(!error.to_string().contains(raw));
        }
    }

    #[test]
    fn fixed_origin_dns_name_is_always_absolute() {
        for host in ["registry", "registry.example", "registry.example."] {
            let name = absolute_dns_name(host).expect("valid fixed host");
            assert!(name.is_fqdn(), "{host} must bypass search-domain expansion");
            assert!(name.to_ascii().ends_with('.'));
        }
    }

    #[test]
    fn only_dns_noerror_nodata_is_treated_as_an_empty_family() {
        use hickory_resolver::net::NoRecords;
        use hickory_resolver::proto::op::Query;
        use hickory_resolver::proto::rr::RecordType;

        let error = |response_code| {
            let query = Query::query(
                Name::from_ascii("registry.example.test.").expect("test DNS name"),
                RecordType::A,
            );
            NetError::from(NoRecords::new(query, response_code))
        };

        assert_eq!(
            classify_hickory_family_error(&error(ResponseCode::NoError)).kind,
            FamilyResolutionKind::NoData
        );
        for uncertain in [ResponseCode::NXDomain, ResponseCode::ServFail] {
            assert_eq!(
                classify_hickory_family_error(&error(uncertain)).kind,
                FamilyResolutionKind::Failure
            );
        }
    }

    #[test]
    fn request_shape_is_bounded_and_rejects_authority_or_header_smuggling() {
        DataDestinationRequest::new(
            DestinationMethod::Get,
            "/records?id=42",
            vec![(http::header::ACCEPT, b"application/json".to_vec())],
            None,
            None,
        )
        .expect("bounded GET validates");
        DataDestinationRequest::new(
            DestinationMethod::ReviewedReadOnlyPost,
            "/search",
            vec![(http::header::CONTENT_TYPE, b"application/json".to_vec())],
            None,
            Some(br#"{"id":"42"}"#.to_vec()),
        )
        .expect("reviewed read-only POST body validates");

        for target in [
            "https://evil.test/",
            "//evil.test/path",
            "/a/../admin",
            "/a/%2e%2e/admin",
            "/a\\admin",
            "/record#fragment",
        ] {
            assert!(DataDestinationRequest::new(
                DestinationMethod::Get,
                target,
                vec![],
                None,
                None,
            )
            .is_err());
        }

        for name in [
            ACCEPT_ENCODING,
            AUTHORIZATION,
            HOST,
            CONNECTION,
            CONTENT_LENGTH,
            COOKIE,
            FORWARDED,
            PROXY_AUTHORIZATION,
            TRANSFER_ENCODING,
            HeaderName::from_static("x-forwarded-host"),
            HeaderName::from_static("x-real-ip"),
        ] {
            assert_eq!(
                DataDestinationRequest::new(
                    DestinationMethod::Get,
                    "/records",
                    vec![(name, b"smuggled".to_vec())],
                    None,
                    None,
                )
                .unwrap_err(),
                DestinationRequestError::ForbiddenHeader
            );
        }
        assert_eq!(
            DataDestinationRequest::new(
                DestinationMethod::Get,
                "/records",
                vec![],
                None,
                Some(b"body".to_vec()),
            )
            .unwrap_err(),
            DestinationRequestError::GetBodyDenied
        );
    }

    #[test]
    fn compiled_request_template_renders_only_its_exact_bounded_shape() {
        let template = DataDestinationRequestTemplate::new(
            DestinationMethod::Get,
            "/records",
            &[("id", 3)],
            &[("accept", 32)],
            DestinationAuthorizationTemplate::Bearer {
                max_value_bytes: 32,
            },
            DestinationBodyTemplate::Forbidden,
            128,
        )
        .expect("reviewed template validates");
        template
            .render(
                &["42"],
                &[b"application/json"],
                Some(
                    DestinationAuthorizationValue::bearer(b"bounded".to_vec())
                        .expect("typed provider value"),
                ),
                None,
            )
            .expect("exact template values render");
        assert_eq!(
            template
                .render(
                    &["1234"],
                    &[b"application/json"],
                    Some(
                        DestinationAuthorizationValue::bearer(b"bounded".to_vec())
                            .expect("typed provider value"),
                    ),
                    None,
                )
                .unwrap_err(),
            DestinationRequestError::TemplateBoundsExceeded
        );
        assert_eq!(
            template
                .render(&[], &[b"application/json"], None, None)
                .unwrap_err(),
            DestinationRequestError::TemplateValueCountMismatch
        );
        assert_eq!(
            DataDestinationRequestTemplate::new(
                DestinationMethod::Get,
                "/records",
                &[],
                &[("x-forwarded-host", 8)],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Forbidden,
                128,
            )
            .unwrap_err(),
            DestinationRequestError::ForbiddenHeader
        );
        assert_eq!(
            template
                .render(&["42"], &[b"application/json"], None, None)
                .unwrap_err(),
            DestinationRequestError::AuthorizationShapeMismatch
        );
        let no_auth = DataDestinationRequestTemplate::new(
            DestinationMethod::Get,
            "/records",
            &[],
            &[],
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Forbidden,
            32,
        )
        .expect("no-auth template");
        assert_eq!(
            no_auth
                .render(
                    &[],
                    &[],
                    Some(
                        DestinationAuthorizationValue::bearer(b"unexpected".to_vec())
                            .expect("typed provider value"),
                    ),
                    None,
                )
                .unwrap_err(),
            DestinationRequestError::AuthorizationShapeMismatch
        );
        let post = DataDestinationRequestTemplate::new(
            DestinationMethod::ReviewedReadOnlyPost,
            "/search",
            &[],
            &[],
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Required { max_bytes: 16 },
            64,
        )
        .expect("required-body template");
        for body in [None, Some(Vec::new())] {
            assert_eq!(
                post.render(&[], &[], None, body).unwrap_err(),
                DestinationRequestError::BodyPresenceMismatch
            );
        }
        post.render(&[], &[], None, Some(b"{}".to_vec()))
            .expect("nonempty bounded POST body");
        let encoded = DataDestinationRequestTemplate::new(
            DestinationMethod::Get,
            "/records/v1:exact",
            &[("selector:subject", 1)],
            &[],
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Forbidden,
            128,
        )
        .expect("structural ASCII path and colon query name");
        let request = encoded
            .render(&["x"], &[], None, None)
            .expect("encoded query renders");
        assert_eq!(
            request.target.as_slice(),
            b"/records/v1:exact?selector%3Asubject=x"
        );
        let query = (0..=MAX_DESTINATION_REQUEST_QUERY_COMPONENTS)
            .map(|index| format!("q{index}"))
            .collect::<Vec<_>>();
        let query = query
            .iter()
            .map(|name| (name.as_str(), 1_usize))
            .collect::<Vec<_>>();
        assert_eq!(
            DataDestinationRequestTemplate::new(
                DestinationMethod::Get,
                "/records",
                &query,
                &[],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Forbidden,
                512,
            )
            .unwrap_err(),
            DestinationRequestError::TooManyQueryComponents
        );
        assert!(!format!("{template:?}").contains("records"));
    }

    #[test]
    fn declared_scheme_freezes_token_bytes_and_refuses_everything_else() {
        let scheme =
            DestinationAuthorizationScheme::new("ApiToken").expect("a plain token scheme freezes");
        assert_eq!(scheme.as_str(), "ApiToken");
        assert!(DestinationAuthorizationScheme::new("").is_err());
        assert!(DestinationAuthorizationScheme::new("has space").is_err());
        assert!(DestinationAuthorizationScheme::new("Auth= XS").is_err());
        assert!(DestinationAuthorizationScheme::new("scheme\n").is_err());
        assert!(DestinationAuthorizationScheme::new(&"a".repeat(33)).is_err());
        let longest = DestinationAuthorizationScheme::new(&"a".repeat(32))
            .expect("the 32-byte ceiling is admissible");
        assert_eq!(longest.as_str(), "a".repeat(32));
    }

    #[test]
    fn declared_scheme_value_builds_the_wire_form_and_stays_redacted() {
        let scheme =
            DestinationAuthorizationScheme::new("ApiToken").expect("declared scheme freezes");
        let value = DestinationAuthorizationValue::scheme(scheme, b"secret-payload".to_vec())
            .expect("a payload under the ceiling renders");
        assert_eq!(value.value.as_slice(), b"ApiToken secret-payload");
        assert_eq!(
            format!("{value:?}"),
            "DestinationAuthorizationValue([REDACTED])"
        );
        assert!(DestinationAuthorizationValue::scheme(scheme, Vec::new()).is_err());
        assert!(DestinationAuthorizationValue::scheme(
            scheme,
            vec![b'a'; MAX_DESTINATION_HEADER_VALUE_BYTES]
        )
        .is_err());
        let zeroized = DestinationAuthorizationValue::scheme_zeroizing(
            scheme,
            Zeroizing::new(b"secret-payload".to_vec()),
        )
        .expect("the zeroizing constructor renders the same wire form");
        assert_eq!(zeroized.value.as_slice(), b"ApiToken secret-payload");
    }

    #[test]
    fn declared_scheme_template_accepts_only_its_own_scheme() {
        let scheme =
            DestinationAuthorizationScheme::new("ApiToken").expect("declared scheme freezes");
        let script = DataDestinationRequestTemplate::new_script_send(
            SideEffectingSendMethod::Get(
                QueryStringContentAcknowledgement::acknowledge_content_in_access_logs(),
            ),
            "/records/**",
            &[],
            DestinationAuthorizationTemplate::Scheme {
                scheme,
                max_value_bytes: 64,
            },
            None,
            None,
            128,
        )
        .expect("a declared-scheme script template validates");
        script
            .render_script(
                "/records/42",
                &[],
                Some(
                    DestinationAuthorizationValue::scheme(scheme, b"payload".to_vec())
                        .expect("typed provider value"),
                ),
                None,
                None,
                None,
            )
            .expect("the declared scheme renders on the script path");
        assert_eq!(
            script
                .render_script(
                    "/records/42",
                    &[],
                    Some(
                        DestinationAuthorizationValue::bearer(b"payload".to_vec())
                            .expect("typed provider value"),
                    ),
                    None,
                    None,
                    None,
                )
                .unwrap_err(),
            DestinationRequestError::InvalidAuthorization
        );
        let other = DestinationAuthorizationScheme::new("Token").expect("the other scheme freezes");
        assert_eq!(
            script
                .render_script(
                    "/records/42",
                    &[],
                    Some(
                        DestinationAuthorizationValue::scheme(other, b"payload".to_vec())
                            .expect("typed provider value"),
                    ),
                    None,
                    None,
                    None,
                )
                .unwrap_err(),
            DestinationRequestError::InvalidAuthorization
        );
        // An over-tight bound refuses the value at the render, where the
        // script path applies the template's bound.
        let tight = DataDestinationRequestTemplate::new_script_send(
            SideEffectingSendMethod::Get(
                QueryStringContentAcknowledgement::acknowledge_content_in_access_logs(),
            ),
            "/records/**",
            &[],
            DestinationAuthorizationTemplate::Scheme {
                scheme,
                max_value_bytes: 9,
            },
            None,
            None,
            128,
        )
        .expect("an over-tight bound still compiles");
        assert_eq!(
            tight
                .render_script(
                    "/records/42",
                    &[],
                    Some(
                        DestinationAuthorizationValue::scheme(scheme, b"payload".to_vec())
                            .expect("typed provider value"),
                    ),
                    None,
                    None,
                    None,
                )
                .unwrap_err(),
            DestinationRequestError::InvalidAuthorization
        );
        // The typed render path answers the same rule.
        let typed = DataDestinationRequestTemplate::new(
            DestinationMethod::Get,
            "/records",
            &[],
            &[],
            DestinationAuthorizationTemplate::Scheme {
                scheme,
                max_value_bytes: 64,
            },
            DestinationBodyTemplate::Forbidden,
            128,
        )
        .expect("a declared-scheme typed template validates");
        typed
            .render(
                &[],
                &[],
                Some(
                    DestinationAuthorizationValue::scheme(scheme, b"payload".to_vec())
                        .expect("typed provider value"),
                ),
                None,
            )
            .expect("the declared scheme renders on the typed path");
        assert_eq!(
            typed
                .render(
                    &[],
                    &[],
                    Some(
                        DestinationAuthorizationValue::bearer(b"payload".to_vec())
                            .expect("typed provider value"),
                    ),
                    None,
                )
                .unwrap_err(),
            DestinationRequestError::AuthorizationShapeMismatch
        );
        assert_eq!(
            DataDestinationRequestTemplate::new(
                DestinationMethod::Get,
                "/records",
                &[],
                &[],
                DestinationAuthorizationTemplate::Scheme {
                    scheme,
                    max_value_bytes: 9,
                },
                DestinationBodyTemplate::Forbidden,
                128,
            )
            .unwrap_err(),
            DestinationRequestError::InvalidAuthorization
        );
    }

    #[test]
    fn bounded_body_exposes_only_its_length() {
        let empty = BoundedDestinationBody::<DataDestination> {
            bytes: Zeroizing::new(Vec::new()),
            slot: PhantomData,
        };
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        let filled = BoundedDestinationBody::<DataDestination> {
            bytes: Zeroizing::new(b"{}".to_vec()),
            slot: PhantomData,
        };
        assert!(!filled.is_empty());
        assert_eq!(filled.len(), 2);
    }

    #[test]
    fn fixed_paths_are_literal_structural_ascii_without_aliases() {
        for valid in [
            "/",
            "/registry/sync/search",
            "/api/tracker/trackedEntities/",
            "/api/v2/spp/Individual/",
            "/records/v1:exact",
        ] {
            assert_eq!(
                validate_fixed_destination_path(valid),
                Ok(()),
                "expected fixed path to remain valid: {valid:?}"
            );
        }

        for invalid in [
            "/a//b",
            "/a///b",
            "/a/./b",
            "/a/../b",
            "/a/%01/b",
            "/a/%1F/b",
            "/a/%7F/b",
            "/a/%25/b",
            "/a/%252Fadmin",
            "/a/%252E%252E/admin",
            "/a/%2F/b",
            "/a/%5C/b",
            "/a/%3F/b",
            "/a/%23/b",
            "/a/%3A/b",
            "/a/%C2%85/b",
            "/a/%E2%80%AE/b",
            "/a/%C0%AF/b",
            "/a/%ED%A0%80/b",
            "/a/%FF/b",
            "/base/id;x",
            "/base/..;x/admin",
            "/a/é/b",
            "/a\u{7f}b",
        ] {
            assert!(
                validate_fixed_destination_path(invalid).is_err(),
                "expected fixed path alias to fail: {invalid:?}"
            );
        }
    }

    #[test]
    fn authored_http_fixed_paths_follow_the_literal_grammar() {
        for (written, expected) in [
            ("https://receiver.example", "/"),
            ("https://receiver.example/", "/"),
            ("HTTPS://receiver.example:9443/a/b/", "/a/b/"),
            ("http://[::1]:9000/v1/.well-known", "/v1/.well-known"),
        ] {
            let parsed = url::Url::parse(written).unwrap();
            assert_eq!(authored_http_fixed_path(written, &parsed), Ok(expected));
        }
        for written in [
            "https://receiver.example/a/./b",
            "https://receiver.example/a/%2e/b",
            "https://receiver.example/a//b",
            "https://receiver.example/a;b",
            "https://receiver.example/a/%41",
        ] {
            let parsed = url::Url::parse(written).unwrap();
            assert!(
                authored_http_fixed_path(written, &parsed).is_err(),
                "{written}"
            );
        }
    }

    #[test]
    fn generated_target_percent_encoding_is_single_pass_utf8_and_canonical() {
        for valid in [
            "/base/value%23part%7Ctail",
            "/base/value%20with%20space",
            "/base/%E2%9C%93",
            "/base/Jos%C3%A9",
        ] {
            assert_eq!(
                validate_destination_target(valid),
                Ok(()),
                "expected generated target to remain valid: {valid:?}"
            );
        }

        for invalid in [
            "/base/%01",
            "/base/%09",
            "/base/%0B",
            "/base/%0C",
            "/base/%1F",
            "/base/%7F",
            "/base/%25",
            "/base/%252Fadmin",
            "/base/%252E%252E/admin",
            "/base/%2E",
            "/base/%2E%2E",
            "/base/%2F",
            "/base/%5C",
            "/base/%3F",
            "/base/%3A",
            "/base/id%3Bx",
            "/base/id;x",
            "/base/..;x/admin",
            "/base/%7c",
            "/base/%C2%85",
            "/base/%E2%80%AE",
            "/base/%C0%AF",
            "/base/%ED%A0%80",
            "/base/%FF",
        ] {
            assert!(
                validate_destination_target(invalid).is_err(),
                "expected generated target alias to fail: {invalid:?}"
            );
        }
    }

    #[test]
    fn credential_request_template_has_one_closed_slot_and_header_shape() {
        let template = CredentialDestinationRequestTemplate::oauth2_client_credentials(
            "/oauth/token",
            OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody,
            1_024,
            2_048,
        )
        .expect("closed OAuth template");
        template
            .render(
                &[],
                &[],
                None,
                Some(br#"{"grant_type":"client_credentials"}"#.to_vec()),
            )
            .expect("exact credential request");

        assert_eq!(
            DataDestinationRequestTemplate::new(
                DestinationMethod::OAuth2ClientCredentialsPost,
                "/oauth/token",
                &[],
                &[],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Required { max_bytes: 1_024 },
                2_048,
            )
            .unwrap_err(),
            DestinationRequestError::MethodSlotMismatch
        );
        assert_eq!(
            CredentialDestinationRequestTemplate::new(
                DestinationMethod::Get,
                "/oauth/token",
                &[],
                &[],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Forbidden,
                2_048,
            )
            .unwrap_err(),
            DestinationRequestError::MethodSlotMismatch
        );
        assert_eq!(
            CredentialDestinationRequestTemplate::new_with_exact_headers(
                DestinationMethod::OAuth2ClientCredentialsPost,
                "/oauth/token",
                &[],
                &[
                    ("accept", b"application/json"),
                    ("content-type", b"application/json"),
                ],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Required { max_bytes: 1_024 },
                2_048,
            )
            .unwrap_err(),
            DestinationRequestError::MethodSlotMismatch
        );
        assert_eq!(
            template
                .render(&[], &[b"text/plain"], None, Some(b"{}".to_vec()))
                .unwrap_err(),
            DestinationRequestError::TemplateValueCountMismatch
        );
    }

    #[test]
    fn script_transport_enforces_path_header_query_and_api_key_authority() {
        let template = DataDestinationRequestTemplate::new_script_send(
            SideEffectingSendMethod::Get(
                QueryStringContentAcknowledgement::acknowledge_content_in_access_logs(),
            ),
            "/api/*/records/**",
            &["x-country-variant"],
            DestinationAuthorizationTemplate::Forbidden,
            None,
            Some(("api_key", 64)),
            16 * 1024,
        )
        .expect("script authority compiles");
        let request = template
            .render_script(
                "/api/v1/records/one/two?tag=a&tag=b",
                &[("x-country-variant", b"north")],
                None,
                Some(Zeroizing::new(b"secret-key".to_vec())),
                None,
                None,
            )
            .expect("admitted script request");
        assert_eq!(
            request.target.as_slice(),
            b"/api/v1/records/one/two?tag=a&tag=b&api_key=secret-key"
        );
        assert_eq!(request.headers.len(), 1);
        assert_eq!(request.headers[0].name.as_str(), "x-country-variant");

        for denied in [
            "/api/v1/other",
            "/api/v1/records/%2E%2E/private",
            "/api/v1/records/one?api_key=caller-controlled",
        ] {
            assert!(template
                .render_script(
                    denied,
                    &[("x-country-variant", b"north")],
                    None,
                    Some(Zeroizing::new(b"secret-key".to_vec())),
                    None,
                    None,
                )
                .is_err());
        }
        assert!(template
            .validate_script_request_shape("/api/v1/records", &["authorization"], None,)
            .is_err());
    }

    #[test]
    fn sensitive_body_adapter_retains_the_zeroizing_owner_without_a_plain_vec_copy() {
        let body = sensitive_reqwest_body(Zeroizing::new(b"client-secret-body".to_vec()));
        assert_eq!(body.as_bytes(), Some(b"client-secret-body".as_slice()));

        let owner = SensitiveRequestBodyOwner(Zeroizing::new(b"never-in-debug".to_vec()));
        let debug = format!("{owner:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("never-in-debug"));

        let source = include_str!("destination.rs");
        let send_body_path = source
            .split_once("if let Some(body) = body {")
            .and_then(|(_, suffix)| suffix.split_once("let response = timeout_at"))
            .map(|(path, _)| path)
            .expect("bounded send body path remains inspectable");
        assert!(send_body_path.contains("sensitive_reqwest_body(body)"));
        assert!(!send_body_path.contains(".to_vec()"));
        assert!(!send_body_path.contains("Vec::from"));

        let adapter = source
            .split_once("fn sensitive_reqwest_body")
            .and_then(|(_, suffix)| suffix.split_once("/// Value-free fixed-destination"))
            .map(|(path, _)| path)
            .expect("sensitive adapter remains inspectable");
        assert!(adapter.contains("Bytes::from_owner(SensitiveRequestBodyOwner(body))"));
        assert!(!adapter.contains(".to_vec()"));
        assert!(!adapter.contains("Vec::from"));
    }

    #[test]
    fn request_and_policy_debug_are_redacted() {
        let policy = production(&["10.0.0.0/8"]);
        let authorization = DestinationAuthorization::new(b"Bearer top-secret-token".to_vec())
            .expect("authorization validates");
        let request = DataDestinationRequest::new(
            DestinationMethod::Get,
            "/secret-path?citizen=123",
            vec![(
                HeaderName::from_static("x-private-value"),
                b"private-header".to_vec(),
            )],
            Some(authorization),
            None,
        )
        .expect("request validates");

        let policy_debug = format!("{policy:?}");
        let request_debug = format!("{request:?}");
        for secret in [
            "registry.example.test",
            "registry-data",
            "10.0.0.0",
            "secret-path",
            "citizen",
            "private-header",
            "top-secret-token",
        ] {
            assert!(!policy_debug.contains(secret));
            assert!(!request_debug.contains(secret));
        }
    }

    #[tokio::test]
    async fn signed_response_posture_is_checked_before_status_and_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut open_bodies = Vec::new();
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0; 1024];
                    let read = stream.read(&mut chunk).await.unwrap();
                    assert_ne!(read, 0);
                    request.extend_from_slice(&chunk[..read]);
                    assert!(request.len() <= 8192);
                    if request.ends_with(b"\r\n\r\n{}") {
                        break;
                    }
                }
                let status = if request.starts_with(b"POST /hooks/failure ") {
                    "400 Bad Request"
                } else {
                    "202 Accepted"
                };
                let mark = if request.starts_with(b"POST /hooks/unmarked ") {
                    ""
                } else {
                    "Registry-Posture: production, development\r\n"
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nRegistry-Posture: Development, staging\r\n{mark}Content-Length: 1\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                open_bodies.push(stream);
            }
            // Keep all six response bodies unfinished until the caller has
            // classified the response headers without reading them.
            std::future::pending::<()>().await;
            drop(open_bodies);
        });

        for peer_policy in [
            crate::PeerPolicy::RefuseDevelopmentPeer,
            crate::PeerPolicy::AcceptDevelopmentPeer,
        ] {
            let policy = EventDestinationPolicy::new(
                "receiver",
                &origin,
                DestinationProfile::LoopbackHttp,
                &[],
            )
            .unwrap();
            // Exercise the default for production and the explicit development override.
            let policy = if peer_policy == crate::PeerPolicy::AcceptDevelopmentPeer {
                policy.with_peer_policy(peer_policy)
            } else {
                policy
            };
            for (answer, status) in [
                ("unmarked", StatusCode::ACCEPTED),
                ("success", StatusCode::ACCEPTED),
                ("failure", StatusCode::BAD_REQUEST),
            ] {
                let request = EventDestinationRequestTemplate::signed_event_delivery(
                    &format!("/hooks/{answer}"),
                    256,
                    MAX_TEST_EVENT_REQUEST_BYTES,
                )
                .unwrap()
                .render_signed_event(signed_event_headers(), b"{}".to_vec())
                .unwrap();
                let response = policy.send(request, Duration::from_secs(2)).await;
                if answer != "unmarked" && peer_policy == crate::PeerPolicy::RefuseDevelopmentPeer {
                    let error = response.expect_err("the marked response is refused");
                    assert_eq!(error, DestinationSendError::DevelopmentPeer);
                    assert_eq!(
                        error.delivery_certainty(),
                        DestinationDeliveryCertainty::MaybeSent
                    );
                } else {
                    assert_eq!(response.unwrap().status(), status);
                }
            }
        }
        server.abort();
    }

    #[test]
    fn parsed_response_headers_are_bounded_before_response_exposure() {
        let mut too_many = HeaderMap::new();
        too_many.insert(
            registry_platform_posture::POSTURE_HEADER,
            HeaderValue::from_static("development"),
        );
        for index in 0..crate::MAXIMUM_RESPONSE_HEADER_FIELDS {
            let name = HeaderName::from_bytes(format!("x-upstream-{index}").as_bytes())
                .expect("test header name");
            too_many.insert(name, HeaderValue::from_static("value"));
        }
        assert_eq!(
            validate_response_headers(&too_many, crate::PeerPolicy::RefuseDevelopmentPeer),
            Err(DestinationSendError::TooManyResponseHeaders)
        );

        let mut too_large = HeaderMap::new();
        too_large.insert(
            registry_platform_posture::POSTURE_HEADER,
            HeaderValue::from_static("development"),
        );
        too_large.insert(
            HeaderName::from_static("x-upstream-large"),
            HeaderValue::from_bytes(&vec![b'a'; crate::MAXIMUM_RESPONSE_HEADER_BYTES])
                .expect("large test header value"),
        );
        assert_eq!(
            validate_response_headers(&too_large, crate::PeerPolicy::RefuseDevelopmentPeer),
            Err(DestinationSendError::ResponseHeaderBytesExceeded)
        );
    }

    struct FakeResolver {
        answers: Vec<SocketAddr>,
        calls: AtomicUsize,
    }

    impl Resolver for FakeResolver {
        async fn resolve(
            &self,
            _host: &str,
            _port: u16,
            _dns_family: DestinationDnsFamily,
        ) -> Result<ResolvedAnswers, DestinationSendError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            ResolvedAnswers::try_collect(self.answers.iter().copied())
        }
    }

    struct UnavailableIpv6Resolver {
        ipv4_answers: Vec<SocketAddr>,
        ipv4_only_calls: AtomicUsize,
        dual_stack_calls: AtomicUsize,
    }

    impl Resolver for UnavailableIpv6Resolver {
        async fn resolve(
            &self,
            _host: &str,
            _port: u16,
            dns_family: DestinationDnsFamily,
        ) -> Result<ResolvedAnswers, DestinationSendError> {
            match dns_family {
                DestinationDnsFamily::DualStackStrict => {
                    self.dual_stack_calls.fetch_add(1, Ordering::SeqCst);
                    Err(DestinationSendError::ResolutionFailed)
                }
                DestinationDnsFamily::Ipv4Only => {
                    self.ipv4_only_calls.fetch_add(1, Ordering::SeqCst);
                    ResolvedAnswers::try_collect(self.ipv4_answers.iter().copied())
                }
            }
        }
    }

    #[tokio::test]
    async fn ipv4_only_selects_a_only_resolution_and_reresolves_every_send() {
        let hits = Arc::new(AtomicUsize::new(0));
        let route_hits = Arc::clone(&hits);
        let app = Router::new().route(
            "/record",
            get(move || {
                let route_hits = Arc::clone(&route_hits);
                async move {
                    route_hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "ipv4-only")
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind IPv4-only test server");
        let address = listener.local_addr().expect("IPv4-only test address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve IPv4-only test app");
        });

        let resolver = UnavailableIpv6Resolver {
            ipv4_answers: vec![address],
            ipv4_only_calls: AtomicUsize::new(0),
            dual_stack_calls: AtomicUsize::new(0),
        };
        let origin = format!("http://localhost:{}/", address.port());
        let strict = DataDestinationPolicy::new(
            "strict-data",
            &origin,
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("legacy constructor remains valid");
        assert_eq!(strict.dns_family(), DestinationDnsFamily::DualStackStrict);
        let strict_request =
            DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                .expect("strict request validates");
        let strict_result = strict
            .send_with_resolver(
                strict_request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::System,
            )
            .await;
        assert!(matches!(
            strict_result,
            Err(DestinationSendError::ResolutionFailed)
        ));

        let ipv4_only = DataDestinationPolicy::new_with_dns_family(
            "ipv4-data",
            &origin,
            DestinationProfile::LoopbackHttp,
            &[],
            DestinationDnsFamily::Ipv4Only,
        )
        .expect("IPv4-only policy validates");
        for _ in 0..2 {
            let request =
                DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                    .expect("IPv4-only request validates");
            let response = ipv4_only
                .send_with_resolver(
                    request,
                    Duration::from_secs(2),
                    &resolver,
                    TransportTrust::System,
                )
                .await
                .expect("A-only send succeeds despite unavailable AAAA path");
            assert_eq!(response.status(), StatusCode::OK);
        }

        assert_eq!(resolver.dual_stack_calls.load(Ordering::SeqCst), 1);
        assert_eq!(resolver.ipv4_only_calls.load(Ordering::SeqCst), 2);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn exact_deadline_send_uses_injected_resolution_and_preserves_deadline_and_host() {
        let hits = Arc::new(AtomicUsize::new(0));
        let route_hits = Arc::clone(&hits);
        let app = Router::new().route(
            "/record",
            get(move |headers: HeaderMap| {
                let route_hits = Arc::clone(&route_hits);
                async move {
                    route_hits.fetch_add(1, Ordering::SeqCst);
                    let host_ok = headers
                        .get(HOST)
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|host| host.starts_with("localhost:"));
                    let auth_ok = headers
                        .get(AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        == Some("Bearer source-secret");
                    if host_ok && auth_ok {
                        (StatusCode::OK, "one-shot")
                    } else {
                        (StatusCode::BAD_REQUEST, "binding-failed")
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let address = listener.local_addr().expect("test address");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });

        let policy = DataDestinationPolicy::new(
            "dev-data",
            &format!("http://localhost:{}/", address.port()),
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("development policy validates");
        let authorization = DestinationAuthorization::new(b"Bearer source-secret".to_vec())
            .expect("authorization validates");
        let request = DataDestinationRequest::new(
            DestinationMethod::Get,
            "/record",
            vec![],
            Some(authorization),
            None,
        )
        .expect("request validates");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };

        let exact_deadline = Instant::now() + Duration::from_secs(2);
        let response = policy
            .send_with_deadline_bounded(
                request,
                exact_deadline,
                MAX_DESTINATION_OPERATION_TIMEOUT,
                &resolver,
                TransportTrust::System,
            )
            .await
            .expect("one-shot send succeeds");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.deadline, exact_deadline);
        let body = response.read_bounded(32).await.expect("bounded body reads");
        assert_eq!(body.as_bytes(), b"one-shot");
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn credential_send_delivers_the_exact_owned_sensitive_body() {
        let captured = Arc::new(Mutex::new(None));
        let route_captured = Arc::clone(&captured);
        let app = Router::new().route(
            "/oauth/token",
            post(move |headers: HeaderMap, body: Bytes| {
                let route_captured = Arc::clone(&route_captured);
                async move {
                    let exact_headers = headers.get("accept").and_then(|value| value.to_str().ok())
                        == Some("application/json")
                        && headers
                            .get("content-type")
                            .and_then(|value| value.to_str().ok())
                            == Some("application/json");
                    *route_captured.lock().expect("capture lock") = Some(body.to_vec());
                    if exact_headers {
                        (StatusCode::OK, "accepted")
                    } else {
                        (StatusCode::BAD_REQUEST, "wrong headers")
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind credential test server");
        let address = listener.local_addr().expect("credential test address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve credential test app");
        });

        let policy = CredentialDestinationPolicy::new(
            "dev-oauth",
            &format!("http://localhost:{}/", address.port()),
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("development credential policy validates");
        let template = CredentialDestinationRequestTemplate::oauth2_client_credentials(
            "/oauth/token",
            OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody,
            1_024,
            2_048,
        )
        .expect("closed credential template");
        let expected =
            br#"{"grant_type":"client_credentials","client_id":"doctor","client_secret":"secret"}"#;
        let request = template
            .render_zeroizing(&[], &[], None, Some(Zeroizing::new(expected.to_vec())))
            .expect("credential request renders");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };

        let response = policy
            .send_with_resolver(
                request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::System,
            )
            .await
            .expect("credential send succeeds");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            captured.lock().expect("capture lock").as_deref(),
            Some(expected.as_slice())
        );
    }

    #[tokio::test]
    async fn a_form_basic_credential_template_delivers_the_exact_header_and_body() {
        const BASIC_VALUE: &[u8] = b"dXNlcjpwYXNz";
        // The body carries the grant only: the client credential rides
        // the Basic value (RFC 6749 section 2.3.1). The platform does
        // not parse the body and enforces nothing about it; this is the
        // shape the adapter's auth layer renders.
        const FORM_BODY: &[u8] = b"grant_type=client_credentials";
        let captured_authorization = Arc::new(Mutex::new(None));
        let captured_body = Arc::new(Mutex::new(None));
        let route_authorization = Arc::clone(&captured_authorization);
        let route_body = Arc::clone(&captured_body);
        let app = Router::new().route(
            "/oauth/token",
            post(move |headers: HeaderMap, body: Bytes| {
                let route_authorization = Arc::clone(&route_authorization);
                let route_body = Arc::clone(&route_body);
                async move {
                    *route_authorization.lock().expect("capture lock") = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned);
                    *route_body.lock().expect("capture lock") = Some(body.to_vec());
                    (StatusCode::OK, "accepted")
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind form-basic test server");
        let address = listener.local_addr().expect("form-basic test address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve form-basic test app");
        });

        let policy = CredentialDestinationPolicy::new(
            "dev-oauth-basic",
            &format!("http://localhost:{}/", address.port()),
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("development credential policy validates");
        let template = CredentialDestinationRequestTemplate::oauth2_client_credentials_form_basic(
            "/oauth/token",
            128,
            1_024,
            2_048,
        )
        .expect("closed form-basic credential template");
        let request = template
            .render_zeroizing(
                &[],
                &[],
                Some(
                    DestinationAuthorizationValue::basic(BASIC_VALUE.to_vec())
                        .expect("a basic value validates"),
                ),
                Some(Zeroizing::new(FORM_BODY.to_vec())),
            )
            .expect("form-basic credential request renders");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };

        let response = policy
            .send_with_resolver(
                request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::System,
            )
            .await
            .expect("form-basic credential send succeeds");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            captured_authorization
                .lock()
                .expect("capture lock")
                .as_deref(),
            Some("Basic dXNlcjpwYXNz"),
        );
        assert_eq!(
            captured_body.lock().expect("capture lock").as_deref(),
            Some(FORM_BODY)
        );
    }

    #[test]
    fn a_form_basic_slot_refuses_bearer_and_json_basic_at_compile() {
        let basic = DestinationAuthorizationTemplate::Basic {
            max_value_bytes: 128,
        };
        let bearer = DestinationAuthorizationTemplate::Bearer {
            max_value_bytes: 128,
        };
        let headers = [
            HeaderTemplateInput::Exact {
                name: "accept",
                value: b"application/json",
            },
            HeaderTemplateInput::Exact {
                name: "content-type",
                value: b"application/x-www-form-urlencoded",
            },
        ];
        // The reviewed shape is unchanged: no authorization on the slot.
        CredentialDestinationRequestTemplate::new_with_headers(
            RequestTemplateKind::OAuth2ClientCredentials(
                OAuth2ClientCredentialsBodyFormat::FormClientSecretBody,
            ),
            "/oauth/token",
            &[],
            &headers,
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Required { max_bytes: 1_024 },
            2_048,
        )
        .expect("the reviewed forbidden pairing stays admitted");
        // Basic rides the form format only.
        CredentialDestinationRequestTemplate::new_with_headers(
            RequestTemplateKind::OAuth2ClientCredentials(
                OAuth2ClientCredentialsBodyFormat::FormClientSecretBody,
            ),
            "/oauth/token",
            &[],
            &headers,
            basic,
            DestinationBodyTemplate::Required { max_bytes: 1_024 },
            2_048,
        )
        .expect("basic with the form format is the admitted pairing");
        // JSON carries no authorization.
        assert_eq!(
            CredentialDestinationRequestTemplate::new_with_headers(
                RequestTemplateKind::OAuth2ClientCredentials(
                    OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody,
                ),
                "/oauth/token",
                &[],
                &headers,
                basic,
                DestinationBodyTemplate::Required { max_bytes: 1_024 },
                2_048,
            )
            .expect_err("json with basic is refused at compile"),
            DestinationRequestError::MethodSlotMismatch,
        );
        // Bearer is refused on the slot outright, in either format.
        for format in [
            OAuth2ClientCredentialsBodyFormat::FormClientSecretBody,
            OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody,
        ] {
            assert_eq!(
                CredentialDestinationRequestTemplate::new_with_headers(
                    RequestTemplateKind::OAuth2ClientCredentials(format),
                    "/oauth/token",
                    &[],
                    &headers,
                    bearer,
                    DestinationBodyTemplate::Required { max_bytes: 1_024 },
                    2_048,
                )
                .expect_err("bearer is refused on the credential slot"),
                DestinationRequestError::MethodSlotMismatch,
            );
        }
    }

    #[test]
    fn a_form_basic_render_without_the_value_is_refused() {
        let template = CredentialDestinationRequestTemplate::oauth2_client_credentials_form_basic(
            "/oauth/token",
            128,
            1_024,
            2_048,
        )
        .expect("closed form-basic credential template");
        assert_eq!(
            template
                .render_zeroizing(
                    &[],
                    &[],
                    None,
                    Some(Zeroizing::new(b"grant_type=client_credentials".to_vec())),
                )
                .expect_err("a compiled basic slot demands its value"),
            DestinationRequestError::AuthorizationShapeMismatch,
        );
    }

    #[test]
    fn form_basic_diagnostics_carry_no_credential() {
        const BASIC_VALUE: &[u8] = b"dXNlcjpwYXNz";
        let template = CredentialDestinationRequestTemplate::oauth2_client_credentials_form_basic(
            "/oauth/token",
            128,
            1_024,
            2_048,
        )
        .expect("closed form-basic credential template");
        let request = template
            .render_zeroizing(
                &[],
                &[],
                Some(
                    DestinationAuthorizationValue::basic(BASIC_VALUE.to_vec())
                        .expect("a basic value validates"),
                ),
                Some(Zeroizing::new(b"grant_type=client_credentials".to_vec())),
            )
            .expect("form-basic credential request renders");
        let diagnostic = format!("{template:?} {request:?}");
        assert!(
            !diagnostic.contains(std::str::from_utf8(BASIC_VALUE).expect("ascii canary")),
            "the rendered basic value must not appear in diagnostics"
        );
        assert!(
            !diagnostic.contains("Basic dXNlcjpwYXNz"),
            "the rendered authorization value must not appear in diagnostics"
        );
    }

    #[test]
    fn the_signed_event_template_admits_exactly_its_five_headers() {
        let template = EventDestinationRequestTemplate::signed_event_delivery(
            "/hooks",
            256,
            MAX_TEST_EVENT_REQUEST_BYTES,
        )
        .unwrap();
        let request = template
            .render_signed_event(
                SignedEventHeaders {
                    id: b"event",
                    timestamp: b"123",
                    signature: b"v1,signature",
                },
                b"{}".to_vec(),
            )
            .unwrap();
        assert_eq!(request.method, DestinationMethod::EventPost);
        let headers: Vec<_> = request
            .headers
            .iter()
            .map(|header| (header.name.as_str(), header.value.as_slice()))
            .collect();
        assert_eq!(
            headers,
            [
                ("accept", b"application/json".as_slice()),
                ("content-type", b"application/json"),
                ("webhook-id", b"event"),
                ("webhook-timestamp", b"123"),
                ("webhook-signature", b"v1,signature"),
            ]
        );
        for (id, timestamp, signature) in [
            (vec![b'a'; 257], vec![b'1'; 20], vec![b'a'; 256]),
            (vec![b'a'; 256], vec![b'1'; 21], vec![b'a'; 256]),
            (vec![b'a'; 256], vec![b'1'; 20], vec![b'a'; 257]),
        ] {
            assert!(template
                .render_signed_event(
                    SignedEventHeaders {
                        id: &id,
                        timestamp: &timestamp,
                        signature: &signature
                    },
                    b"{}".to_vec(),
                )
                .is_err());
        }
    }

    #[test]
    fn the_signed_recipient_event_template_admits_exactly_its_six_headers() {
        assert!(
            EventDestinationRequestTemplate::signed_recipient_event_delivery(
                "/hooks//v1",
                256,
                MAX_TEST_EVENT_REQUEST_BYTES,
            )
            .is_err()
        );
        assert!(
            EventDestinationRequestTemplate::signed_recipient_event_delivery(
                "/hooks/review%2Dcompletions",
                256,
                MAX_TEST_EVENT_REQUEST_BYTES,
            )
            .is_err()
        );

        let template = EventDestinationRequestTemplate::signed_recipient_event_delivery(
            "/hooks/review-completions",
            256,
            MAX_TEST_EVENT_REQUEST_BYTES,
        )
        .unwrap();
        let selected = selection(
            "http://receiver:9000/hooks/review-completions",
            Some(crate::select::TransportClass::PrivateNetworkPlaintext),
            &["10.0.0.0/24"],
        );
        let policy = EventDestinationPolicy::from_selected("receiver", &selected).unwrap();
        assert_eq!(
            template.transport_requirement(),
            RequestTransportRequirement::ReviewedMetadata
        );
        assert_eq!(selected.validate_request_template(&template), Ok(()));
        assert_eq!(policy.validate_request_template(&template), Ok(()));
        let request = template
            .render_signed_recipient_event(
                SignedEventHeaders {
                    id: b"event",
                    timestamp: b"123",
                    signature: b"v1,signature",
                },
                b"coordinator-v1",
                b"{}".to_vec(),
            )
            .unwrap();
        assert_eq!(request.method, DestinationMethod::EventPost);
        assert_eq!(
            request.declared_transport,
            RequestTransportRequirement::ReviewedMetadata
        );
        assert!(request.authorization.is_none());
        let headers: Vec<_> = request
            .headers
            .iter()
            .map(|header| (header.name.as_str(), header.value.as_slice()))
            .collect();
        assert_eq!(
            headers,
            [
                ("accept", b"application/json".as_slice()),
                ("content-type", b"application/json"),
                ("webhook-id", b"event"),
                ("webhook-timestamp", b"123"),
                ("webhook-signature", b"v1,signature"),
                ("registry-recipient-binding", b"coordinator-v1"),
            ]
        );
        for (id, timestamp, signature, binding) in [
            (
                vec![b'a'; 129],
                vec![b'1'; 20],
                vec![b'a'; 256],
                vec![b'b'; 256],
            ),
            (
                vec![b'a'; 128],
                vec![b'1'; 21],
                vec![b'a'; 256],
                vec![b'b'; 256],
            ),
            (
                vec![b'a'; 128],
                vec![b'1'; 20],
                vec![b'a'; 257],
                vec![b'b'; 256],
            ),
            (
                vec![b'a'; 128],
                vec![b'1'; 20],
                vec![b'a'; 256],
                vec![b'b'; 257],
            ),
            (
                b"event\r\n".to_vec(),
                b"123".to_vec(),
                b"v1,sig".to_vec(),
                b"bind".to_vec(),
            ),
            (
                b"event".to_vec(),
                b"123".to_vec(),
                b"v1,sig".to_vec(),
                b"bind\r\n".to_vec(),
            ),
        ] {
            assert!(template
                .render_signed_recipient_event(
                    SignedEventHeaders {
                        id: &id,
                        timestamp: &timestamp,
                        signature: &signature,
                    },
                    &binding,
                    b"{}".to_vec(),
                )
                .is_err());
        }
        assert!(template
            .render_signed_recipient_event(
                SignedEventHeaders {
                    id: b"event",
                    timestamp: b"123",
                    signature: b"v1,signature",
                },
                b"coordinator-v1",
                b"{ \"nonCanonical\": true }".to_vec(),
            )
            .is_err());
    }

    #[test]
    fn event_post_is_confined_to_its_closed_slot_and_canonical_shape() {
        let canonical = br#"{"event":"widget.tombstoned","generation":42}"#;
        let template = EventDestinationRequestTemplate::signed_event_delivery(
            "/hooks/registry",
            256,
            MAX_TEST_EVENT_REQUEST_BYTES,
        )
        .expect("closed event template");
        let request = template
            .render_signed_event(signed_event_headers(), canonical.to_vec())
            .expect("canonical event renders");
        let diagnostic = format!("{template:?} {request:?} {:?}", signed_event_headers());
        for canary in [
            "hooks/registry",
            "018f1f47",
            "1788055385",
            "caller-owned-signature",
            "generation\":42",
        ] {
            assert!(!diagnostic.contains(canary));
        }

        assert_eq!(
            DataDestinationRequestTemplate::new(
                DestinationMethod::EventPost,
                "/hooks/registry",
                &[],
                &[],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Required { max_bytes: 256 },
                512,
            )
            .unwrap_err(),
            DestinationRequestError::MethodSlotMismatch
        );
        for method in [
            DestinationMethod::Get,
            DestinationMethod::ReviewedReadOnlyPost,
        ] {
            assert_eq!(
                EventDestinationRequestTemplate::new(
                    method,
                    "/hooks/registry",
                    &[],
                    &[],
                    DestinationAuthorizationTemplate::Forbidden,
                    if method == DestinationMethod::Get {
                        DestinationBodyTemplate::Forbidden
                    } else {
                        DestinationBodyTemplate::Required { max_bytes: 256 }
                    },
                    512,
                )
                .unwrap_err(),
                DestinationRequestError::MethodSlotMismatch
            );
        }
        assert_eq!(
            EventDestinationRequestTemplate::new(
                DestinationMethod::OAuth2ClientCredentialsPost,
                "/oauth/token",
                &[],
                &[],
                DestinationAuthorizationTemplate::Forbidden,
                DestinationBodyTemplate::Required { max_bytes: 256 },
                512,
            )
            .unwrap_err(),
            DestinationRequestError::MethodSlotMismatch
        );

        assert_eq!(
            template
                .render_signed_event(signed_event_headers(), br#"{ "generation": 42 }"#.to_vec())
                .unwrap_err(),
            DestinationRequestError::InvalidEventBody
        );
        let mut unsafe_headers = signed_event_headers();
        unsafe_headers.signature = b"v1,secret\r\nx-injected: yes";
        assert_eq!(
            template
                .render_signed_event(unsafe_headers, canonical.to_vec())
                .unwrap_err(),
            DestinationRequestError::InvalidHeaderValue
        );
        let oversized_id = vec![b's'; 257];
        let mut oversized_headers = signed_event_headers();
        oversized_headers.id = &oversized_id;
        assert_eq!(
            template
                .render_signed_event(oversized_headers, canonical.to_vec())
                .unwrap_err(),
            DestinationRequestError::TemplateBoundsExceeded
        );
        assert_eq!(
            template
                .render_signed_event(signed_event_headers(), vec![b'x'; 257])
                .unwrap_err(),
            DestinationRequestError::TemplateBoundsExceeded
        );

        let bad_name = EventDestinationRequestTemplate::new(
            DestinationMethod::Get,
            "/hooks/registry",
            &[],
            &[("bad header", 16)],
            DestinationAuthorizationTemplate::Forbidden,
            DestinationBodyTemplate::Forbidden,
            512,
        )
        .unwrap_err();
        assert_eq!(bad_name, DestinationRequestError::MethodSlotMismatch);

        let userinfo_canary = "event-userinfo-canary";
        let error = EventDestinationPolicy::new(
            "event-destination",
            &format!("https://{userinfo_canary}:password@example.test/"),
            DestinationProfile::ProductionHttps,
            &[],
        )
        .unwrap_err();
        assert_eq!(error, DestinationPolicyError::OriginUserInfoDenied);
        assert!(!format!("{error:?} {error}").contains(userinfo_canary));
    }

    #[tokio::test]
    async fn event_send_preserves_exact_origin_path_body_and_closed_headers() {
        let captured = Arc::new(Mutex::new(None));
        let route_captured = Arc::clone(&captured);
        let app = Router::new().route(
            "/hooks/registry",
            post(
                move |OriginalUri(uri): OriginalUri, headers: HeaderMap, body: Bytes| {
                    let route_captured = Arc::clone(&route_captured);
                    async move {
                        let names = [
                            "accept",
                            "content-type",
                            "webhook-id",
                            "webhook-timestamp",
                            "webhook-signature",
                        ];
                        let exact = uri
                            .path_and_query()
                            .is_some_and(|value| value.as_str() == "/hooks/registry")
                            && headers
                                .get(HOST)
                                .and_then(|value| value.to_str().ok())
                                .is_some_and(|host| host.starts_with("localhost:"))
                            && names.iter().all(|name| headers.contains_key(*name))
                            && headers.get("accept").and_then(|value| value.to_str().ok())
                                == Some("application/json")
                            && headers
                                .get("content-type")
                                .and_then(|value| value.to_str().ok())
                                == Some("application/json")
                            && headers
                                .get("webhook-id")
                                .and_then(|value| value.to_str().ok())
                                == Some("018f1f47-a922-7e31-8000-000000000001")
                            && headers
                                .get("webhook-timestamp")
                                .and_then(|value| value.to_str().ok())
                                == Some("1788055385")
                            && headers
                                .get("webhook-signature")
                                .and_then(|value| value.to_str().ok())
                                == Some("v1,caller-owned-signature")
                            && !headers.contains_key("ce-specversion")
                            && !headers.contains_key("idempotency-key")
                            && !headers.contains_key(AUTHORIZATION);
                        *route_captured.lock().expect("capture lock") =
                            Some((exact, body.to_vec()));
                        StatusCode::NO_CONTENT
                    }
                },
            ),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind event test server");
        let address = listener.local_addr().expect("event test address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve event test app");
        });

        let policy = EventDestinationPolicy::new(
            "dev-events",
            &format!("http://localhost:{}/", address.port()),
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("development event policy");
        let template = EventDestinationRequestTemplate::signed_event_delivery(
            "/hooks/registry",
            1_024,
            MAX_TEST_EVENT_REQUEST_BYTES,
        )
        .expect("closed event template");
        let expected = br#"{"event":"widget.tombstoned","generation":42}"#;
        let request = template
            .render_signed_event(signed_event_headers(), expected.to_vec())
            .expect("event request renders");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };
        let response = policy
            .send_with_resolver(
                request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::System,
            )
            .await
            .expect("event send succeeds");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            captured.lock().expect("capture lock").as_ref(),
            Some(&(true, expected.to_vec()))
        );
    }

    #[test]
    fn event_destination_rejects_metadata_private_and_substituted_dns_answers() {
        let policy = EventDestinationPolicy::new(
            "production-events",
            "https://events.example.test/",
            DestinationProfile::ProductionHttps,
            &[],
        )
        .expect("production event policy");

        for (answers, expected) in [
            (
                vec![answer("169.254.169.254", 443)],
                DestinationSendError::CloudMetadataDenied,
            ),
            (
                vec![answer("93.184.216.34", 443), answer("10.0.0.1", 443)],
                DestinationSendError::PrivateAddressNotAllowed,
            ),
            (
                vec![answer("93.184.216.34", 444)],
                DestinationSendError::ResolverPortMismatch,
            ),
        ] {
            let answers = ResolvedAnswers::try_collect(answers).expect("bounded DNS answers");
            assert!(matches!(
                policy.classify_answers(answers),
                Err(actual) if actual == expected
            ));
        }
    }

    #[tokio::test]
    async fn event_redirect_and_oversized_response_remain_bounded() {
        let redirected = Arc::new(AtomicUsize::new(0));
        let route_redirected = Arc::clone(&redirected);
        let app = Router::new()
            .route(
                "/hooks/redirect",
                post(|| async {
                    (
                        StatusCode::FOUND,
                        [(http::header::LOCATION, "/redirect-target")],
                    )
                }),
            )
            .route(
                "/redirect-target",
                post(move || {
                    let route_redirected = Arc::clone(&route_redirected);
                    async move {
                        route_redirected.fetch_add(1, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .route("/hooks/large", post(|| async { vec![b'x'; 65] }));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind event bounds server");
        let address = listener.local_addr().expect("event bounds address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve event bounds app");
        });
        let policy = EventDestinationPolicy::new(
            "dev-event-bounds",
            &format!("http://localhost:{}/", address.port()),
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("development event policy");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };
        let body = br#"{"event":"widget.tombstoned"}"#;

        let redirect_request = EventDestinationRequestTemplate::signed_event_delivery(
            "/hooks/redirect",
            256,
            MAX_TEST_EVENT_REQUEST_BYTES,
        )
        .expect("redirect event template")
        .render_signed_event(signed_event_headers(), body.to_vec())
        .expect("redirect event request");
        let redirect_response = policy
            .send_with_resolver(
                redirect_request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::System,
            )
            .await
            .expect("redirect response is returned without following");
        assert_eq!(redirect_response.status(), StatusCode::FOUND);
        assert_eq!(redirected.load(Ordering::SeqCst), 0);

        let large_request = EventDestinationRequestTemplate::signed_event_delivery(
            "/hooks/large",
            256,
            MAX_TEST_EVENT_REQUEST_BYTES,
        )
        .expect("large-response event template")
        .render_signed_event(signed_event_headers(), body.to_vec())
        .expect("large-response event request");
        let large_response = policy
            .send_with_resolver(
                large_request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::System,
            )
            .await
            .expect("large response headers accepted");
        assert_eq!(
            large_response.read_bounded(64).await.unwrap_err(),
            DestinationResponseError::BodyTooLarge
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
    }

    /// The credential slot's body moves out whole, in its zeroizing
    /// buffer: the consuming runtime's token decode takes the bytes
    /// without a copy, and the data slot has no such mover.
    #[test]
    fn the_credential_body_moves_out_whole_in_its_zeroizing_buffer() {
        let body = BoundedDestinationBody::<CredentialDestination> {
            bytes: Zeroizing::new(b"the-token-answer".to_vec()),
            slot: PhantomData,
        };
        let bytes = body.into_credential_bytes();
        assert_eq!(bytes.as_slice(), b"the-token-answer");
    }

    #[tokio::test]
    async fn pinned_domain_preserves_tls_san_identity() {
        let (address, root, _, server) = spawn_tls_server("registry.test").await;
        let policy = DataDestinationPolicy::new(
            "tls-data",
            &format!("https://registry.test:{}/", address.port()),
            DestinationProfile::PinnedLoopbackHttpsTest,
            &[],
        )
        .expect("test TLS policy validates");
        let request =
            DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                .expect("request validates");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };

        let response = policy
            .send_with_resolver(
                request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::TestRoot(root),
            )
            .await
            .expect("pinned domain passes its DNS SAN check");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.read_bounded(32).await.expect("bounded TLS body");
        assert!(body.with_bytes(|bytes| bytes == b"tls-pinned"));
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        server
            .await
            .expect("TLS server task completed")
            .expect("TLS server completed");
    }

    #[tokio::test]
    async fn configured_private_ca_is_added_to_system_trust_for_the_exact_destination() {
        let (address, _, root_pem, server) = spawn_tls_server("registry.test").await;
        let mut policy = DataDestinationPolicy::new(
            "tls-data",
            &format!("https://registry.test:{}/", address.port()),
            DestinationProfile::PinnedLoopbackHttpsTest,
            &[],
        )
        .expect("test TLS policy validates")
        .require_configured_tls();
        policy
            .install_configured_tls(
                DestinationTlsMaterial::from_pem(Some(root_pem.as_bytes()), None)
                    .expect("private root parses"),
            )
            .expect("private root installs");
        let request =
            DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                .expect("request validates");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };

        let response = policy
            .send_with_resolver(
                request,
                Duration::from_secs(8),
                &resolver,
                TransportTrust::Policy,
            )
            .await
            .expect("configured private root is active");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.read_bounded(32).await.expect("bounded TLS body");
        assert_eq!(body.as_bytes(), b"tls-pinned");
        server
            .await
            .expect("TLS server task completed")
            .expect("TLS server completed");
    }

    #[tokio::test]
    async fn ip_literal_preserves_tls_ip_san_and_bypasses_dns() {
        let (address, root, _, server) = spawn_tls_server("127.0.0.1").await;
        let policy = DataDestinationPolicy::new(
            "tls-literal",
            &format!("https://127.0.0.1:{}/", address.port()),
            DestinationProfile::PinnedLoopbackHttpsTest,
            &[],
        )
        .expect("test TLS literal policy validates");
        let request =
            DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                .expect("request validates");
        let resolver = FakeResolver {
            answers: vec![answer("203.0.113.1", address.port())],
            calls: AtomicUsize::new(0),
        };

        let response = policy
            .send_with_resolver(
                request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::TestRoot(root),
            )
            .await
            .expect("IP literal passes its IP SAN check");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.read_bounded(32).await.expect("bounded TLS body");
        assert_eq!(body.as_bytes(), b"tls-pinned");
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
        server
            .await
            .expect("TLS server task completed")
            .expect("TLS server completed");
    }

    #[tokio::test]
    async fn pinned_domain_rejects_a_mismatched_tls_san() {
        let (address, wrong_root, _, server) = spawn_tls_server("other.test").await;
        let policy = DataDestinationPolicy::new(
            "tls-data",
            &format!("https://registry.test:{}/", address.port()),
            DestinationProfile::PinnedLoopbackHttpsTest,
            &[],
        )
        .expect("test TLS policy validates");
        let request =
            DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                .expect("request validates");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };

        let result = policy
            .send_with_resolver(
                request,
                Duration::from_secs(2),
                &resolver,
                TransportTrust::TestRoot(wrong_root),
            )
            .await;
        assert!(matches!(result, Err(DestinationSendError::TransportFailed)));
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        assert!(server.await.expect("TLS server task completed").is_err());
    }

    #[tokio::test]
    async fn remaining_timeout_is_hard_bounded_before_resolution() {
        let policy = production(&[]);
        let request =
            DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                .expect("request validates");
        let resolver = FakeResolver {
            answers: vec![answer("93.184.216.34", 443)],
            calls: AtomicUsize::new(0),
        };
        let result = policy
            .send_with_resolver(request, Duration::ZERO, &resolver, TransportTrust::System)
            .await;
        assert!(matches!(
            result,
            Err(DestinationSendError::InvalidRemainingTimeout)
        ));
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ordinary_data_and_credential_policies_reject_eleven_seconds_before_resolution() {
        let data_policy = production(&[]);
        let data_request =
            DataDestinationRequest::new(DestinationMethod::Get, "/record", vec![], None, None)
                .expect("data request validates");
        let data_resolver = FakeResolver {
            answers: vec![answer("93.184.216.34", 443)],
            calls: AtomicUsize::new(0),
        };
        let data_result = data_policy
            .send_with_resolver(
                data_request,
                Duration::from_secs(11),
                &data_resolver,
                TransportTrust::System,
            )
            .await;
        assert!(matches!(
            data_result,
            Err(DestinationSendError::InvalidRemainingTimeout)
        ));
        assert_eq!(data_resolver.calls.load(Ordering::SeqCst), 0);

        let credential_policy = CredentialDestinationPolicy::new(
            "registry-credentials",
            "https://credentials.example.test/",
            DestinationProfile::ProductionHttps,
            &[],
        )
        .expect("credential policy validates");
        let credential_template = CredentialDestinationRequestTemplate::oauth2_client_credentials(
            "/oauth/token",
            OAuth2ClientCredentialsBodyFormat::JsonClientSecretBody,
            64,
            256,
        )
        .expect("credential request template validates");
        let credential_request = credential_template
            .render(&[], &[], None, Some(b"{}".to_vec()))
            .expect("credential request renders");
        let credential_resolver = FakeResolver {
            answers: vec![answer("93.184.216.34", 443)],
            calls: AtomicUsize::new(0),
        };
        let credential_result = credential_policy
            .send_with_resolver(
                credential_request,
                Duration::from_secs(11),
                &credential_resolver,
                TransportTrust::System,
            )
            .await;
        assert!(matches!(
            credential_result,
            Err(DestinationSendError::InvalidRemainingTimeout)
        ));
        assert_eq!(credential_resolver.calls.load(Ordering::SeqCst), 0);
    }

    /// A caller that explicitly selects a larger finite operation policy can
    /// complete one real DNS/connect/send/body-read after the standard ten
    /// second ceiling. The ordinary API above remains closed at ten seconds.
    #[tokio::test]
    async fn an_explicit_finite_policy_serves_a_response_after_ten_seconds() {
        let request_arrived = Arc::new(Notify::new());
        let release_response = Arc::new(Notify::new());
        let route_request_arrived = Arc::clone(&request_arrived);
        let route_release_response = Arc::clone(&release_response);
        let app = Router::new().route(
            "/messages",
            post(move || {
                let request_arrived = Arc::clone(&route_request_arrived);
                let release_response = Arc::clone(&route_release_response);
                async move {
                    request_arrived.notify_one();
                    release_response.notified().await;
                    (StatusCode::OK, "{}")
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind delayed destination");
        let address = listener.local_addr().expect("delayed destination address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve delayed destination");
        });
        let policy = loopback_send_policy(address);
        let timeout_policy = DestinationOperationTimeoutPolicy::try_new(Duration::from_secs(15))
            .expect("finite timeout policy");
        let send = tokio::spawn(async move {
            policy
                .send_with_timeout_policy(
                    post_send_request(),
                    Duration::from_secs(15),
                    timeout_policy,
                )
                .await
        });
        request_arrived.notified().await;
        tokio::time::pause();
        let started = Instant::now();
        tokio::time::advance(Duration::from_secs(11)).await;
        release_response.notify_one();

        let response = send
            .await
            .expect("delayed send task completes")
            .expect("the explicitly bounded delayed response completes");
        let body = response.read_bounded(16).await.expect("bounded body");

        assert_eq!(body.as_bytes(), b"{}");
        assert!(started.elapsed() >= Duration::from_secs(11));
    }

    #[tokio::test]
    async fn a_protocol_response_preserves_exact_bounded_wire_bytes_before_decode() {
        let wire = b" \n{\"payload\":\"not-canonical-json-whitespace\"}\n ";
        let app = Router::new().route(
            "/messages",
            post(move || async move {
                (
                    StatusCode::OK,
                    [
                        ("content-type", "application/jose+json"),
                        (
                            "traceparent",
                            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                        ),
                    ],
                    wire.as_slice(),
                )
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind protocol destination");
        let address = listener.local_addr().expect("protocol destination address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve protocol destination");
        });
        let policy = loopback_send_policy(address);
        let timeout_policy = DestinationOperationTimeoutPolicy::try_new(Duration::from_secs(2))
            .expect("finite timeout policy");

        let response = policy
            .send_protocol_with_timeout_policy(
                post_send_request(),
                Duration::from_secs(2),
                timeout_policy,
            )
            .await
            .expect("protocol response arrives");
        assert_eq!(
            response
                .selected_host_protocol_response_headers(
                    ["content-type", "traceparent"].into_iter(),
                )
                .expect("trusted protocol headers are bounded"),
            vec![
                Some("application/jose+json".to_owned()),
                Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),),
            ]
        );
        assert_eq!(
            response.selected_script_response_headers(["traceparent"].into_iter()),
            Err(DestinationResponseHeaderError::HeaderDenied)
        );
        let body = response
            .read_bounded_counted(128)
            .await
            .expect("protocol body is bounded")
            .into_protocol_bytes();

        assert_eq!(body.as_slice(), wire);
    }

    #[tokio::test]
    async fn repeated_response_fields_are_preserved_only_for_trusted_host_protocols() {
        let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let app = Router::new().route(
            "/messages",
            post(move || async move {
                let mut headers = HeaderMap::new();
                headers.append(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/jose+json"),
                );
                headers.append("traceparent", HeaderValue::from_static(traceparent));
                headers.append("traceparent", HeaderValue::from_static(traceparent));
                (StatusCode::OK, headers, "{}")
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind repeated-header destination");
        let address = listener
            .local_addr()
            .expect("repeated-header destination address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve repeated-header destination");
        });
        let response = loopback_send_policy(address)
            .send_protocol_with_timeout_policy(
                post_send_request(),
                Duration::from_secs(2),
                DestinationOperationTimeoutPolicy::try_new(Duration::from_secs(2))
                    .expect("finite timeout policy"),
            )
            .await
            .expect("protocol response arrives");

        assert_eq!(
            response
                .selected_host_protocol_response_header_fields(
                    ["content-type", "traceparent"].into_iter(),
                )
                .expect("trusted protocol fields remain bounded"),
            vec![
                (
                    "content-type".to_owned(),
                    "application/jose+json".to_owned()
                ),
                ("traceparent".to_owned(), traceparent.to_owned()),
                ("traceparent".to_owned(), traceparent.to_owned()),
            ]
        );
        assert_eq!(
            response.selected_host_protocol_response_headers(["traceparent"].into_iter()),
            Err(DestinationResponseHeaderError::DuplicateHeader)
        );
        assert_eq!(
            response.selected_script_response_headers(["traceparent"].into_iter()),
            Err(DestinationResponseHeaderError::HeaderDenied)
        );
        assert_eq!(
            response.selected_host_protocol_response_header_fields(std::iter::repeat_n(
                "content-type",
                MAX_DESTINATION_REQUEST_HEADERS + 1
            ),),
            Err(DestinationResponseHeaderError::TooManySelectedHeaders)
        );
    }

    #[tokio::test]
    async fn a_failed_bounded_read_reports_every_wire_byte_already_consumed() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind counted destination");
        let address = listener.local_addr().expect("counted destination address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("counted connection");
            let mut request = Vec::new();
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let mut chunk = [0_u8; 512];
                let read = stream.read(&mut chunk).await.expect("request head");
                assert!(read > 0, "request head completes");
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\nabcdefgh\r\n8\r\nijklmnop\r\n0\r\n\r\n",
                )
                .await
                .expect("chunked response");
        });
        let response = loopback_send_policy(address)
            .send(post_send_request(), Duration::from_secs(2))
            .await
            .expect("counted response arrives");

        let error = response
            .read_bounded_counted(10)
            .await
            .expect_err("second chunk exceeds the body bound");

        assert_eq!(error.kind(), DestinationResponseError::BodyTooLarge);
        assert_eq!(error.bytes_read(), 16);
    }

    /// One captured request as the loopback destination saw it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct CapturedSend {
        method: String,
        target: String,
        content_type: Option<String>,
        authorization: Option<String>,
        body: Vec<u8>,
    }

    async fn spawn_capturing_destination(
        path: &'static str,
    ) -> (SocketAddr, Arc<Mutex<Vec<CapturedSend>>>) {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let route_captured = Arc::clone(&captured);
        let app = Router::new().route(
            path,
            axum::routing::any(
                move |method: http::Method,
                      OriginalUri(uri): OriginalUri,
                      headers: HeaderMap,
                      body: Bytes| {
                    let route_captured = Arc::clone(&route_captured);
                    async move {
                        let header = |name| {
                            headers
                                .get(name)
                                .and_then(|value: &HeaderValue| value.to_str().ok())
                                .map(str::to_owned)
                        };
                        route_captured
                            .lock()
                            .expect("capture lock")
                            .push(CapturedSend {
                                method: method.as_str().to_owned(),
                                target: uri.to_string(),
                                content_type: header(CONTENT_TYPE),
                                authorization: header(AUTHORIZATION),
                                body: body.to_vec(),
                            });
                        (StatusCode::ACCEPTED, "queued")
                    }
                },
            ),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind send test server");
        let address = listener.local_addr().expect("send test address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve send test app");
        });
        (address, captured)
    }

    fn loopback_send_policy(address: SocketAddr) -> DataDestinationPolicy {
        DataDestinationPolicy::new(
            "message-provider",
            &format!("http://127.0.0.1:{}/", address.port()),
            DestinationProfile::LoopbackHttp,
            &[],
        )
        .expect("loopback send policy validates")
    }

    #[tokio::test]
    async fn aws_json_send_signs_the_exact_wire_host_port_headers_and_body() {
        let (sender, received) = tokio::sync::oneshot::channel();
        let sender = Arc::new(Mutex::new(Some(sender)));
        let route_sender = Arc::clone(&sender);
        let app = Router::new().route(
            "/",
            post(move |headers: HeaderMap, body: Bytes| {
                let route_sender = Arc::clone(&route_sender);
                async move {
                    route_sender
                        .lock()
                        .expect("capture lock")
                        .take()
                        .expect("one request")
                        .send((headers, body.to_vec()))
                        .expect("test awaits request");
                    (StatusCode::OK, "{}")
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind AWS signing test server");
        let address = listener.local_addr().expect("AWS test address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve AWS signing test app");
        });

        let template = DataDestinationRequestTemplate::new_aws_json_send(
            "sms-voice",
            4_096,
            MAX_DESTINATION_REQUEST_HEADER_BYTES + 4_097,
        )
        .expect("AWS JSON template compiles");
        let request = template
            .render_aws_json(
                "us-east-1",
                aws_fixture_credentials(Some(b"temporary-session-token")),
                AWS_FIXTURE_ACTION,
                Zeroizing::new(AWS_FIXTURE_BODY.to_vec()),
            )
            .expect("AWS JSON request renders");
        let response = loopback_send_policy(address)
            .send(request, Duration::from_secs(2))
            .await
            .expect("AWS JSON request sends");
        assert_eq!(response.status(), StatusCode::OK);
        let (headers, body) = received.await.expect("AWS request was captured");
        assert_eq!(body, AWS_FIXTURE_BODY);

        let authority = format!("127.0.0.1:{}", address.port());
        assert_eq!(
            headers.get(HOST).expect("Host is sent").as_bytes(),
            authority.as_bytes()
        );
        assert_eq!(
            headers
                .get("x-amz-security-token")
                .expect("session token is sent")
                .as_bytes(),
            b"temporary-session-token"
        );
        let timestamp = headers
            .get("x-amz-date")
            .expect("signing date is sent")
            .to_str()
            .expect("signing date is ASCII");
        let now = chrono::NaiveDateTime::parse_from_str(timestamp, "%Y%m%dT%H%M%SZ")
            .expect("signing date parses")
            .and_utc();
        let operation_url = Url::parse(&format!("http://{authority}/")).expect("URL parses");
        let expected = aws_sigv4_headers(
            DestinationMethod::SideEffectingSend(SideEffectingSendMethod::Post),
            &operation_url,
            &PathAndQuery::from_static("/"),
            &aws_fixture_headers(AWS_FIXTURE_ACTION),
            &body,
            &aws_fixture_signing(Some(b"temporary-session-token")),
            now,
        )
        .expect("captured request recomputes");
        assert_eq!(
            headers
                .get(AUTHORIZATION)
                .expect("authorization is sent")
                .as_bytes(),
            aws_header(&expected, "authorization")
        );
    }

    fn post_send_template() -> DataDestinationRequestTemplate {
        DataDestinationRequestTemplate::new_script_send(
            SideEffectingSendMethod::Post,
            "/messages",
            &[],
            DestinationAuthorizationTemplate::Forbidden,
            None,
            None,
            16 * 1024,
        )
        .expect("side-effecting POST compiles")
    }

    fn post_send_request() -> DataDestinationRequest {
        post_send_template()
            .render_script(
                "/messages",
                &[],
                None,
                None,
                Some(ScriptRequestBodyFormat::Json),
                Some(Zeroizing::new(br#"{"text":"hello"}"#.to_vec())),
            )
            .expect("send request renders")
    }

    #[tokio::test]
    async fn side_effecting_post_sends_json_and_form_bodies_with_host_owned_authorization() {
        let (address, captured) = spawn_capturing_destination("/messages").await;
        let policy = loopback_send_policy(address);
        let template = DataDestinationRequestTemplate::new_script_send(
            SideEffectingSendMethod::Post,
            "/messages",
            &["x-request-id"],
            DestinationAuthorizationTemplate::Basic {
                max_value_bytes: 256,
            },
            None,
            None,
            16 * 1024,
        )
        .expect("side-effecting POST compiles");

        for (format, body, content_type) in [
            (
                ScriptRequestBodyFormat::Json,
                br#"{"to":"+15550100","text":"hello"}"#.as_slice(),
                "application/json",
            ),
            (
                ScriptRequestBodyFormat::Form,
                b"To=%2B15550100&Body=hello".as_slice(),
                "application/x-www-form-urlencoded",
            ),
        ] {
            let request = template
                .render_script(
                    "/messages",
                    &[("x-request-id", b"message-1")],
                    Some(
                        DestinationAuthorizationValue::basic(b"dXNlcjpwYXNz".to_vec())
                            .expect("basic value"),
                    ),
                    None,
                    Some(format),
                    Some(Zeroizing::new(body.to_vec())),
                )
                .expect("side-effecting POST renders");
            let response = policy
                .send(request, Duration::from_secs(2))
                .await
                .expect("side-effecting POST is sent");
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            let last = captured
                .lock()
                .expect("capture lock")
                .last()
                .cloned()
                .expect("destination captured the send");
            assert_eq!(
                last,
                CapturedSend {
                    method: "POST".to_owned(),
                    target: "/messages".to_owned(),
                    content_type: Some(content_type.to_owned()),
                    authorization: Some("Basic dXNlcjpwYXNz".to_owned()),
                    body: body.to_vec(),
                }
            );
        }

        assert_eq!(
            template
                .render_script("/messages", &[], None, None, None, None)
                .unwrap_err(),
            DestinationRequestError::BodyPresenceMismatch,
            "a side-effecting POST carries its send in the body"
        );
    }

    #[tokio::test]
    async fn acknowledged_side_effecting_get_sends_through_the_query_string_only() {
        let (address, captured) = spawn_capturing_destination("/cgi-bin/sendsms").await;
        let policy = loopback_send_policy(address);
        let method = SideEffectingSendMethod::Get(
            QueryStringContentAcknowledgement::acknowledge_content_in_access_logs(),
        );
        let template = DataDestinationRequestTemplate::new_script_send(
            method,
            "/cgi-bin/sendsms",
            &[],
            DestinationAuthorizationTemplate::Forbidden,
            None,
            Some(("password", 64)),
            16 * 1024,
        )
        .expect("acknowledged side-effecting GET compiles");

        let request = template
            .render_script(
                "/cgi-bin/sendsms?to=%2B15550100&text=hello%20world",
                &[],
                None,
                Some(Zeroizing::new(b"gateway-key".to_vec())),
                None,
                None,
            )
            .expect("acknowledged side-effecting GET renders");
        let response = policy
            .send(request, Duration::from_secs(2))
            .await
            .expect("acknowledged side-effecting GET is sent");
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            captured.lock().expect("capture lock").as_slice(),
            [CapturedSend {
                method: "GET".to_owned(),
                target: "/cgi-bin/sendsms?to=%2B15550100&text=hello%20world&password=gateway-key"
                    .to_owned(),
                content_type: None,
                authorization: None,
                body: Vec::new(),
            }]
        );

        assert_eq!(
            template
                .render_script(
                    "/cgi-bin/sendsms?to=%2B15550100",
                    &[],
                    None,
                    Some(Zeroizing::new(b"gateway-key".to_vec())),
                    Some(ScriptRequestBodyFormat::Form),
                    Some(Zeroizing::new(b"text=hello".to_vec())),
                )
                .unwrap_err(),
            DestinationRequestError::BodyPresenceMismatch,
            "a side-effecting GET never carries a body"
        );
    }

    #[test]
    fn side_effecting_and_read_only_classes_cannot_be_interchanged() {
        let acknowledged = SideEffectingSendMethod::Get(
            QueryStringContentAcknowledgement::acknowledge_content_in_access_logs(),
        );
        for send in [SideEffectingSendMethod::Post, acknowledged] {
            let method = DestinationMethod::SideEffectingSend(send);
            let body = if send == SideEffectingSendMethod::Post {
                DestinationBodyTemplate::Required { max_bytes: 64 }
            } else {
                DestinationBodyTemplate::Forbidden
            };
            assert_eq!(
                DataDestinationRequestTemplate::new(
                    method,
                    "/messages",
                    &[],
                    &[],
                    DestinationAuthorizationTemplate::Forbidden,
                    body,
                    1_024,
                )
                .unwrap_err(),
                DestinationRequestError::MethodSlotMismatch
            );
            assert_eq!(
                DataDestinationRequestTemplate::new_with_exact_headers(
                    method,
                    "/messages",
                    &[],
                    &[],
                    DestinationAuthorizationTemplate::Forbidden,
                    body,
                    1_024,
                )
                .unwrap_err(),
                DestinationRequestError::MethodSlotMismatch
            );
            assert_eq!(
                EventDestinationRequestTemplate::new(
                    method,
                    "/events",
                    &[],
                    &[],
                    DestinationAuthorizationTemplate::Forbidden,
                    body,
                    1_024,
                )
                .unwrap_err(),
                DestinationRequestError::MethodSlotMismatch
            );
        }
    }

    #[test]
    fn every_send_failure_reports_whether_the_request_may_have_been_sent() {
        use DestinationDeliveryCertainty::{MaybeSent, NotSent};
        for (error, expected) in [
            (DestinationSendError::InvalidRemainingTimeout, NotSent),
            (DestinationSendError::InvalidFrozenPolicy, NotSent),
            (DestinationSendError::InvalidFrozenRequest, NotSent),
            (DestinationSendError::ResolutionFailed, NotSent),
            (DestinationSendError::ResolutionCapacityUnavailable, NotSent),
            (DestinationSendError::TooManyResolverAnswers, NotSent),
            (DestinationSendError::NoResolverAnswers, NotSent),
            (DestinationSendError::ResolverPortMismatch, NotSent),
            (DestinationSendError::ResolverAddressFamilyMismatch, NotSent),
            (DestinationSendError::LiteralOriginMismatch, NotSent),
            (DestinationSendError::CloudMetadataDenied, NotSent),
            (DestinationSendError::AlwaysDeniedAddress, NotSent),
            (DestinationSendError::PrivateAddressNotAllowed, NotSent),
            (DestinationSendError::NonGlobalAddressDenied, NotSent),
            (DestinationSendError::DevelopmentAddressDenied, NotSent),
            (DestinationSendError::TlsMaterialUnavailable, NotSent),
            (DestinationSendError::ClientBuildFailed, NotSent),
            (DestinationSendError::DeadlineExceeded, NotSent),
            (DestinationSendError::TransportFailed, NotSent),
            (
                DestinationSendError::DeadlineExceededAfterConnect,
                MaybeSent,
            ),
            (DestinationSendError::TransportFailedAfterConnect, MaybeSent),
            (DestinationSendError::TooManyResponseHeaders, MaybeSent),
            (DestinationSendError::ResponseHeaderBytesExceeded, MaybeSent),
        ] {
            assert_eq!(error.delivery_certainty(), expected, "{error:?}");
        }
    }

    #[tokio::test]
    async fn refused_connection_is_reported_not_sent() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a port to release");
        let address = listener.local_addr().expect("released port address");
        drop(listener);

        let error = loopback_send_policy(address)
            .send(post_send_request(), Duration::from_secs(2))
            .await
            .expect_err("nothing listens on the released port");
        assert_eq!(error, DestinationSendError::TransportFailed);
        assert_eq!(
            error.delivery_certainty(),
            DestinationDeliveryCertainty::NotSent
        );
    }

    #[tokio::test]
    async fn tls_handshake_failure_is_reported_not_sent() {
        let (address, wrong_root, _, server) = spawn_tls_server("other.test").await;
        let policy = DataDestinationPolicy::new(
            "tls-send",
            &format!("https://registry.test:{}/", address.port()),
            DestinationProfile::PinnedLoopbackHttpsTest,
            &[],
        )
        .expect("test TLS policy validates");
        let resolver = FakeResolver {
            answers: vec![address],
            calls: AtomicUsize::new(0),
        };

        let error = policy
            .send_with_resolver(
                post_send_request(),
                Duration::from_secs(2),
                &resolver,
                TransportTrust::TestRoot(wrong_root),
            )
            .await
            .expect_err("the certificate does not name the destination");
        assert_eq!(error, DestinationSendError::TransportFailed);
        assert_eq!(
            error.delivery_certainty(),
            DestinationDeliveryCertainty::NotSent
        );
        assert!(
            server.await.expect("TLS server task completed").is_err(),
            "the server never received a request"
        );
    }

    #[tokio::test]
    async fn dns_policy_refusal_and_resolution_failure_are_reported_not_sent() {
        let policy = production(&[]);
        for (address, expected) in [
            ("169.254.169.254", DestinationSendError::CloudMetadataDenied),
            ("10.0.0.7", DestinationSendError::PrivateAddressNotAllowed),
        ] {
            let resolver = FakeResolver {
                answers: vec![answer(address, 443)],
                calls: AtomicUsize::new(0),
            };
            let error = policy
                .send_with_resolver(
                    post_send_request(),
                    Duration::from_secs(2),
                    &resolver,
                    TransportTrust::System,
                )
                .await
                .expect_err("the resolved address is refused before connect");
            assert_eq!(error, expected);
            assert_eq!(
                error.delivery_certainty(),
                DestinationDeliveryCertainty::NotSent
            );
        }

        let failing = UnavailableIpv6Resolver {
            ipv4_answers: Vec::new(),
            ipv4_only_calls: AtomicUsize::new(0),
            dual_stack_calls: AtomicUsize::new(0),
        };
        let error = policy
            .send_with_resolver(
                post_send_request(),
                Duration::from_secs(2),
                &failing,
                TransportTrust::System,
            )
            .await
            .expect_err("resolution fails");
        assert_eq!(error, DestinationSendError::ResolutionFailed);
        assert_eq!(
            error.delivery_certainty(),
            DestinationDeliveryCertainty::NotSent
        );
    }

    /// Accept one connection, read the request head, report it, and then
    /// either hold the connection open without answering or close it.
    async fn spawn_silent_destination(
        close_after_request: bool,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Receiver<Vec<u8>>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind silent test server");
        let address = listener.local_addr().expect("silent test address");
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept the send");
            let mut request = Vec::with_capacity(1_024);
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let mut chunk = [0_u8; 512];
                let read = stream.read(&mut chunk).await.expect("read the send");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
            }
            sender
                .send(request)
                .expect("the test awaits the received request");
            if !close_after_request {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            drop(stream);
        });
        (address, receiver, handle)
    }

    #[tokio::test]
    async fn deadline_after_the_request_was_written_is_reported_maybe_sent() {
        let (address, received, server) = spawn_silent_destination(false).await;

        let error = loopback_send_policy(address)
            .send(post_send_request(), Duration::from_millis(500))
            .await
            .expect_err("the destination never answers");
        let head = received.await.expect("the destination received the send");
        assert!(head.starts_with(b"POST /messages HTTP/1.1\r\n"));
        assert_eq!(error, DestinationSendError::DeadlineExceededAfterConnect);
        assert_eq!(
            error.delivery_certainty(),
            DestinationDeliveryCertainty::MaybeSent
        );
        server.abort();
    }

    #[tokio::test]
    async fn connection_closed_after_the_request_was_written_is_reported_maybe_sent() {
        let (address, received, server) = spawn_silent_destination(true).await;

        let error = loopback_send_policy(address)
            .send(post_send_request(), Duration::from_secs(2))
            .await
            .expect_err("the destination closes without answering");
        let head = received.await.expect("the destination received the send");
        assert!(head.starts_with(b"POST /messages HTTP/1.1\r\n"));
        assert_eq!(error, DestinationSendError::TransportFailedAfterConnect);
        assert_eq!(
            error.delivery_certainty(),
            DestinationDeliveryCertainty::MaybeSent
        );
        server.await.expect("silent server completed");
    }

    proptest! {
        #[test]
        fn every_ipv4_address_in_frozen_denied_prefixes_is_rejected(
            selector in 0_u8..5,
            tail in any::<[u8; 3]>(),
        ) {
            let address = match selector {
                0 => Ipv4Addr::new(0, tail[0], tail[1], tail[2]),
                1 => Ipv4Addr::new(127, tail[0], tail[1], tail[2]),
                2 => Ipv4Addr::new(169, 254, tail[1], tail[2]),
                3 => Ipv4Addr::new(224 | (tail[0] & 0x0f), tail[0], tail[1], tail[2]),
                _ => Ipv4Addr::new(240 | (tail[0] & 0x0f), tail[0], tail[1], tail[2]),
            };
            prop_assert!(is_always_denied_in_production(IpAddr::V4(address)));
        }

        #[test]
        fn every_mapped_ipv4_address_has_the_same_address_class(octets in any::<[u8; 4]>()) {
            let v4 = Ipv4Addr::from(octets);
            let mapped = v4.to_ipv6_mapped();
            prop_assert_eq!(
                is_globally_routable(IpAddr::V4(v4)),
                is_globally_routable(IpAddr::V6(mapped)),
            );
            prop_assert_eq!(
                is_always_denied_in_production(IpAddr::V4(v4)),
                is_always_denied_in_production(IpAddr::V6(mapped)),
            );
        }
    }
}

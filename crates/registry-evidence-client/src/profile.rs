//! Strict, application-owned configuration for the progressive client.

use std::{
    collections::BTreeMap,
    env, fmt,
    fs::File,
    io::Read as _,
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
};

use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::{is_cloud_metadata_ip, normalize_ipv4_mapped, valid_resource_uri};
use registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES;
use serde::{Deserialize, Serialize};

use crate::{error::EvidenceClientError, EvidenceResponseFormat, JwksDocument};

/// The `apiVersion` a client profile declares.
pub const EVIDENCE_CLIENT_PROFILE_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/client-profile/v1";
/// The `kind` a client profile declares.
pub const EVIDENCE_CLIENT_PROFILE_KIND: &str = "EvidenceClientProfile";
/// The `apiVersion` a reviewed contracts file declares.
pub const EVIDENCE_CLIENT_CONTRACTS_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/client-contracts/v1";
/// The `kind` a reviewed contracts file declares.
pub const EVIDENCE_CLIENT_CONTRACTS_KIND: &str = "EvidenceClientContracts";
pub const DEFAULT_METADATA_CACHE_SECONDS: u64 = 600;
pub const MAXIMUM_METADATA_CACHE_SECONDS: u64 = 600;
// A profile and a contracts file are read whole by the shared reader, which
// accepts no larger document.
const MAXIMUM_PROFILE_BYTES: u64 = MAXIMUM_DOCUMENT_BYTES as u64;
const MAXIMUM_PRIVATE_KEY_BYTES: u64 = 64 * 1024;
const MAXIMUM_PINNED_JWKS_BYTES: u64 = 1024 * 1024;
const MAXIMUM_REVIEWED_CONTRACTS_BYTES: u64 = MAXIMUM_DOCUMENT_BYTES as u64;
// The names an opaque read gives the shared reader; its findings are not
// reported from these paths.
const PROFILE_SOURCE_NAME: &str = "client-profile";
const CONTRACTS_SOURCE_NAME: &str = "client-contracts";
pub(crate) const MAXIMUM_URI_IDENTITY_CHARS: usize = 512;
const MAXIMUM_PROFILE_REFERENCE_BYTES: usize = 4096;
const MAXIMUM_ENVIRONMENT_VARIABLE_BYTES: usize = 128;

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceClientProfile {
    pub api_version: String,
    pub kind: String,
    pub base_url: String,
    pub client_id: String,
    pub private_key: PrivateKeyReference,
    #[serde(default)]
    pub trust: TrustProfile,
    #[serde(default)]
    pub contracts: ContractsProfile,
    #[serde(default)]
    pub verification: VerificationProfile,
    #[serde(default)]
    pub expected: ExpectedServiceProfile,
    /// Fixed OAuth request parameters for the token acquisition: the client
    /// assertion audience, always, and the resource indicator and requested
    /// scopes for issuers that need them. Absent optional members keep the
    /// discovery-driven behavior; this object never derives authority from
    /// the catalog, it only states what the token request carries.
    pub oauth: OauthProfile,
    #[serde(default = "default_metadata_cache_seconds")]
    pub maximum_metadata_cache_seconds: u64,
    #[serde(skip)]
    pub(crate) origin_directory: Option<PathBuf>,
}

const fn default_metadata_cache_seconds() -> u64 {
    DEFAULT_METADATA_CACHE_SECONDS
}

impl EvidenceClientProfile {
    /// Read a profile through the shared configuration reader. The error is
    /// deliberately opaque; [`crate::read_client_profile`] reports the
    /// positioned findings.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, EvidenceClientError> {
        let profile =
            crate::read_client_profile(PROFILE_SOURCE_NAME, bytes).map_err(|_| profile_error())?;
        profile.validate()?;
        Ok(profile)
    }

    /// Read a profile file. Relative file references in it resolve against
    /// the profile's own directory.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, EvidenceClientError> {
        let path = path.as_ref();
        let bytes = read_bounded_file(path, MAXIMUM_PROFILE_BYTES)?;
        let mut profile =
            crate::read_client_profile(PROFILE_SOURCE_NAME, &bytes).map_err(|_| profile_error())?;
        profile.origin_directory = path.parent().map(Path::to_path_buf);
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<(), EvidenceClientError> {
        let base_url = url::Url::parse(&self.base_url).map_err(|_| profile_error())?;
        if self.api_version != EVIDENCE_CLIENT_PROFILE_API_VERSION
            || self.kind != EVIDENCE_CLIENT_PROFILE_KIND
            || self.client_id.is_empty()
            || self.client_id.len() > 256
            || !valid_private_key_reference(&self.private_key)
            || !valid_trust_reference(&self.trust)
            || !valid_contracts_reference(&self.contracts)
            || [
                self.expected.audience.as_deref(),
                self.expected.issuer.as_deref(),
                self.expected.provider.as_deref(),
            ]
            .into_iter()
            .flatten()
            .any(|value| !valid_expected_identity(value))
            || self.expected.definitions.len() > 128
            || self.expected.definitions.iter().any(|(handle, expected)| {
                handle.is_empty()
                    || handle.len() > 128
                    || !handle.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'-' | b'_' | b'.')
                    })
                    || !expected
                        .configuration_revision
                        .strip_prefix("sha256:")
                        .is_some_and(|digest| {
                            digest.len() == 64
                                && digest.bytes().all(|byte| {
                                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                                })
                        })
                    || !valid_expected_identity(&expected.evidence_type)
                    || expected.purpose.is_empty()
                    || expected.purpose.len() > 128
                    || !expected.purpose.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'.' | b'_' | b'-' | b':')
                    })
                    || !expected.response_format.is_verifiable_alone()
            })
            || self.maximum_metadata_cache_seconds == 0
            || self.maximum_metadata_cache_seconds > MAXIMUM_METADATA_CACHE_SECONDS
            || self.verification.maximum_assertion_lifetime_seconds == 0
            || self.verification.maximum_assertion_lifetime_seconds > 31_536_000
            || self.verification.clock_skew_seconds > 300
            || self.oauth.validate().is_err()
        {
            return Err(profile_error());
        }
        let origin_only = self.base_url == base_url.origin().ascii_serialization();
        // Exactly `127.0.0.1`, the address a supervised development service
        // binds, so a profile names the origin it will reach.
        let local_loopback = base_url.scheme() == "http"
            && base_url.host_str() == Some("127.0.0.1")
            && base_url.port().is_some_and(|port| port != 0);
        match self.trust {
            TrustProfile::HttpsDiscovery | TrustProfile::PinnedJwks { .. }
                if !origin_only
                    || base_url.scheme() != "https"
                    || strict_fetch_refuses_literal_origin(&base_url) =>
            {
                return Err(profile_error())
            }
            TrustProfile::LocalLoopbackDiscovery if !origin_only || !local_loopback => {
                return Err(profile_error())
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn resolve(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.origin_directory
                .as_deref()
                .unwrap_or_else(|| Path::new("."))
                .join(path)
        }
    }

    pub(crate) fn load_private_key(&self) -> Result<PrivateJwk, EvidenceClientError> {
        let json = match &self.private_key {
            PrivateKeyReference::File { path } => {
                let bytes = read_bounded_file(&self.resolve(path), MAXIMUM_PRIVATE_KEY_BYTES)?;
                String::from_utf8(bytes).map_err(|_| profile_error())?
            }
            PrivateKeyReference::Environment { variable } => {
                let value = env::var(variable).map_err(|_| profile_error())?;
                if value.len() as u64 > MAXIMUM_PRIVATE_KEY_BYTES {
                    return Err(profile_error());
                }
                value
            }
        };
        PrivateJwk::parse(&json).map_err(|_| profile_error())
    }

    pub(crate) fn load_pinned_jwks(
        &self,
        file: &Path,
    ) -> Result<JwksDocument, EvidenceClientError> {
        let bytes = read_bounded_file(&self.resolve(file), MAXIMUM_PINNED_JWKS_BYTES)?;
        // A repeated member is refused rather than resolved by position.
        let value = registry_platform_canonical_json::parse_json_strict(&bytes)
            .map_err(|_| profile_error())?;
        serde_json::from_value(value).map_err(|_| profile_error())
    }

    pub(crate) fn load_reviewed_contracts(
        &self,
        file: &Path,
    ) -> Result<crate::EvidenceDefinitionsDocument, EvidenceClientError> {
        let bytes = read_bounded_file(&self.resolve(file), MAXIMUM_REVIEWED_CONTRACTS_BYTES)?;
        let catalog = crate::read_reviewed_contracts(CONTRACTS_SOURCE_NAME, &bytes)
            .map_err(|_| profile_error())?;
        Ok(catalog.into_definitions())
    }
}

pub(crate) fn strict_fetch_refuses_literal_origin(url: &url::Url) -> bool {
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        Some(url::Host::Domain(_)) | None => return false,
    };
    match normalize_ipv4_mapped(ip) {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || is_cloud_metadata_ip(IpAddr::V4(ip))
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || is_ipv6_unicast_link_local(ip)
                || is_cloud_metadata_ip(IpAddr::V6(ip))
        }
    }
}

fn is_ipv6_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn valid_expected_identity(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAXIMUM_URI_IDENTITY_CHARS
        && url::Url::parse(value).is_ok_and(|url| !url.scheme().is_empty())
}

fn valid_private_key_reference(reference: &PrivateKeyReference) -> bool {
    match reference {
        PrivateKeyReference::File { path } => valid_profile_path(path),
        PrivateKeyReference::Environment { variable } => valid_environment_variable(variable),
    }
}

fn valid_trust_reference(trust: &TrustProfile) -> bool {
    match trust {
        TrustProfile::PinnedJwks { file } => valid_profile_path(file),
        TrustProfile::HttpsDiscovery | TrustProfile::LocalLoopbackDiscovery => true,
    }
}

fn valid_contracts_reference(contracts: &ContractsProfile) -> bool {
    match contracts {
        ContractsProfile::Reviewed { file } => valid_profile_path(file),
        ContractsProfile::Published => true,
    }
}

fn valid_profile_path(path: &Path) -> bool {
    path.to_str().is_some_and(|value| {
        !value.is_empty()
            && value.len() <= MAXIMUM_PROFILE_REFERENCE_BYTES
            && !value.chars().any(char::is_control)
    })
}

fn valid_environment_variable(variable: &str) -> bool {
    let mut bytes = variable.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic())
        && variable.len() <= MAXIMUM_ENVIRONMENT_VARIABLE_BYTES
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

fn read_bounded_file(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>, EvidenceClientError> {
    let mut file = File::open(path).map_err(|_| profile_error())?;
    let initial = file.metadata().map_err(|_| profile_error())?;
    if !initial.is_file() || initial.len() > maximum_bytes {
        return Err(profile_error());
    }
    let mut bytes = Vec::with_capacity(initial.len() as usize);
    file.by_ref()
        .take(maximum_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| profile_error())?;
    let final_length = file.metadata().map_err(|_| profile_error())?.len();
    if bytes.len() as u64 != initial.len()
        || bytes.len() as u64 > maximum_bytes
        || final_length != initial.len()
    {
        return Err(profile_error());
    }
    Ok(bytes)
}

impl fmt::Debug for EvidenceClientProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EvidenceClientProfile")
            .field("api_version", &self.api_version)
            .field("kind", &self.kind)
            .field("base_url", &self.base_url)
            .field("client_id", &self.client_id)
            .field("trust", &self.trust)
            .field("contracts", &self.contracts)
            .field("verification", &self.verification)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PrivateKeyReference {
    File { path: PathBuf },
    Environment { variable: String },
}

impl fmt::Debug for PrivateKeyReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKeyReference(<redacted>)")
    }
}

#[derive(Default, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum TrustProfile {
    #[default]
    HttpsDiscovery,
    LocalLoopbackDiscovery,
    PinnedJwks {
        file: PathBuf,
    },
}

impl fmt::Debug for TrustProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpsDiscovery => formatter.write_str("HttpsDiscovery"),
            Self::LocalLoopbackDiscovery => formatter.write_str("LocalLoopbackDiscovery"),
            Self::PinnedJwks { .. } => formatter.write_str("PinnedJwks(<redacted>)"),
        }
    }
}

#[derive(Default, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ContractsProfile {
    #[default]
    Published,
    Reviewed {
        file: PathBuf,
    },
}

impl fmt::Debug for ContractsProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Published => formatter.write_str("Published"),
            Self::Reviewed { .. } => formatter.write_str("Reviewed(<redacted>)"),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewedContracts {
    pub api_version: String,
    pub kind: String,
    pub assurance_profile: registry_evidence_verifier::AssuranceProfile,
    pub audience: String,
    pub issued_by: String,
    pub provided_by: String,
    pub definitions: Vec<crate::EvidenceDefinition>,
}

impl ReviewedContracts {
    /// Validate a reviewed offline contract using the same rules as live publication.
    pub fn validate(&self) -> Result<(), crate::EvidenceClientError> {
        if self.api_version != EVIDENCE_CLIENT_CONTRACTS_API_VERSION
            || self.kind != EVIDENCE_CLIENT_CONTRACTS_KIND
        {
            return Err(profile_error());
        }
        self.clone().into_definitions().validate_for_request()
    }

    fn into_definitions(self) -> crate::EvidenceDefinitionsDocument {
        crate::EvidenceDefinitionsDocument {
            schema: crate::EVIDENCE_DEFINITIONS_SCHEMA_V1.to_owned(),
            assurance_profile: self.assurance_profile,
            audience: self.audience,
            issued_by: self.issued_by,
            provided_by: self.provided_by,
            maximum_holder_bound_batch_size: 1,
            definitions: self.definitions,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationProfile {
    #[serde(default = "default_assertion_lifetime")]
    pub maximum_assertion_lifetime_seconds: u64,
    #[serde(default = "default_clock_skew")]
    pub clock_skew_seconds: u64,
}

const fn default_assertion_lifetime() -> u64 {
    300
}
const fn default_clock_skew() -> u64 {
    30
}

impl Default for VerificationProfile {
    fn default() -> Self {
        Self {
            maximum_assertion_lifetime_seconds: default_assertion_lifetime(),
            clock_skew_seconds: default_clock_skew(),
        }
    }
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedServiceProfile {
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    /// Pins for selected requirement handles. A service may publish other
    /// definitions without changing the meaning of this relying procedure.
    #[serde(default)]
    pub definitions: BTreeMap<String, ExpectedDefinitionProfile>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedDefinitionProfile {
    pub configuration_revision: String,
    pub evidence_type: String,
    pub purpose: String,
    pub assurance_profile: registry_evidence_verifier::AssuranceProfile,
    pub response_format: EvidenceResponseFormat,
}

/// The token-request parameters a profile fixes ahead of discovery.
///
/// `client_assertion_audience` is the authorization server's issuer
/// identifier, the sole audience RFC 10070 section 4 allows on the client's
/// authentication JWT; `resource` is the RFC 8707 resource indicator the
/// resulting token's audience must name. They answer different questions and
/// are never substituted for one another, and neither is the
/// response-verification `expected.audience`, which describes the Evidence
/// assertion's audience instead.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OauthProfile {
    pub client_assertion_audience: String,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

impl OauthProfile {
    /// The members the profile itself can check ahead of the provider's own
    /// construction-time validation: shapes, bounds, and the scope-token
    /// grammar, so a mis-authored profile fails at load rather than at the
    /// first token request.
    pub fn validate(&self) -> Result<(), EvidenceClientError> {
        let valid = valid_expected_identity(&self.client_assertion_audience)
            && self.resource.as_deref().is_none_or(|value| {
                value.len() <= MAXIMUM_PROFILE_REFERENCE_BYTES && valid_resource_uri(value)
            })
            && self.scopes.as_ref().is_none_or(|scopes| {
                !scopes.is_empty()
                    && scopes.len() <= registry_platform_httputil::MAXIMUM_REQUESTED_SCOPES
                    && scopes.iter().all(|scope| {
                        !scope.is_empty()
                            && scope.len()
                                <= registry_platform_httputil::MAXIMUM_REQUESTED_SCOPE_BYTES
                            && registry_platform_httputil::valid_scope_token(scope)
                    })
                    && scopes
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == scopes.len()
            });
        if valid {
            Ok(())
        } else {
            Err(profile_error())
        }
    }
}

pub(crate) fn profile_error() -> EvidenceClientError {
    EvidenceClientError::configuration("the client profile is invalid or unavailable")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// The strict fetch policy judges an IPv4-mapped IPv6 literal as the IPv4
    /// address it carries, so a mapped private or loopback address is refused
    /// and a mapped public address is not.
    #[test]
    fn strict_fetch_judges_an_ipv4_mapped_literal_as_its_ipv4_address() {
        for (origin, refused) in [
            ("https://[::ffff:127.0.0.1]/", true),
            ("https://[::ffff:10.0.0.1]/", true),
            ("https://[::ffff:169.254.169.254]/", true),
            ("https://[::ffff:8.8.8.8]/", false),
            ("https://[2001:4860:4860::8888]/", false),
            ("https://[::1]/", true),
        ] {
            let url = url::Url::parse(origin).expect("the origin parses");
            assert_eq!(
                strict_fetch_refuses_literal_origin(&url),
                refused,
                "{origin}"
            );
        }
    }

    #[test]
    fn secret_reference_debug_is_redacted() {
        let reference = PrivateKeyReference::File {
            path: PathBuf::from("/secret/canary.jwk"),
        };
        assert!(!format!("{reference:?}").contains("canary"));
        assert!(!format!(
            "{:?}",
            TrustProfile::PinnedJwks {
                file: PathBuf::from("/secret/canary.jwks")
            }
        )
        .contains("canary"));
        assert!(!format!(
            "{:?}",
            ContractsProfile::Reviewed {
                file: PathBuf::from("/secret/canary-contracts.json")
            }
        )
        .contains("canary"));
    }

    fn stated_oauth() -> OauthProfile {
        OauthProfile {
            client_assertion_audience: "https://issuer.example.org".to_owned(),
            resource: None,
            scopes: None,
        }
    }

    #[test]
    fn profile_is_closed_and_cache_is_bounded() {
        let json = r#"{"apiVersion":"id.registrystack.org/formats/evidence/client-profile/v1","kind":"EvidenceClientProfile","baseUrl":"https://evidence.example.org","clientId":"client","privateKey":{"type":"environment","variable":"EVIDENCE_KEY"},"trust":{"type":"https-discovery"},"contracts":{"type":"published"},"verification":{},"oauth":{"clientAssertionAudience":"https://issuer.example.org"}}"#;
        let profile: EvidenceClientProfile = serde_json::from_str(json).expect("profile parses");
        profile.validate().expect("profile validates");
        let widened = json.replace("\"clientId\"", "\"serverSecret\":true,\"clientId\"");
        assert!(serde_json::from_str::<EvidenceClientProfile>(&widened).is_err());

        let excessive_lifetime = json.replace(
            "\"verification\":{}",
            "\"verification\":{\"maximumAssertionLifetimeSeconds\":31536001}",
        );
        let profile: EvidenceClientProfile =
            serde_json::from_str(&excessive_lifetime).expect("profile parses");
        assert!(profile.validate().is_err());
    }

    #[test]
    fn profile_origin_must_use_its_exact_canonical_serialization() {
        let profile = |base_url: &str| EvidenceClientProfile {
            api_version: EVIDENCE_CLIENT_PROFILE_API_VERSION.to_owned(),
            kind: EVIDENCE_CLIENT_PROFILE_KIND.to_owned(),
            base_url: base_url.to_owned(),
            client_id: "client".to_owned(),
            private_key: PrivateKeyReference::Environment {
                variable: "EVIDENCE_KEY".to_owned(),
            },
            trust: TrustProfile::HttpsDiscovery,
            contracts: ContractsProfile::Published,
            verification: VerificationProfile::default(),
            maximum_metadata_cache_seconds: DEFAULT_METADATA_CACHE_SECONDS,
            expected: ExpectedServiceProfile::default(),
            oauth: stated_oauth(),
            origin_directory: None,
        };
        profile("https://evidence.example.org")
            .validate()
            .expect("canonical origin");
        for rejected in [
            "https://EVIDENCE.example.org",
            "https://evidence.example.org:443",
            "https://evidence.example.org/",
        ] {
            assert!(profile(rejected).validate().is_err(), "{rejected}");
        }
    }

    /// The `oauth` object fixes the token request's assertion audience and,
    /// when stated, its resource and scopes. It validates against the same
    /// grammar the provider enforces, so a mis-authored profile fails at
    /// load, and a profile without it is refused.
    #[test]
    fn the_oauth_object_validates_and_round_trips() {
        let base = r#"{"apiVersion":"id.registrystack.org/formats/evidence/client-profile/v1","kind":"EvidenceClientProfile","baseUrl":"https://evidence.example.org","clientId":"client","privateKey":{"type":"environment","variable":"EVIDENCE_KEY"}}"#;
        // `base` closes the profile object, so splice the oauth object in
        // before its closing brace rather than appending after it.
        let members = |oauth: &str| {
            let mut value = base.to_owned();
            value.pop();
            value.push_str(",\"oauth\":");
            value.push_str(oauth);
            value.push('}');
            value
        };
        let profile = EvidenceClientProfile::from_slice(
            members(
                r#"{"clientAssertionAudience":"https://issuer.example.org","resource":"urn:registry:evidence","scopes":["evidence:invoke"]}"#,
            )
            .as_bytes(),
        )
        .expect("the oauth object validates");
        assert_eq!(
            profile.oauth.resource,
            Some("urn:registry:evidence".to_owned())
        );
        assert!(serde_json::to_string(&profile)
            .expect("the profile serializes")
            .contains("\"oauth\""));
        assert!(
            EvidenceClientProfile::from_slice(base.as_bytes()).is_err(),
            "a profile without an oauth object states no assertion audience"
        );

        for rejected in [
            // A resource with a fragment or userinfo is not an RFC 8707
            // resource indicator.
            r#"{"clientAssertionAudience":"https://issuer.example.org","resource":"urn:registry:evidence#fragment"}"#,
            r#"{"clientAssertionAudience":"https://issuer.example.org","resource":"https://user:pw@registry.example.org"}"#,
            // Preserve the authored resource bytes. URL parsing would trim
            // whitespace or percent-encode Unicode before validation.
            r#"{"clientAssertionAudience":"https://issuer.example.org","resource":" https://registry.example.org"}"#,
            r#"{"clientAssertionAudience":"https://issuer.example.org","resource":"https://registry.example.org/résumé"}"#,
            // Scopes are RFC 6749 scope-tokens, stated at least once, without
            // repetition.
            r#"{"clientAssertionAudience":"https://issuer.example.org","scopes":[]}"#,
            r#"{"clientAssertionAudience":"https://issuer.example.org","scopes":[""]}"#,
            r#"{"clientAssertionAudience":"https://issuer.example.org","scopes":["records:read","records:read"]}"#,
            r#"{"clientAssertionAudience":"https://issuer.example.org","scopes":["re c"]}"#,
            // An empty assertion audience is never useful, and an absent one
            // leaves the assertion addressed to no issuer.
            r#"{"clientAssertionAudience":""}"#,
            r#"{"resource":"urn:registry:evidence"}"#,
        ] {
            assert!(
                EvidenceClientProfile::from_slice(members(rejected).as_bytes()).is_err(),
                "accepted: {}",
                members(rejected)
            );
        }
    }

    #[test]
    fn strict_profiles_refuse_literal_origins_the_fetch_policy_will_deny() {
        let profile = |base_url: &str, trust: TrustProfile| EvidenceClientProfile {
            api_version: EVIDENCE_CLIENT_PROFILE_API_VERSION.to_owned(),
            kind: EVIDENCE_CLIENT_PROFILE_KIND.to_owned(),
            base_url: base_url.to_owned(),
            client_id: "client".to_owned(),
            private_key: PrivateKeyReference::Environment {
                variable: "EVIDENCE_KEY".to_owned(),
            },
            trust,
            contracts: ContractsProfile::Published,
            verification: VerificationProfile::default(),
            maximum_metadata_cache_seconds: DEFAULT_METADATA_CACHE_SECONDS,
            expected: ExpectedServiceProfile::default(),
            oauth: stated_oauth(),
            origin_directory: None,
        };

        for base_url in [
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://169.254.1.1",
            "https://169.254.169.254",
            "https://100.100.100.200",
            "https://[::1]",
            "https://[fd00::1]",
            "https://[fe80::1]",
            "https://[fd00:ec2::254]",
        ] {
            assert!(
                profile(base_url, TrustProfile::HttpsDiscovery)
                    .validate()
                    .is_err(),
                "HTTPS discovery accepted {base_url}"
            );
            assert!(
                profile(
                    base_url,
                    TrustProfile::PinnedJwks {
                        file: PathBuf::from("trust/evidence.jwks"),
                    },
                )
                .validate()
                .is_err(),
                "pinned-JWKS discovery accepted {base_url}"
            );
        }

        profile(
            "http://127.0.0.1:8080",
            TrustProfile::LocalLoopbackDiscovery,
        )
        .validate()
        .expect("the explicit local-loopback profile remains available");
    }

    #[test]
    fn expected_service_identities_are_bounded_absolute_uris() {
        let profile = |expected: ExpectedServiceProfile| EvidenceClientProfile {
            api_version: EVIDENCE_CLIENT_PROFILE_API_VERSION.to_owned(),
            kind: EVIDENCE_CLIENT_PROFILE_KIND.to_owned(),
            base_url: "https://evidence.example.org".to_owned(),
            client_id: "client".to_owned(),
            private_key: PrivateKeyReference::Environment {
                variable: "EVIDENCE_KEY".to_owned(),
            },
            trust: TrustProfile::HttpsDiscovery,
            contracts: ContractsProfile::Published,
            verification: VerificationProfile::default(),
            maximum_metadata_cache_seconds: DEFAULT_METADATA_CACHE_SECONDS,
            expected,
            oauth: stated_oauth(),
            origin_directory: None,
        };
        profile(ExpectedServiceProfile {
            audience: Some("urn:example:audience".to_owned()),
            issuer: Some("https://issuer.example.org".to_owned()),
            provider: Some("urn:example:provider".to_owned()),
            ..ExpectedServiceProfile::default()
        })
        .validate()
        .expect("bounded expected identities");

        for rejected in [
            ExpectedServiceProfile {
                audience: Some("not-a-uri".to_owned()),
                ..ExpectedServiceProfile::default()
            },
            ExpectedServiceProfile {
                issuer: Some(format!(
                    "urn:{}",
                    "a".repeat(MAXIMUM_URI_IDENTITY_CHARS + 1 - "urn:".len())
                )),
                ..ExpectedServiceProfile::default()
            },
            ExpectedServiceProfile {
                provider: Some(String::new()),
                ..ExpectedServiceProfile::default()
            },
        ] {
            assert!(profile(rejected).validate().is_err());
        }
    }

    #[test]
    fn profile_artifact_references_are_bounded_and_closed_before_use() {
        let profile = |private_key, trust, contracts| EvidenceClientProfile {
            api_version: EVIDENCE_CLIENT_PROFILE_API_VERSION.to_owned(),
            kind: EVIDENCE_CLIENT_PROFILE_KIND.to_owned(),
            base_url: "https://evidence.example.org".to_owned(),
            client_id: "client".to_owned(),
            private_key,
            trust,
            contracts,
            verification: VerificationProfile::default(),
            maximum_metadata_cache_seconds: DEFAULT_METADATA_CACHE_SECONDS,
            expected: ExpectedServiceProfile::default(),
            oauth: stated_oauth(),
            origin_directory: None,
        };
        profile(
            PrivateKeyReference::File {
                path: PathBuf::from("keys/client.jwk"),
            },
            TrustProfile::PinnedJwks {
                file: PathBuf::from("trust/evidence.jwks"),
            },
            ContractsProfile::Reviewed {
                file: PathBuf::from("contracts/evidence.json"),
            },
        )
        .validate()
        .expect("bounded artifact references");

        for rejected in [
            profile(
                PrivateKeyReference::File {
                    path: PathBuf::new(),
                },
                TrustProfile::HttpsDiscovery,
                ContractsProfile::Published,
            ),
            profile(
                PrivateKeyReference::File {
                    path: PathBuf::from("a".repeat(MAXIMUM_PROFILE_REFERENCE_BYTES + 1)),
                },
                TrustProfile::HttpsDiscovery,
                ContractsProfile::Published,
            ),
            profile(
                PrivateKeyReference::Environment {
                    variable: "1INVALID".to_owned(),
                },
                TrustProfile::HttpsDiscovery,
                ContractsProfile::Published,
            ),
            profile(
                PrivateKeyReference::Environment {
                    variable: "A".repeat(MAXIMUM_ENVIRONMENT_VARIABLE_BYTES + 1),
                },
                TrustProfile::HttpsDiscovery,
                ContractsProfile::Published,
            ),
            profile(
                PrivateKeyReference::Environment {
                    variable: "EVIDENCE_KEY".to_owned(),
                },
                TrustProfile::PinnedJwks {
                    file: PathBuf::new(),
                },
                ContractsProfile::Published,
            ),
            profile(
                PrivateKeyReference::Environment {
                    variable: "EVIDENCE_KEY".to_owned(),
                },
                TrustProfile::HttpsDiscovery,
                ContractsProfile::Reviewed {
                    file: PathBuf::from("a".repeat(MAXIMUM_PROFILE_REFERENCE_BYTES + 1)),
                },
            ),
        ] {
            assert!(rejected.validate().is_err());
        }
    }

    #[test]
    fn profile_linked_files_are_bounded_before_their_contents_are_read() {
        let directory = tempfile::tempdir().expect("temporary directory");
        for (name, maximum) in [
            ("profile.json", MAXIMUM_PROFILE_BYTES),
            ("private.jwk", MAXIMUM_PRIVATE_KEY_BYTES),
            ("jwks.json", MAXIMUM_PINNED_JWKS_BYTES),
            ("contracts.json", MAXIMUM_REVIEWED_CONTRACTS_BYTES),
        ] {
            let path = directory.path().join(name);
            let file = File::create(&path).expect("bounded fixture");
            file.set_len(maximum + 1).expect("oversized sparse file");
            assert!(read_bounded_file(&path, maximum).is_err(), "{name}");
        }
    }

    /// A pinned key set is read once and trusted for the profile's life, so a
    /// repeated member is refused rather than resolved by position: a later
    /// `use` must not override an earlier one. The set level stays closed.
    #[test]
    fn a_pinned_key_set_file_refuses_repeated_and_misplaced_members() {
        let json = r#"{"apiVersion":"id.registrystack.org/formats/evidence/client-profile/v1","kind":"EvidenceClientProfile","baseUrl":"https://evidence.example.org","clientId":"client","privateKey":{"type":"environment","variable":"EVIDENCE_KEY"},"trust":{"type":"https-discovery"},"contracts":{"type":"published"},"verification":{},"oauth":{"clientAssertionAudience":"https://issuer.example.org"}}"#;
        let profile: EvidenceClientProfile = serde_json::from_str(json).expect("profile parses");
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("jwks.json");
        let key = r#""kty":"EC","crv":"P-256","alg":"ES256","kid":"k","x":"x","y":"y""#;
        for (document, accepted) in [
            (format!(r#"{{"keys":[{{{key},"use":"sig"}}]}}"#), true),
            (
                format!(r#"{{"keys":[{{{key},"use":"enc","use":"sig"}}]}}"#),
                false,
            ),
            (format!(r#"{{"keys":[{{{key}}}],"keys":[]}}"#), false),
            (
                format!(r#"{{"keys":[{{{key}}}],"revokedKeyIds":["k"]}}"#),
                false,
            ),
        ] {
            fs::write(&path, &document).expect("pinned key set fixture");
            assert_eq!(
                profile.load_pinned_jwks(&path).is_ok(),
                accepted,
                "{document}"
            );
        }
    }

    #[test]
    fn bounded_file_reader_accepts_the_limit_and_refuses_directories() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("bounded.json");
        fs::write(&path, vec![b'a'; 32]).expect("bounded fixture");
        assert_eq!(
            read_bounded_file(&path, 32).expect("exact limit"),
            vec![b'a'; 32]
        );
        assert!(read_bounded_file(directory.path(), 32).is_err());
    }
}

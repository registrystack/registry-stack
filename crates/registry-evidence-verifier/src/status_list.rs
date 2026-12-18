//! Token Status List (draft-ietf-oauth-status-list-22) codec and the pure
//! relying-party status check.
//!
//! The check takes the Status List Token bytes a caller already fetched; it
//! performs no I/O and reads no clock, so the verifier stays free of a network
//! stack (`sd-jwt-vc-profile.yaml`) and a caller supplies `now`. Every refusal
//! is a [`StatusUnavailable`] reason: only [`StatusOutcome::Valid`] means the
//! issuer vouched for the credential, and [`CredentialStatusPolicy`] decides
//! what an unavailable outcome means for a relying procedure.
//!
//! The profile is JWT only, ES256, 2 bits per entry. The codec also decodes 1,
//! 2, 4 and 8 bits so the draft's Appendix C vectors run against it.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, TimeZone, Utc};
use miniz_oxide::{
    deflate::compress_to_vec_zlib,
    inflate::{decompress_to_vec_zlib_with_limit, TINFLStatus},
};
use registry_platform_crypto::jws::{parse_compact_jws, CompactJws, JwsError, JwsLimits};
use registry_platform_crypto::{parse_json_strict, PublicJwk, SigningAlgorithm};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::verifier::VerificationError;

/// `typ` JOSE header of a Status List Token (SL 5.1).
pub const STATUS_LIST_JWT_TYP: &str = "statuslist+jwt";
/// Media type of a Status List Token, which a `typ` may also state in full.
pub const STATUS_LIST_JWT_MEDIA_TYPE: &str = "application/statuslist+jwt";
/// Bits per entry the profile requires.
pub const PROFILE_BITS: u8 = 2;
/// Entries in a profile list.
pub const PROFILE_LIST_ENTRIES: usize = 1 << 20;
/// Inflated size of a full profile list: 2^20 entries at 2 bits.
pub const PROFILE_MAX_INFLATED_BYTES: usize = PROFILE_LIST_ENTRIES * PROFILE_BITS as usize / 8;

const MAX_URI_BYTES: usize = 2048;
/// DEFLATE level the draft recommends (SL 4.1: the highest available).
const COMPRESSION_LEVEL: u8 = 10;

// ---------------------------------------------------------------------------
// Codec

/// A decoded Status List: a packed byte array of `bits`-wide entries, entry 0
/// in the least significant bits of byte 0 (SL 4.1, SL 11.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusList {
    bits: u8,
    bytes: Vec<u8>,
}

/// A list that cannot be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StatusListError {
    #[error("bits per entry must be 1, 2, 4 or 8, not {0}")]
    UnsupportedBits(u8),
    #[error("value {value} does not fit in {bits} bits")]
    ValueOutOfRange { bits: u8, value: u8 },
    #[error("the list inflates past the {limit} byte limit")]
    Oversize { limit: usize },
    #[error("the compressed list is not valid zlib data")]
    Corrupt,
}

fn check_bits(bits: u8) -> Result<(), StatusListError> {
    match bits {
        1 | 2 | 4 | 8 => Ok(()),
        other => Err(StatusListError::UnsupportedBits(other)),
    }
}

impl StatusList {
    /// Pack one value per entry. A final partial byte is padded with zeros.
    ///
    /// # Errors
    /// Refuses `bits` other than 1, 2, 4 or 8 and a value wider than `bits`.
    pub fn from_values(bits: u8, values: &[u8]) -> Result<Self, StatusListError> {
        check_bits(bits)?;
        let per_byte = usize::from(8 / bits);
        let mut bytes = vec![0_u8; values.len().div_ceil(per_byte)];
        for (index, value) in values.iter().enumerate() {
            if u16::from(*value) >> bits != 0 {
                return Err(StatusListError::ValueOutOfRange {
                    bits,
                    value: *value,
                });
            }
            let shift = (index % per_byte) * usize::from(bits);
            bytes[index / per_byte] |= value << shift;
        }
        Ok(Self { bits, bytes })
    }

    #[must_use]
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// The packed byte array, before compression.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Entries the byte array holds, including any padding entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len() * 8 / usize::from(self.bits)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The value of entry `index`, or `None` when it lies outside the list.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<u8> {
        if index >= self.len() {
            return None;
        }
        let per_byte = usize::from(8 / self.bits);
        let shift = (index % per_byte) * usize::from(self.bits);
        let mask = u8::try_from((1_u16 << self.bits) - 1).unwrap_or(u8::MAX);
        Some((self.bytes[index / per_byte] >> shift) & mask)
    }

    /// Every entry, one value per element.
    #[must_use]
    pub fn to_values(&self) -> Vec<u8> {
        (0..self.len())
            .filter_map(|index| self.get(index))
            .collect()
    }
}

/// Pack `values` and compress them as zlib-wrapped DEFLATE (SL 4.1).
///
/// # Errors
/// Refuses `bits` other than 1, 2, 4 or 8 and a value wider than `bits`.
pub fn encode(bits: u8, values: &[u8]) -> Result<Vec<u8>, StatusListError> {
    let list = StatusList::from_values(bits, values)?;
    Ok(compress_to_vec_zlib(list.as_bytes(), COMPRESSION_LEVEL))
}

/// Inflate and unpack a compressed list, never producing more than
/// `max_inflated_bytes` (SL 8.3 step 5 sets no bound of its own).
///
/// # Errors
/// Refuses unsupported `bits`, data that is not zlib, and data that inflates
/// past the cap.
pub fn decode(
    bits: u8,
    compressed: &[u8],
    max_inflated_bytes: usize,
) -> Result<StatusList, StatusListError> {
    check_bits(bits)?;
    match decompress_to_vec_zlib_with_limit(compressed, max_inflated_bytes) {
        Ok(bytes) => Ok(StatusList { bits, bytes }),
        Err(error) if error.status == TINFLStatus::HasMoreOutput => {
            Err(StatusListError::Oversize {
                limit: max_inflated_bytes,
            })
        }
        Err(_) => Err(StatusListError::Corrupt),
    }
}

// ---------------------------------------------------------------------------
// Reference

/// The `status.status_list` claim of a credential (SL 6.2): where the list
/// lives and which entry describes the credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReference {
    uri: String,
    idx: u64,
}

/// A credential status claim that does not follow SL 6.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StatusReferenceError {
    #[error("the status claim is not an object with a status_list object")]
    MissingStatusList,
    #[error("the status_list object carries members other than idx and uri")]
    UnexpectedMember,
    #[error("idx is not a non-negative integer")]
    InvalidIndex,
    #[error("uri is not an https URL")]
    InvalidUri,
    #[error("uri is not on the origin of the credential's iss")]
    OriginMismatch,
}

impl StatusReference {
    /// # Errors
    /// Refuses a `uri` that is not an https URL.
    pub fn new(uri: impl Into<String>, idx: u64) -> Result<Self, StatusReferenceError> {
        let uri = uri.into();
        if !is_https_uri(&uri) {
            return Err(StatusReferenceError::InvalidUri);
        }
        Ok(Self { uri, idx })
    }

    /// Read the reference from a credential's `status` claim.
    ///
    /// # Errors
    /// Refuses a claim without a `status_list` object, extra `status_list`
    /// members, a missing or non-integer `idx`, and a missing or non-https
    /// `uri`.
    pub fn from_status_claim(status: &Value) -> Result<Self, StatusReferenceError> {
        let list = status
            .get("status_list")
            .and_then(Value::as_object)
            .ok_or(StatusReferenceError::MissingStatusList)?;
        if list.keys().any(|key| key != "idx" && key != "uri") {
            return Err(StatusReferenceError::UnexpectedMember);
        }
        let idx = list
            .get("idx")
            .and_then(Value::as_u64)
            .ok_or(StatusReferenceError::InvalidIndex)?;
        let uri = list
            .get("uri")
            .and_then(Value::as_str)
            .ok_or(StatusReferenceError::InvalidUri)?;
        Self::new(uri, idx)
    }

    /// Read the reference from the `status` claim of a credential whose
    /// issuer is `iss`, refusing a list on any other origin (scheme, host and
    /// port), as `status-list-profile.yaml` requires.
    ///
    /// # Errors
    /// Everything [`Self::from_status_claim`] refuses, and a `uri` whose origin
    /// differs from the origin of `iss`, including any `iss` that is not an
    /// https URL.
    pub fn for_credential(status: &Value, iss: &str) -> Result<Self, StatusReferenceError> {
        let reference = Self::from_status_claim(status)?;
        match (https_origin(&reference.uri), https_origin(iss)) {
            (Some(list), Some(issuer)) if list == issuer => Ok(reference),
            _ => Err(StatusReferenceError::OriginMismatch),
        }
    }

    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Whether `url` has the same origin as the list `uri`: the check a
    /// fetcher repeats on the URL it is about to request.
    #[must_use]
    pub fn same_origin_as(&self, url: &str) -> bool {
        matches!(
            (https_origin(&self.uri), https_origin(url)),
            (Some(list), Some(other)) if list == other
        )
    }

    #[must_use]
    pub fn idx(&self) -> u64 {
        self.idx
    }
}

/// An https URL with a host, no userinfo, no fragment, and only printable
/// ASCII, so a status host cannot be disguised by the parser a caller later
/// feeds the string to.
fn is_https_uri(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("https://") else {
        return false;
    };
    if uri.len() > MAX_URI_BYTES || !uri.bytes().all(|byte| (0x21..0x7f).contains(&byte)) {
        return false;
    }
    if rest.contains('#') {
        return false;
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    !authority.is_empty() && !authority.contains('@') && !authority.starts_with(':')
}

/// The origin of an https URL as RFC 6454 compares it: the host in lower case
/// and the port, 443 when none is written. `None` for anything that is not a
/// plain https URL or whose port is not a decimal number.
fn https_origin(uri: &str) -> Option<(String, u16)> {
    if !is_https_uri(uri) {
        return None;
    }
    let rest = uri.strip_prefix("https://")?;
    let authority = rest.split(['/', '?']).next()?;
    // An IPv6 literal carries colons of its own, so the port follows its
    // closing bracket.
    let (host, port) = match authority.strip_prefix('[') {
        Some(_) => {
            let (host, after) = authority.split_at(authority.find(']')? + 1);
            (host, port_of(after)?)
        }
        None => match authority.find(':') {
            Some(colon) => (&authority[..colon], port_of(&authority[colon..])?),
            None => (authority, 443),
        },
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

/// The port an authority writes after its host: 443 when nothing follows,
/// otherwise `:` and a decimal number. An empty port is refused rather than
/// read as the default.
fn port_of(after_host: &str) -> Option<u16> {
    if after_host.is_empty() {
        return Some(443);
    }
    let digits = after_host.strip_prefix(':')?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

// ---------------------------------------------------------------------------
// Policy

/// The relying party's bounds on an untrusted Status List Token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusPolicy {
    max_token_bytes: usize,
    min_ttl_seconds: u64,
    max_ttl_seconds: u64,
    max_expiry_horizon_seconds: u64,
}

/// A policy bound outside the range the verifier accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StatusPolicyError {
    #[error("the token size bound must be between 1 and {MAX_TOKEN_BYTES_LIMIT} bytes")]
    TokenBytes,
    #[error(
        "the ttl bounds must satisfy 1 <= minimum <= maximum <= {MAX_TTL_LIMIT_SECONDS} seconds"
    )]
    Ttl,
    #[error("the expiry horizon must be between 1 and {MAX_HORIZON_LIMIT_SECONDS} seconds")]
    ExpiryHorizon,
}

const MAX_TOKEN_BYTES_LIMIT: usize = 4 * 1024 * 1024;
const MAX_TTL_LIMIT_SECONDS: u64 = 7 * 86_400;
const MAX_HORIZON_LIMIT_SECONDS: u64 = 30 * 86_400;

impl StatusPolicy {
    /// Compressed token at most 1 MiB, `ttl` clamped to 60 s through 24 h,
    /// `exp` honoured at most 7 days after `iat`.
    pub const DEFAULT_MAX_TOKEN_BYTES: usize = 1_048_576;
    pub const DEFAULT_MIN_TTL_SECONDS: u64 = 60;
    pub const DEFAULT_MAX_TTL_SECONDS: u64 = 86_400;
    pub const DEFAULT_MAX_EXPIRY_HORIZON_SECONDS: u64 = 7 * 86_400;

    /// # Errors
    /// Refuses a zero or excessive token bound, a ttl range that is empty,
    /// zero or excessive, and a zero or excessive expiry horizon.
    pub fn new(
        max_token_bytes: usize,
        min_ttl_seconds: u64,
        max_ttl_seconds: u64,
        max_expiry_horizon_seconds: u64,
    ) -> Result<Self, StatusPolicyError> {
        if !(1..=MAX_TOKEN_BYTES_LIMIT).contains(&max_token_bytes) {
            return Err(StatusPolicyError::TokenBytes);
        }
        if min_ttl_seconds == 0
            || min_ttl_seconds > max_ttl_seconds
            || max_ttl_seconds > MAX_TTL_LIMIT_SECONDS
        {
            return Err(StatusPolicyError::Ttl);
        }
        if !(1..=MAX_HORIZON_LIMIT_SECONDS).contains(&max_expiry_horizon_seconds) {
            return Err(StatusPolicyError::ExpiryHorizon);
        }
        Ok(Self {
            max_token_bytes,
            min_ttl_seconds,
            max_ttl_seconds,
            max_expiry_horizon_seconds,
        })
    }

    #[must_use]
    pub fn max_token_bytes(&self) -> usize {
        self.max_token_bytes
    }

    #[must_use]
    pub fn min_ttl_seconds(&self) -> u64 {
        self.min_ttl_seconds
    }

    #[must_use]
    pub fn max_ttl_seconds(&self) -> u64 {
        self.max_ttl_seconds
    }

    #[must_use]
    pub fn max_expiry_horizon_seconds(&self) -> u64 {
        self.max_expiry_horizon_seconds
    }
}

impl Default for StatusPolicy {
    fn default() -> Self {
        Self {
            max_token_bytes: Self::DEFAULT_MAX_TOKEN_BYTES,
            min_ttl_seconds: Self::DEFAULT_MIN_TTL_SECONDS,
            max_ttl_seconds: Self::DEFAULT_MAX_TTL_SECONDS,
            max_expiry_horizon_seconds: Self::DEFAULT_MAX_EXPIRY_HORIZON_SECONDS,
        }
    }
}

// ---------------------------------------------------------------------------
// Relying-procedure decision

/// What an unavailable status does to a credential under a version 2
/// verification policy (`credentialStatus.whenUnavailable`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WhenUnavailable {
    /// Refuse the credential. The default.
    #[default]
    Refuse,
    /// Accept the credential and report its status as unavailable, never as
    /// valid.
    Accept,
}

/// The `credentialStatus` member of a version 2 verification policy: how a
/// credential that carries a status reference is judged.
///
/// Suspended and revoked always refuse; only an unavailable status is the
/// relying procedure's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialStatusPolicy {
    when_unavailable: WhenUnavailable,
    list: StatusPolicy,
}

impl CredentialStatusPolicy {
    /// Largest status list token a policy reads by default, in bytes.
    pub const DEFAULT_MAXIMUM_LIST_BYTES: u64 = StatusPolicy::DEFAULT_MAX_TOKEN_BYTES as u64;
    /// Largest `maximumListBytes` a policy may state.
    pub const MAXIMUM_LIST_BYTES_LIMIT: u64 = MAX_TOKEN_BYTES_LIMIT as u64;

    /// # Errors
    /// Refuses a `maximum_list_bytes` outside 1 through
    /// [`Self::MAXIMUM_LIST_BYTES_LIMIT`].
    pub fn new(
        when_unavailable: WhenUnavailable,
        maximum_list_bytes: u64,
    ) -> Result<Self, StatusPolicyError> {
        let bytes =
            usize::try_from(maximum_list_bytes).map_err(|_| StatusPolicyError::TokenBytes)?;
        let defaults = StatusPolicy::default();
        Ok(Self {
            when_unavailable,
            list: StatusPolicy::new(
                bytes,
                defaults.min_ttl_seconds(),
                defaults.max_ttl_seconds(),
                defaults.max_expiry_horizon_seconds(),
            )?,
        })
    }

    #[must_use]
    pub fn when_unavailable(&self) -> WhenUnavailable {
        self.when_unavailable
    }

    /// Largest status list token read, in bytes. A fetcher reads no further.
    #[must_use]
    pub fn maximum_list_bytes(&self) -> usize {
        self.list.max_token_bytes()
    }

    /// Evaluate one credential's status from the list token, or from its
    /// absence. Pure: the caller fetched the bytes, or could not, and supplies
    /// `now`. `issuer_keys` are the keys pinned for the credential itself.
    #[must_use]
    pub fn evaluate(
        &self,
        reference: &StatusReference,
        token: Option<&[u8]>,
        issuer_keys: &[PublicJwk],
        now: DateTime<Utc>,
    ) -> StatusOutcome {
        match token {
            None => StatusOutcome::Unavailable(StatusUnavailable::NotFetched),
            Some(bytes) => check_status(reference, bytes, issuer_keys, now, &self.list),
        }
    }

    /// The relying procedure's decision on one outcome. Suspended and revoked
    /// always refuse; unavailable refuses unless the policy accepts it.
    ///
    /// # Errors
    /// [`VerificationError::Status`] for every refused outcome.
    pub fn decide(&self, outcome: StatusOutcome) -> Result<(), VerificationError> {
        match outcome {
            StatusOutcome::Valid => Ok(()),
            StatusOutcome::Unavailable(_) if self.when_unavailable == WhenUnavailable::Accept => {
                Ok(())
            }
            StatusOutcome::Suspended | StatusOutcome::Revoked | StatusOutcome::Unavailable(_) => {
                Err(VerificationError::Status)
            }
        }
    }
}

impl Default for CredentialStatusPolicy {
    fn default() -> Self {
        Self {
            when_unavailable: WhenUnavailable::Refuse,
            list: StatusPolicy::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Check

/// What the status list says about a credential, in the profile's public
/// words. Only `Valid` means the issuer vouched for the credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusOutcome {
    /// Entry value 0x00.
    Valid,
    /// Entry value 0x02.
    Suspended,
    /// Entry value 0x01, which the draft calls INVALID, or any value Evidence
    /// never writes.
    Revoked,
    /// No list was available, or it could not be trusted or read; the reason
    /// says why. Never a statement that the credential is valid.
    Unavailable(StatusUnavailable),
}

impl StatusOutcome {
    /// The stable lower-case word the operator commands print and the
    /// bindings carry: `valid`, `suspended`, `revoked` or `unavailable`.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
            Self::Unavailable(_) => "unavailable",
        }
    }
}

/// Why a Status List Token yielded no statement about the credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StatusUnavailable {
    #[error("no status list token could be obtained")]
    NotFetched,
    #[error("the status list is not an https URL on the origin of the credential's iss")]
    ListOrigin,
    #[error("the status list token exceeds the size bound")]
    TokenTooLarge,
    #[error("the status list token is not a compact JWS")]
    MalformedToken,
    #[error("the JOSE typ is not statuslist+jwt")]
    WrongType,
    #[error("the JOSE alg is not ES256")]
    UnsupportedAlgorithm,
    #[error("the JOSE header carries a critical parameter")]
    UnsupportedCriticalHeader,
    #[error("no pinned issuer key matches the token")]
    UnknownKey,
    #[error("the signature does not verify under a pinned issuer key")]
    BadSignature,
    #[error("the token claims are malformed")]
    MalformedClaims,
    #[error("sub does not equal the credential's status list uri")]
    SubjectMismatch,
    #[error("iat is missing or not an integer")]
    MissingIssuedAt,
    #[error("exp is missing or not an integer")]
    MissingExpiry,
    #[error("the token has expired")]
    Expired,
    #[error("the status list does not use 2 bits per entry")]
    UnsupportedBits,
    #[error("the status list is missing or malformed")]
    MalformedList,
    #[error("the status list inflates past the profile maximum")]
    ListTooLarge,
    #[error("idx lies outside the status list")]
    IndexOutOfBounds,
}

/// The outcome plus what a caching client needs: the clamped `ttl` and the
/// instant the token stops being honoured. Both are `None` when the token was
/// refused before they could be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusReport {
    pub outcome: StatusOutcome,
    /// `ttl` clamped to the policy range; the policy maximum when absent.
    pub ttl_seconds: Option<u64>,
    /// The earlier of `exp` and `iat` plus the policy horizon.
    pub honoured_until: Option<DateTime<Utc>>,
}

/// Evaluate the credential's status against a fetched Status List Token.
///
/// See [`check_status_report`] for the same check with the cache hints.
#[must_use]
pub fn check_status(
    reference: &StatusReference,
    token_bytes: &[u8],
    issuer_keys: &[PublicJwk],
    now: DateTime<Utc>,
    policy: &StatusPolicy,
) -> StatusOutcome {
    check_status_report(reference, token_bytes, issuer_keys, now, policy).outcome
}

/// Evaluate the credential's status and report the cache hints, following SL
/// 8.3 with the JOSE `typ` first. Pure: the caller fetches the token and
/// supplies `now`.
#[must_use]
pub fn check_status_report(
    reference: &StatusReference,
    token_bytes: &[u8],
    issuer_keys: &[PublicJwk],
    now: DateTime<Utc>,
    policy: &StatusPolicy,
) -> StatusReport {
    let mut hints = Hints::default();
    let outcome = match evaluate(reference, token_bytes, issuer_keys, now, policy, &mut hints) {
        Ok(outcome) => outcome,
        Err(reason) => StatusOutcome::Unavailable(reason),
    };
    StatusReport {
        outcome,
        ttl_seconds: hints.ttl_seconds,
        honoured_until: hints.honoured_until,
    }
}

#[derive(Default)]
struct Hints {
    ttl_seconds: Option<u64>,
    honoured_until: Option<DateTime<Utc>>,
}

fn evaluate(
    reference: &StatusReference,
    token_bytes: &[u8],
    issuer_keys: &[PublicJwk],
    now: DateTime<Utc>,
    policy: &StatusPolicy,
    hints: &mut Hints,
) -> Result<StatusOutcome, StatusUnavailable> {
    if token_bytes.len() > policy.max_token_bytes {
        return Err(StatusUnavailable::TokenTooLarge);
    }
    let token = std::str::from_utf8(token_bytes).map_err(|_| StatusUnavailable::MalformedToken)?;
    // The policy bound is the one size ceiling, so no segment is capped below it.
    let limits = JwsLimits {
        max_compact_bytes: policy.max_token_bytes,
        max_header_bytes: policy.max_token_bytes,
        max_payload_bytes: policy.max_token_bytes,
    };
    let jws = parse_compact_jws(token, &limits).map_err(|error| match error {
        JwsError::TooLarge => StatusUnavailable::TokenTooLarge,
        JwsError::UnsupportedHeader => StatusUnavailable::UnsupportedCriticalHeader,
        _ => StatusUnavailable::MalformedToken,
    })?;

    let header = jws.header();
    if !header
        .get("typ")
        .and_then(Value::as_str)
        .is_some_and(is_status_list_typ)
    {
        return Err(StatusUnavailable::WrongType);
    }
    if header.get("alg").and_then(Value::as_str) != Some("ES256") {
        return Err(StatusUnavailable::UnsupportedAlgorithm);
    }
    let payload = verified_payload(&jws, issuer_keys)?;

    // Claims are read only after the signature verifies.
    let claims = match parse_json_strict(payload) {
        Ok(Value::Object(members)) => members,
        _ => return Err(StatusUnavailable::MalformedClaims),
    };
    if claims.get("sub").and_then(Value::as_str) != Some(reference.uri()) {
        return Err(StatusUnavailable::SubjectMismatch);
    }
    let issued_at = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or(StatusUnavailable::MissingIssuedAt)?;
    let expires_at = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(StatusUnavailable::MissingExpiry)?;

    let horizon = i64::try_from(policy.max_expiry_horizon_seconds).unwrap_or(i64::MAX);
    let honoured_until = expires_at.min(issued_at.saturating_add(horizon));
    hints.honoured_until = Utc.timestamp_opt(honoured_until, 0).single();
    hints.ttl_seconds = Some(clamped_ttl(&claims, policy)?);
    if now.timestamp() >= honoured_until {
        return Err(StatusUnavailable::Expired);
    }

    let list = decode_list(&claims)?;
    let value = usize::try_from(reference.idx())
        .ok()
        .and_then(|index| list.get(index))
        .ok_or(StatusUnavailable::IndexOutOfBounds)?;
    Ok(match value {
        0 => StatusOutcome::Valid,
        2 => StatusOutcome::Suspended,
        _ => StatusOutcome::Revoked,
    })
}

/// RFC 7515 section 4.1.9: a `typ` names a media type, compared without
/// regard to letter case, and may omit the `application/` prefix.
fn is_status_list_typ(typ: &str) -> bool {
    typ.eq_ignore_ascii_case(STATUS_LIST_JWT_TYP)
        || typ.eq_ignore_ascii_case(STATUS_LIST_JWT_MEDIA_TYPE)
}

/// The payload of a token whose signature verifies under a pinned issuer key.
///
/// A token that names a `kid` is checked against the pinned keys carrying that
/// `kid`; one that names none is checked against every pinned ES256 key.
fn verified_payload<'a>(
    jws: &'a CompactJws<'_>,
    issuer_keys: &[PublicJwk],
) -> Result<&'a [u8], StatusUnavailable> {
    let kid = match jws.header().get("kid") {
        None => None,
        Some(Value::String(kid)) => Some(kid.as_str()),
        Some(_) => return Err(StatusUnavailable::MalformedToken),
    };
    let mut candidates = issuer_keys
        .iter()
        .filter(|key| key.algorithm().ok() == Some(SigningAlgorithm::Es256))
        .filter(|key| kid.is_none() || key.kid.as_deref() == kid)
        .peekable();
    if candidates.peek().is_none() {
        return Err(StatusUnavailable::UnknownKey);
    }
    candidates
        .find_map(|key| jws.verify(key, &[SigningAlgorithm::Es256]).ok())
        .ok_or(StatusUnavailable::BadSignature)
}

fn clamped_ttl(
    claims: &Map<String, Value>,
    policy: &StatusPolicy,
) -> Result<u64, StatusUnavailable> {
    match claims.get("ttl") {
        None => Ok(policy.max_ttl_seconds),
        Some(value) => match value.as_u64() {
            Some(ttl) if ttl > 0 => Ok(ttl.clamp(policy.min_ttl_seconds, policy.max_ttl_seconds)),
            _ => Err(StatusUnavailable::MalformedClaims),
        },
    }
}

fn decode_list(claims: &Map<String, Value>) -> Result<StatusList, StatusUnavailable> {
    let list = claims
        .get("status_list")
        .and_then(Value::as_object)
        .ok_or(StatusUnavailable::MalformedList)?;
    let bits = list.get("bits").ok_or(StatusUnavailable::MalformedList)?;
    if bits.as_u64() != Some(u64::from(PROFILE_BITS)) {
        return Err(StatusUnavailable::UnsupportedBits);
    }
    let compressed = list
        .get("lst")
        .and_then(Value::as_str)
        .and_then(|lst| URL_SAFE_NO_PAD.decode(lst).ok())
        .ok_or(StatusUnavailable::MalformedList)?;
    decode(PROFILE_BITS, &compressed, PROFILE_MAX_INFLATED_BYTES).map_err(|error| match error {
        StatusListError::Oversize { .. } => StatusUnavailable::ListTooLarge,
        _ => StatusUnavailable::MalformedList,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_value_wider_than_the_bits_is_refused() {
        assert_eq!(
            StatusList::from_values(2, &[0, 4]),
            Err(StatusListError::ValueOutOfRange { bits: 2, value: 4 })
        );
        assert!(StatusList::from_values(8, &[255]).is_ok());
        assert_eq!(
            encode(1, &[2]),
            Err(StatusListError::ValueOutOfRange { bits: 1, value: 2 })
        );
    }

    #[test]
    fn unsupported_bits_are_refused_by_both_directions() {
        for bits in [0, 3, 5, 16] {
            assert_eq!(
                encode(bits, &[0]),
                Err(StatusListError::UnsupportedBits(bits))
            );
            assert_eq!(
                decode(bits, &[], 8),
                Err(StatusListError::UnsupportedBits(bits))
            );
        }
    }

    #[test]
    fn corrupt_compressed_data_is_refused() {
        assert_eq!(decode(2, b"not zlib", 64), Err(StatusListError::Corrupt));
        assert_eq!(decode(2, &[], 64), Err(StatusListError::Corrupt));
    }

    #[test]
    fn a_partial_final_byte_pads_with_valid_entries() {
        let list = StatusList::from_values(2, &[1, 2, 3]).expect("list builds");
        assert_eq!(list.len(), 4);
        assert_eq!(list.to_values(), vec![1, 2, 3, 0]);
        assert_eq!(list.get(4), None);
        assert!(!list.is_empty());
    }

    #[test]
    fn the_reference_is_read_from_the_status_claim() {
        let status = json!({"status_list": {"idx": 412, "uri": "https://s.example/lists/1"}});
        let reference = StatusReference::from_status_claim(&status).expect("reference parses");
        assert_eq!(reference.idx(), 412);
        assert_eq!(reference.uri(), "https://s.example/lists/1");
    }

    #[test]
    fn a_malformed_status_claim_is_refused_with_a_typed_error() {
        let uri = "https://s.example/lists/1";
        let cases = [
            (json!(null), StatusReferenceError::MissingStatusList),
            (json!({}), StatusReferenceError::MissingStatusList),
            (
                json!({"status_list": "x"}),
                StatusReferenceError::MissingStatusList,
            ),
            (
                json!({"status_list": {"idx": 1, "uri": uri, "extra": 1}}),
                StatusReferenceError::UnexpectedMember,
            ),
            (
                json!({"status_list": {"uri": uri}}),
                StatusReferenceError::InvalidIndex,
            ),
            (
                json!({"status_list": {"idx": -1, "uri": uri}}),
                StatusReferenceError::InvalidIndex,
            ),
            (
                json!({"status_list": {"idx": 1.5, "uri": uri}}),
                StatusReferenceError::InvalidIndex,
            ),
            (
                json!({"status_list": {"idx": "1", "uri": uri}}),
                StatusReferenceError::InvalidIndex,
            ),
            (
                json!({"status_list": {"idx": 1}}),
                StatusReferenceError::InvalidUri,
            ),
            (
                json!({"status_list": {"idx": 1, "uri": 7}}),
                StatusReferenceError::InvalidUri,
            ),
        ];
        for (status, expected) in cases {
            assert_eq!(
                StatusReference::from_status_claim(&status),
                Err(expected),
                "{status}"
            );
        }
    }

    #[test]
    fn only_plain_https_urls_are_references() {
        for good in [
            "https://s.example/lists/1",
            "https://s.example",
            "https://s.example:8443/a?b=c",
        ] {
            assert!(StatusReference::new(good, 0).is_ok(), "{good}");
        }
        for bad in [
            "http://s.example/lists/1",
            "ftp://s.example/lists/1",
            "https://",
            "https:///lists/1",
            "https://user@s.example/lists/1",
            "https://s.example/lists/1#frag",
            "https://s.example/a b",
            "https://s.example/\u{e9}",
            "/lists/1",
            "",
        ] {
            assert_eq!(
                StatusReference::new(bad, 0),
                Err(StatusReferenceError::InvalidUri),
                "{bad}"
            );
        }
        let long = format!("https://s.example/{}", "a".repeat(MAX_URI_BYTES));
        assert_eq!(
            StatusReference::new(long, 0),
            Err(StatusReferenceError::InvalidUri)
        );
    }

    #[test]
    fn a_reference_is_accepted_only_on_the_origin_of_iss() {
        let status = |uri: &str| json!({"status_list": {"idx": 7, "uri": uri}});
        for (uri, iss) in [
            ("https://e.example/status/v1/lists/a", "https://e.example"),
            ("https://e.example/status/v1/lists/a", "https://E.Example/"),
            ("https://e.example:443/lists/a", "https://e.example"),
            ("https://e.example:8443/lists/a", "https://e.example:8443/p"),
            ("https://[::1]:8443/lists/a", "https://[::1]:8443"),
        ] {
            let reference =
                StatusReference::for_credential(&status(uri), iss).expect("same origin");
            assert_eq!(reference.uri(), uri);
            assert_eq!(reference.idx(), 7);
        }
        for (uri, iss) in [
            ("https://e.example/lists/a", "https://other.example"),
            ("https://e.example/lists/a", "https://sub.e.example"),
            ("https://e.example/lists/a", "https://e.example:8443"),
            ("https://e.example:8443/lists/a", "https://e.example"),
            ("https://e.example/lists/a", "http://e.example"),
            ("https://e.example/lists/a", "urn:example:provider"),
            ("https://e.example/lists/a", "https://e.example:"),
            ("https://e.example:/lists/a", "https://e.example"),
            ("https://e.example:x/lists/a", "https://e.example"),
            ("https://[::1]/lists/a", "https://[::2]"),
        ] {
            assert_eq!(
                StatusReference::for_credential(&status(uri), iss),
                Err(StatusReferenceError::OriginMismatch),
                "{uri} under {iss}"
            );
        }
        // A malformed reference keeps its own reason.
        assert_eq!(
            StatusReference::for_credential(
                &json!({"status_list": {"idx": 1}}),
                "https://e.example"
            ),
            Err(StatusReferenceError::InvalidUri)
        );
        let reference = StatusReference::new("https://e.example/lists/a", 0).expect("reference");
        assert!(reference.same_origin_as("https://e.example:443/other"));
        assert!(!reference.same_origin_as("https://e.example.evil/lists/a"));
        assert!(!reference.same_origin_as("http://e.example/lists/a"));
    }

    #[test]
    fn suspended_and_revoked_always_refuse_and_unavailable_follows_the_policy() {
        let unavailable = StatusOutcome::Unavailable(StatusUnavailable::Expired);
        let refuse = CredentialStatusPolicy::default();
        let accept =
            CredentialStatusPolicy::new(WhenUnavailable::Accept, 1_048_576).expect("policy");
        for policy in [refuse, accept] {
            assert_eq!(policy.decide(StatusOutcome::Valid), Ok(()));
            assert_eq!(
                policy.decide(StatusOutcome::Suspended),
                Err(VerificationError::Status)
            );
            assert_eq!(
                policy.decide(StatusOutcome::Revoked),
                Err(VerificationError::Status)
            );
        }
        assert_eq!(refuse.decide(unavailable), Err(VerificationError::Status));
        assert_eq!(accept.decide(unavailable), Ok(()));
    }

    #[test]
    fn the_credential_status_policy_holds_the_contract_bounds() {
        let policy = CredentialStatusPolicy::default();
        assert_eq!(policy.when_unavailable(), WhenUnavailable::Refuse);
        assert_eq!(policy.maximum_list_bytes(), 1_048_576);
        for bytes in [1, CredentialStatusPolicy::MAXIMUM_LIST_BYTES_LIMIT] {
            assert!(CredentialStatusPolicy::new(WhenUnavailable::Refuse, bytes).is_ok());
        }
        for bytes in [
            0,
            CredentialStatusPolicy::MAXIMUM_LIST_BYTES_LIMIT + 1,
            u64::MAX,
        ] {
            assert_eq!(
                CredentialStatusPolicy::new(WhenUnavailable::Refuse, bytes),
                Err(StatusPolicyError::TokenBytes)
            );
        }
        assert_eq!(CredentialStatusPolicy::MAXIMUM_LIST_BYTES_LIMIT, 4_194_304);
    }

    #[test]
    fn no_token_is_unavailable_never_valid() {
        let reference = StatusReference::new("https://e.example/lists/a", 0).expect("reference");
        assert_eq!(
            CredentialStatusPolicy::default().evaluate(&reference, None, &[], Utc::now()),
            StatusOutcome::Unavailable(StatusUnavailable::NotFetched)
        );
    }

    #[test]
    fn each_outcome_has_its_public_word() {
        assert_eq!(StatusOutcome::Valid.word(), "valid");
        assert_eq!(StatusOutcome::Suspended.word(), "suspended");
        assert_eq!(StatusOutcome::Revoked.word(), "revoked");
        assert_eq!(
            StatusOutcome::Unavailable(StatusUnavailable::NotFetched).word(),
            "unavailable"
        );
    }

    #[test]
    fn the_default_policy_carries_the_documented_bounds() {
        let policy = StatusPolicy::default();
        assert_eq!(policy.max_token_bytes(), 1_048_576);
        assert_eq!(policy.min_ttl_seconds(), 60);
        assert_eq!(policy.max_ttl_seconds(), 86_400);
        assert_eq!(policy.max_expiry_horizon_seconds(), 604_800);
        assert_eq!(
            StatusPolicy::new(1_048_576, 60, 86_400, 604_800),
            Ok(policy)
        );
    }

    #[test]
    fn the_policy_constructor_refuses_out_of_range_bounds() {
        let ok = |bytes, min, max, horizon| StatusPolicy::new(bytes, min, max, horizon);
        assert_eq!(
            ok(0, 60, 86_400, 86_400),
            Err(StatusPolicyError::TokenBytes)
        );
        assert_eq!(
            ok(MAX_TOKEN_BYTES_LIMIT + 1, 60, 86_400, 86_400),
            Err(StatusPolicyError::TokenBytes)
        );
        assert_eq!(ok(1, 0, 86_400, 86_400), Err(StatusPolicyError::Ttl));
        assert_eq!(ok(1, 100, 99, 86_400), Err(StatusPolicyError::Ttl));
        assert_eq!(
            ok(1, 60, MAX_TTL_LIMIT_SECONDS + 1, 86_400),
            Err(StatusPolicyError::Ttl)
        );
        assert_eq!(ok(1, 60, 60, 0), Err(StatusPolicyError::ExpiryHorizon));
        assert_eq!(
            ok(1, 60, 60, MAX_HORIZON_LIMIT_SECONDS + 1),
            Err(StatusPolicyError::ExpiryHorizon)
        );
        assert!(ok(
            MAX_TOKEN_BYTES_LIMIT,
            60,
            MAX_TTL_LIMIT_SECONDS,
            MAX_HORIZON_LIMIT_SECONDS
        )
        .is_ok());
    }
}

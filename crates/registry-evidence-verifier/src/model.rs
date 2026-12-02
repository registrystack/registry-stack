//! Response-side wire types: the Evidence payload, its public value forms, and
//! the three response serializations a relying party can receive.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat, Utc};
use p256::ecdsa::VerifyingKey;
use schemars::JsonSchema;
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::{Number, Value};
use utoipa::ToSchema;

use crate::AssuranceProfile;

/// Caller-supplied P-256 holder public key. `deny_unknown_fields` is the
/// primary defence against private key members: a body carrying `d` or any
/// other unexpected member fails to parse.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HolderPublicKey {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// Exact byte length of each P-256 affine coordinate.
const HOLDER_KEY_DECODED_LENGTH: usize = 32;
const MAX_HOLDER_KEY_ID_BYTES: usize = 256;

impl HolderPublicKey {
    /// Accept only a public EC P-256 JWK whose coordinates are canonical
    /// unpadded base64url encodings of exactly 32 bytes and form a curve point.
    pub fn is_acceptable(&self) -> bool {
        if self.kty != "EC" || self.crv != "P-256" {
            return false;
        }
        if self.alg.as_deref().is_some_and(|alg| alg != "ES256") {
            return false;
        }
        if self
            .kid
            .as_deref()
            .is_some_and(|kid| kid.is_empty() || kid.len() > MAX_HOLDER_KEY_ID_BYTES)
        {
            return false;
        }
        let Ok(x) = URL_SAFE_NO_PAD.decode(&self.x) else {
            return false;
        };
        let Ok(y) = URL_SAFE_NO_PAD.decode(&self.y) else {
            return false;
        };
        if x.len() != HOLDER_KEY_DECODED_LENGTH || y.len() != HOLDER_KEY_DECODED_LENGTH {
            return false;
        }
        let mut encoded = Vec::with_capacity(65);
        encoded.push(0x04);
        encoded.extend_from_slice(&x);
        encoded.extend_from_slice(&y);
        VerifyingKey::from_sec1_bytes(&encoded).is_ok()
    }
}

/// What the subject bindings in an assertion are derived under.
///
/// An audience-scoped assertion names the one relying party that may act on it.
/// A holder-bound assertion names no relying party at all: its bindings are
/// derived under the holder key, so possession of that key rather than an
/// audience match is what a verifier checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SubjectBindingMode {
    AudienceScoped,
    HolderBound,
}

/// An assertion whose declared binding mode does not agree with the members it
/// carries. The two are correlated in code rather than in the payload schema,
/// because a closed single-object contract cannot express the implication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubjectBindingShapeError {
    #[error("an audience-scoped assertion must carry an audience and a request nonce")]
    AudienceScopedMembersMissing,
    #[error("a holder-bound assertion must carry no audience and no request nonce")]
    HolderBoundMembersPresent,
}

/// Refuse an assertion whose binding mode and members disagree.
///
/// Called at issuance and at every verification entry point, so neither side
/// can accept an assertion that names a relying party it is not scoped to, nor
/// one that silently drops the audience it was scoped to.
pub fn validate_subject_binding_shape(evidence: &Evidence) -> Result<(), SubjectBindingShapeError> {
    match evidence.subject_binding {
        SubjectBindingMode::AudienceScoped => {
            if evidence.audience.is_none() || evidence.request_nonce.is_none() {
                return Err(SubjectBindingShapeError::AudienceScopedMembersMissing);
            }
        }
        SubjectBindingMode::HolderBound => {
            if evidence.audience.is_some() || evidence.request_nonce.is_some() {
                return Err(SubjectBindingShapeError::HolderBoundMembersPresent);
            }
        }
    }
    Ok(())
}

/// How an assertion's facts were obtained, as the signed `channel` member
/// spells it.
///
/// `Source` means Evidence acquired the facts itself from an authoritative
/// source. `HolderPresented` means a holder presented another issuer's
/// credential and Evidence verified it. The vocabulary is closed; a consumer
/// declares the channels it accepts and refuses any other.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Deserialize,
    Serialize,
    JsonSchema,
    ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum ChannelKind {
    Source,
    HolderPresented,
}

/// How a presented credential was linked to the subject of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SubjectLinkMode {
    /// Proof of possession only, for claims that are not about who the person is.
    Possession,
    /// The disclosed attributes matched the expected record.
    AttributeMatch,
}

/// The longest `issuer` or `type` a presented credential member may carry.
pub const MAX_PRESENTED_CREDENTIAL_TEXT_CHARS: usize = 512;

/// What an assertion states about the credential a holder presented.
///
/// Present if and only if the assertion's channel is `holder-presented`.
/// `issued_at` is the credential's own issue time and is never defaulted to
/// the verification or evaluation instant.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentedCredential {
    /// The identifier of the issuer allow-list entry that matched.
    pub trust_entry: String,
    /// The credential's `iss`.
    pub issuer: String,
    /// The credential's `vct`.
    #[serde(rename = "type")]
    pub credential_type: String,
    /// The credential's own issue time.
    pub issued_at: String,
    pub subject_link: SubjectLinkMode,
}

/// A presented credential that cannot be stated in an assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PresentedCredentialError {
    #[error("the trust entry identifier is not a local identifier")]
    TrustEntry,
    #[error("the credential issuer is empty or longer than the contract allows")]
    Issuer,
    #[error("the credential type is empty or longer than the contract allows")]
    CredentialType,
    #[error("the credential issue time is not an RFC 3339 instant")]
    IssuedAt,
}

impl PresentedCredential {
    /// State a verified presented credential.
    ///
    /// The issue time is a required instant: there is no constructor that
    /// leaves it out, so it cannot default to the instant of verification.
    pub fn new(
        trust_entry: impl Into<String>,
        issuer: impl Into<String>,
        credential_type: impl Into<String>,
        issued_at: DateTime<Utc>,
        subject_link: SubjectLinkMode,
    ) -> Result<Self, PresentedCredentialError> {
        let credential = Self {
            trust_entry: trust_entry.into(),
            issuer: issuer.into(),
            credential_type: credential_type.into(),
            issued_at: issued_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            subject_link,
        };
        credential.validate_members()?;
        Ok(credential)
    }

    fn validate_members(&self) -> Result<(), PresentedCredentialError> {
        let mut entry = self.trust_entry.chars();
        let entry_ok = entry.next().is_some_and(|first| first.is_ascii_lowercase())
            && self.trust_entry.len() <= 64
            && entry.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
        if !entry_ok {
            return Err(PresentedCredentialError::TrustEntry);
        }
        let text_ok = |text: &str| {
            !text.is_empty() && text.chars().count() <= MAX_PRESENTED_CREDENTIAL_TEXT_CHARS
        };
        if !text_ok(&self.issuer) {
            return Err(PresentedCredentialError::Issuer);
        }
        if !text_ok(&self.credential_type) {
            return Err(PresentedCredentialError::CredentialType);
        }
        self.issued_at_instant()?;
        Ok(())
    }

    /// The credential's own issue time as an instant.
    pub fn issued_at_instant(&self) -> Result<DateTime<Utc>, PresentedCredentialError> {
        DateTime::parse_from_rfc3339(&self.issued_at)
            .map(|instant| instant.with_timezone(&Utc))
            .map_err(|_| PresentedCredentialError::IssuedAt)
    }
}

/// The channel of an assertion with the members it implies, so that a
/// `holder-presented` assertion cannot be stated without its credential and a
/// `source` assertion cannot be stated with one.
///
/// [`Evidence`] carries the two wire members separately because one closed
/// payload object cannot express the implication; this type is how code builds
/// and reads them.
#[derive(Clone, PartialEq, Eq)]
pub enum AssertionChannel {
    Source,
    HolderPresented(PresentedCredential),
}

impl AssertionChannel {
    #[must_use]
    pub fn kind(&self) -> ChannelKind {
        match self {
            Self::Source => ChannelKind::Source,
            Self::HolderPresented(_) => ChannelKind::HolderPresented,
        }
    }

    /// The `channel` and `presentedCredential` payload members.
    #[must_use]
    pub fn into_members(self) -> (ChannelKind, Option<PresentedCredential>) {
        match self {
            Self::Source => (ChannelKind::Source, None),
            Self::HolderPresented(credential) => (ChannelKind::HolderPresented, Some(credential)),
        }
    }
}

impl ::core::fmt::Debug for AssertionChannel {
    fn fmt(&self, formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        formatter
            .debug_tuple("AssertionChannel")
            .field(&self.kind())
            .finish()
    }
}

/// An assertion whose declared channel and `presentedCredential` disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChannelShapeError {
    #[error("a holder-presented assertion must carry a presented credential")]
    PresentedCredentialMissing,
    #[error("a source assertion must carry no presented credential")]
    PresentedCredentialPresent,
    #[error("the presented credential is malformed")]
    PresentedCredential(PresentedCredentialError),
    #[error("the presented credential was issued after the assertion's observation")]
    CredentialIssuedAfterObservation,
    #[error("the assertion observation time is not an RFC 3339 instant")]
    ObservedAt,
}

/// Read the channel of an assertion, refusing one whose members disagree with
/// it. A `holder-presented` credential issued later than `observedAt` is
/// refused here as well, because the credential cannot have existed when the
/// facts were observed.
pub fn validate_channel_shape(evidence: &Evidence) -> Result<AssertionChannel, ChannelShapeError> {
    match (evidence.channel, evidence.presented_credential.as_ref()) {
        (ChannelKind::Source, None) => Ok(AssertionChannel::Source),
        (ChannelKind::Source, Some(_)) => Err(ChannelShapeError::PresentedCredentialPresent),
        (ChannelKind::HolderPresented, None) => Err(ChannelShapeError::PresentedCredentialMissing),
        (ChannelKind::HolderPresented, Some(credential)) => {
            credential
                .validate_members()
                .map_err(ChannelShapeError::PresentedCredential)?;
            let issued = credential
                .issued_at_instant()
                .map_err(ChannelShapeError::PresentedCredential)?;
            let observed = DateTime::parse_from_rfc3339(&evidence.observed_at)
                .map_err(|_| ChannelShapeError::ObservedAt)?;
            if issued > observed {
                return Err(ChannelShapeError::CredentialIssuedAfterObservation);
            }
            Ok(AssertionChannel::HolderPresented(credential.clone()))
        }
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    pub schema: String,
    pub assurance_profile: AssuranceProfile,
    /// What the subject bindings below are derived under. Always present, so a
    /// verifier never has to infer the mode from which members are absent.
    pub subject_binding: SubjectBindingMode,
    /// How the facts were obtained. Always present and signed, so a verifier
    /// never infers the channel from which members are absent.
    pub channel: ChannelKind,
    /// What the presented credential was. Present if and only if `channel` is
    /// `holder-presented`; build and read it through [`AssertionChannel`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presented_credential: Option<PresentedCredential>,
    /// Exact echo of the caller's request nonce for request-response
    /// correlation. The runtime does not store it or reject reuse. Absent from
    /// a holder-bound assertion, which has no single request to correlate to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_nonce: Option<String>,
    pub id: String,
    #[serde(rename = "type")]
    pub evidence_type_name: EvidenceObjectType,
    pub supports_requirement: String,
    pub is_conformant_to: String,
    pub issued_by: String,
    pub provided_by: String,
    pub issued_at: String,
    pub observed_at: String,
    pub valid_until: String,
    pub purpose: String,
    /// The one relying party an audience-scoped assertion is issued to. Absent
    /// from a holder-bound assertion, which names no relying party.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    pub configuration_revision: String,
    pub subjects: Vec<SubjectBinding>,
    pub supported_values: Vec<SupportedValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
pub enum EvidenceObjectType {
    Evidence,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SubjectBinding {
    pub role: String,
    pub binding: String,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupportedValue {
    pub provides_value_for: String,
    pub value: PublicValue,
}

#[derive(Clone, PartialEq, Eq, Serialize, JsonSchema, ToSchema)]
#[serde(untagged)]
pub enum PublicValue {
    Boolean(bool),
    Integer(i64),
    String(String),
    Bucket(BucketValue),
    EntityReference(EntityReferenceValue),
    Structured(StructuredValue),
    List(Vec<ScalarOrEntityReference>),
}

impl<'de> Deserialize<'de> for PublicValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::Bool(value) => Ok(Self::Boolean(value)),
            Value::Number(value) => safe_json_integer(&value)
                .map(Self::Integer)
                .ok_or_else(|| de::Error::custom("public number is not a safe JSON integer")),
            Value::String(value) => Ok(Self::String(value)),
            Value::Array(values) => serde_json::from_value(Value::Array(values))
                .map(Self::List)
                .map_err(de::Error::custom),
            Value::Object(object) => {
                let form = object
                    .get("form")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let value = Value::Object(object);
                match form.as_deref() {
                    Some("date-bucket" | "time-bucket") => serde_json::from_value(value)
                        .map(Self::Bucket)
                        .map_err(de::Error::custom),
                    Some("audience-scoped-entity-reference") => serde_json::from_value(value)
                        .map(Self::EntityReference)
                        .map_err(de::Error::custom),
                    Some("reviewed-structured-value") => serde_json::from_value(value)
                        .map(Self::Structured)
                        .map_err(de::Error::custom),
                    _ => Err(de::Error::custom("public object has an unsupported form")),
                }
            }
            Value::Null => Err(de::Error::custom("public value cannot be null")),
        }
    }
}

/// Canonicalize a JSON number to the safe integer range shared by every
/// scalar the wire formats accept.
pub fn safe_json_integer(number: &Number) -> Option<i64> {
    const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

    if let Some(value) = number.as_i64() {
        return (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER)
            .contains(&value)
            .then_some(value);
    }
    if let Some(value) = number.as_u64() {
        return (value <= MAX_SAFE_INTEGER as u64).then_some(value as i64);
    }
    let value = number.as_f64()?;
    (value.is_finite()
        && value.fract() == 0.0
        && value >= -(MAX_SAFE_INTEGER as f64)
        && value <= MAX_SAFE_INTEGER as f64)
        .then_some(value as i64)
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(untagged)]
pub enum ScalarOrEntityReference {
    String(String),
    EntityReference(EntityReferenceValue),
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BucketValue {
    pub form: BucketForm,
    pub scheme: String,
    pub bucket: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BucketForm {
    DateBucket,
    TimeBucket,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EntityReferenceValue {
    pub form: EntityReferenceForm,
    pub reference: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EntityReferenceForm {
    AudienceScopedEntityReference,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StructuredValue {
    pub form: StructuredValueForm,
    pub schema: String,
    pub fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StructuredValueForm {
    ReviewedStructuredValue,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FlattenedJws {
    pub protected: String,
    pub payload: String,
    pub signature: String,
}

/// Ordered response to one multi-subject Evidence request batch.
///
/// The schema identifier is checked by the consumer after strict parsing. The
/// closed `type` enum prevents another envelope kind from being accepted as
/// this one.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRequestBatchResponse {
    pub schema: String,
    #[serde(rename = "type")]
    pub response_type: EvidenceRequestBatchResponseType,
    pub items: Vec<EvidenceRequestBatchResponseItem>,
}

/// Closed type discriminator of an Evidence request-batch response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
pub enum EvidenceRequestBatchResponseType {
    EvidenceRequestBatchResponse,
}

/// One positional result in an Evidence request-batch response.
///
/// An available member carries exactly one flattened JWS. An unavailable
/// member carries no assertion and therefore supplies nothing that can be
/// mistaken for verified evidence.
#[derive(Clone, PartialEq, Eq, Serialize, JsonSchema, ToSchema)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum EvidenceRequestBatchResponseItem {
    Evidence { evidence: FlattenedJws },
    EvidenceNotAvailable,
}

impl<'de> Deserialize<'de> for EvidenceRequestBatchResponseItem {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "result", rename_all = "kebab-case", deny_unknown_fields)]
        enum StrictItem {
            Evidence { evidence: FlattenedJws },
            // A struct variant is intentional here. Serde ignores unknown
            // members on an internally tagged unit variant, while this
            // zero-field form makes `deny_unknown_fields` enforce the closed
            // unavailable shape. The public variant stays the ergonomic unit
            // variant and serializes to the same wire object.
            EvidenceNotAvailable {},
        }

        match StrictItem::deserialize(deserializer)? {
            StrictItem::Evidence { evidence } => Ok(Self::Evidence { evidence }),
            StrictItem::EvidenceNotAvailable {} => Ok(Self::EvidenceNotAvailable),
        }
    }
}

/// Self-identifying unsigned response envelope. It deliberately does not
/// serialize as the signed Evidence payload by itself and carries no JWS
/// member, so the strict JWS verifier rejects it.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnsignedEvidenceEnvelope {
    pub schema: String,
    #[serde(rename = "type")]
    pub envelope_type: UnsignedEnvelopeType,
    pub integrity_protection: UnsignedIntegrityProtection,
    pub warning: UnsignedEnvelopeWarning,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
pub enum UnsignedEnvelopeType {
    UnsignedEvidenceEnvelope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum UnsignedIntegrityProtection {
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum UnsignedEnvelopeWarning {
    NotCryptographicallyVerifiable,
}

/// A pinned JSON Web Key Set. It is trust configuration, so the set level
/// stays closed and a misplaced member such as a nested `revokedKeyIds` is
/// refused. Each key ignores members it does not define, as RFC 7517 section 4
/// requires, and the verifier checks the members it reads. A fetched key set
/// is read through the client's tolerant wire type instead.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JwksDocument {
    pub keys: Vec<Value>,
}

/// Replace the derived `Debug` of a wire type with a redacted placeholder so
/// disclosed material cannot reach a log line, a panic message, or a snapshot.
#[macro_export]
macro_rules! redacted_debug {
    ($($type_name:ty),+ $(,)?) => {
        $(
            impl ::core::fmt::Debug for $type_name {
                fn fmt(
                    &self,
                    formatter: &mut ::core::fmt::Formatter<'_>,
                ) -> ::core::fmt::Result {
                    formatter
                        .debug_struct(stringify!($type_name))
                        .field("protected", &"<redacted>")
                        .finish()
                }
            }
        )+
    };
}

redacted_debug!(
    HolderPublicKey,
    Evidence,
    PresentedCredential,
    SubjectBinding,
    SupportedValue,
    PublicValue,
    ScalarOrEntityReference,
    BucketValue,
    EntityReferenceValue,
    StructuredValue,
    FlattenedJws,
    EvidenceRequestBatchResponse,
    EvidenceRequestBatchResponseItem,
    UnsignedEvidenceEnvelope,
);

#[cfg(test)]
mod tests {
    use super::*;

    /// Every wire type this crate declares takes its `Debug` from
    /// `redacted_debug!`, so a verified payload cannot leak disclosed material
    /// into a log line, a panic message, or a snapshot. Each value below is
    /// built from canary strings that must not survive formatting.
    #[test]
    fn debug_surfaces_redact_every_wire_type_this_crate_owns() {
        let evidence = Evidence {
            schema: "protected-schema-canary".to_owned(),
            assurance_profile: AssuranceProfile::EvidenceGrade,
            subject_binding: SubjectBindingMode::AudienceScoped,
            channel: ChannelKind::Source,
            presented_credential: None,
            request_nonce: Some("protected-request-nonce-canary".to_owned()),
            id: "protected-evidence-id-canary".to_owned(),
            evidence_type_name: EvidenceObjectType::Evidence,
            supports_requirement: "protected-requirement-canary".to_owned(),
            is_conformant_to: "protected-evidence-type-canary".to_owned(),
            issued_by: "protected-issuer-canary".to_owned(),
            provided_by: "protected-provider-canary".to_owned(),
            issued_at: "2026-08-05T00:00:00Z".to_owned(),
            observed_at: "2026-08-05T00:00:00Z".to_owned(),
            valid_until: "2026-08-06T00:00:00Z".to_owned(),
            purpose: "protected-purpose-canary".to_owned(),
            audience: Some("protected-audience-canary".to_owned()),
            configuration_revision: "protected-revision-canary".to_owned(),
            subjects: vec![SubjectBinding {
                role: "subject".to_owned(),
                binding: "protected-binding-canary".to_owned(),
            }],
            supported_values: vec![SupportedValue {
                provides_value_for: "protected-concept-canary".to_owned(),
                value: PublicValue::String("protected-supported-value-canary".to_owned()),
            }],
        };
        let holder_key = HolderPublicKey {
            kty: "EC".to_owned(),
            crv: "P-256".to_owned(),
            x: "protected-holder-coordinate-canary".to_owned(),
            y: "protected-holder-y-coordinate-canary".to_owned(),
            alg: Some("ES256".to_owned()),
            kid: Some("protected-holder-key-id-canary".to_owned()),
        };
        let bucket = BucketValue {
            form: BucketForm::DateBucket,
            scheme: "protected-bucket-scheme-canary".to_owned(),
            bucket: "protected-bucket-canary".to_owned(),
        };
        let entity_reference = EntityReferenceValue {
            form: EntityReferenceForm::AudienceScopedEntityReference,
            reference: "protected-reference-canary".to_owned(),
        };
        let structured = StructuredValue {
            form: StructuredValueForm::ReviewedStructuredValue,
            schema: "protected-structured-schema-canary".to_owned(),
            fields: BTreeMap::from([(
                "protected-field-name-canary".to_owned(),
                Value::String("protected-field-value-canary".to_owned()),
            )]),
        };
        let signed = FlattenedJws {
            protected: "protected-header-canary".to_owned(),
            payload: "protected-payload-canary".to_owned(),
            signature: "protected-signature-canary".to_owned(),
        };
        let request_batch = EvidenceRequestBatchResponse {
            schema: "protected-request-batch-schema-canary".to_owned(),
            response_type: EvidenceRequestBatchResponseType::EvidenceRequestBatchResponse,
            items: vec![EvidenceRequestBatchResponseItem::Evidence {
                evidence: signed.clone(),
            }],
        };
        // The envelope's other fields are enum discriminants and a nested
        // `Evidence` that redacts itself, so only a canary here makes the
        // envelope's own redaction load-bearing.
        let unsigned_envelope = UnsignedEvidenceEnvelope {
            schema: "protected-envelope-schema-canary".to_owned(),
            envelope_type: UnsignedEnvelopeType::UnsignedEvidenceEnvelope,
            integrity_protection: UnsignedIntegrityProtection::None,
            warning: UnsignedEnvelopeWarning::NotCryptographicallyVerifiable,
            evidence: evidence.clone(),
        };

        for diagnostic in [
            format!("{holder_key:?}"),
            format!("{evidence:?}"),
            format!("{:?}", evidence.subjects[0]),
            format!("{:?}", evidence.supported_values[0]),
            format!(
                "{:?}",
                PublicValue::String("protected-supported-value-canary".to_owned())
            ),
            format!(
                "{:?}",
                ScalarOrEntityReference::String("protected-list-item-canary".to_owned())
            ),
            format!("{bucket:?}"),
            format!("{entity_reference:?}"),
            format!("{structured:?}"),
            format!("{signed:?}"),
            format!("{request_batch:?}"),
            format!("{:?}", request_batch.items[0]),
            format!("{unsigned_envelope:?}"),
        ] {
            assert!(diagnostic.contains("<redacted>"), "{diagnostic}");
            assert!(!diagnostic.contains("canary"), "{diagnostic}");
        }
    }

    #[test]
    fn request_batch_response_has_the_closed_ordered_wire_shape() {
        let response: EvidenceRequestBatchResponse = serde_json::from_value(serde_json::json!({
            "schema": crate::EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
            "type": "EvidenceRequestBatchResponse",
            "items": [
                {
                    "result": "evidence",
                    "evidence": {
                        "protected": "header",
                        "payload": "payload",
                        "signature": "signature"
                    }
                },
                {"result": "evidence-not-available"}
            ]
        }))
        .expect("the closed response shape parses");

        assert_eq!(response.items.len(), 2);
        assert!(matches!(
            response.items[0],
            EvidenceRequestBatchResponseItem::Evidence { .. }
        ));
        assert!(matches!(
            response.items[1],
            EvidenceRequestBatchResponseItem::EvidenceNotAvailable
        ));
        assert_eq!(
            serde_json::to_value(response).expect("the response serializes"),
            serde_json::json!({
                "schema": crate::EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
                "type": "EvidenceRequestBatchResponse",
                "items": [
                    {
                        "result": "evidence",
                        "evidence": {
                            "protected": "header",
                            "payload": "payload",
                            "signature": "signature"
                        }
                    },
                    {"result": "evidence-not-available"}
                ]
            })
        );
    }

    #[test]
    fn request_batch_response_refuses_the_underscore_result_word() {
        let refused = serde_json::from_value::<EvidenceRequestBatchResponse>(serde_json::json!({
            "schema": crate::EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
            "type": "EvidenceRequestBatchResponse",
            "items": [{"result": "evidence_not_available"}]
        }));
        assert!(refused.is_err());
    }

    #[test]
    fn request_batch_response_refuses_open_envelopes_and_items() {
        for response in [
            serde_json::json!({
                "schema": crate::EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
                "type": "EvidenceRequestBatchResponse",
                "items": [],
                "extra": true
            }),
            serde_json::json!({
                "schema": crate::EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
                "type": "OtherResponse",
                "items": []
            }),
            serde_json::json!({
                "schema": crate::EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
                "type": "EvidenceRequestBatchResponse",
                "items": [{"result": "evidence-not-available", "extra": true}]
            }),
            serde_json::json!({
                "schema": crate::EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
                "type": "EvidenceRequestBatchResponse",
                "items": [{
                    "result": "evidence",
                    "evidence": {
                        "protected": "header",
                        "payload": "payload",
                        "signature": "signature",
                        "extra": true
                    }
                }]
            }),
        ] {
            assert!(
                serde_json::from_value::<EvidenceRequestBatchResponse>(response).is_err(),
                "an open or wrong response shape must be refused"
            );
        }
    }

    fn shaped_evidence(mode: SubjectBindingMode) -> Evidence {
        Evidence {
            schema: crate::EVIDENCE_SCHEMA_V1.to_owned(),
            assurance_profile: AssuranceProfile::Production,
            subject_binding: mode,
            channel: ChannelKind::Source,
            presented_credential: None,
            request_nonce: None,
            id: "urn:evidence:assertion:v1_2f0a".to_owned(),
            evidence_type_name: EvidenceObjectType::Evidence,
            supports_requirement: "urn:example:requirement".to_owned(),
            is_conformant_to: "urn:example:evidence-type".to_owned(),
            issued_by: "urn:example:issuer".to_owned(),
            provided_by: "urn:example:provider".to_owned(),
            issued_at: "2026-08-05T00:00:00Z".to_owned(),
            observed_at: "2026-08-05T00:00:00Z".to_owned(),
            valid_until: "2026-08-06T00:00:00Z".to_owned(),
            purpose: "enrolment".to_owned(),
            audience: None,
            configuration_revision: "sha256:00".to_owned(),
            subjects: vec![SubjectBinding {
                role: "subject".to_owned(),
                binding: "urn:evidence:subject:v1_aaaa".to_owned(),
            }],
            supported_values: vec![SupportedValue {
                provides_value_for: "urn:example:concept".to_owned(),
                value: PublicValue::Boolean(true),
            }],
        }
    }

    /// The payload contract is one closed object, so the correlation between
    /// the declared mode and the members that mode implies is enforced here.
    #[test]
    fn the_declared_binding_mode_must_agree_with_the_members_carried() {
        let mut audience_scoped = shaped_evidence(SubjectBindingMode::AudienceScoped);
        assert_eq!(
            validate_subject_binding_shape(&audience_scoped),
            Err(SubjectBindingShapeError::AudienceScopedMembersMissing)
        );
        audience_scoped.audience = Some("https://relying.example/service".to_owned());
        assert_eq!(
            validate_subject_binding_shape(&audience_scoped),
            Err(SubjectBindingShapeError::AudienceScopedMembersMissing)
        );
        audience_scoped.request_nonce = Some("A".repeat(43));
        assert_eq!(validate_subject_binding_shape(&audience_scoped), Ok(()));

        let mut missing_nonce = audience_scoped.clone();
        missing_nonce.request_nonce = None;
        assert_eq!(
            validate_subject_binding_shape(&missing_nonce),
            Err(SubjectBindingShapeError::AudienceScopedMembersMissing)
        );

        let holder_bound = shaped_evidence(SubjectBindingMode::HolderBound);
        assert_eq!(validate_subject_binding_shape(&holder_bound), Ok(()));

        let mut leftover_audience = holder_bound.clone();
        leftover_audience.audience = Some("https://relying.example/service".to_owned());
        assert_eq!(
            validate_subject_binding_shape(&leftover_audience),
            Err(SubjectBindingShapeError::HolderBoundMembersPresent)
        );

        let mut leftover_nonce = holder_bound.clone();
        leftover_nonce.request_nonce = Some("A".repeat(43));
        assert_eq!(
            validate_subject_binding_shape(&leftover_nonce),
            Err(SubjectBindingShapeError::HolderBoundMembersPresent)
        );
    }

    /// The mode is a payload member with a stable wire spelling, so a verifier
    /// never infers it from which members are absent.
    #[test]
    fn the_binding_mode_serializes_to_its_contract_spelling() {
        assert_eq!(
            serde_json::to_value(SubjectBindingMode::AudienceScoped).expect("serializes"),
            Value::String("audience-scoped".to_owned())
        );
        assert_eq!(
            serde_json::to_value(SubjectBindingMode::HolderBound).expect("serializes"),
            Value::String("holder-bound".to_owned())
        );
    }

    /// A holder-bound assertion names no relying party, so neither member may
    /// survive serialization as an explicit null.
    #[test]
    fn a_holder_bound_payload_omits_the_audience_and_request_nonce() {
        let rendered = serde_json::to_value(shaped_evidence(SubjectBindingMode::HolderBound))
            .expect("serializes");
        let object = rendered.as_object().expect("object");
        assert!(!object.contains_key("audience"));
        assert!(!object.contains_key("requestNonce"));
        assert_eq!(
            object.get("subjectBinding"),
            Some(&Value::String("holder-bound".to_owned()))
        );
    }

    fn credential(issued_at: &str) -> PresentedCredential {
        PresentedCredential::new(
            "national-id",
            "https://issuer.example",
            "https://credentials.example/identity",
            issued_at.parse().expect("time parses"),
            SubjectLinkMode::Possession,
        )
        .expect("members are in contract")
    }

    /// The code-level form of the implication the payload schema also states.
    #[test]
    fn the_channel_must_agree_with_the_presented_credential() {
        let mut source = shaped_evidence(SubjectBindingMode::HolderBound);
        assert_eq!(
            validate_channel_shape(&source),
            Ok(AssertionChannel::Source)
        );

        source.presented_credential = Some(credential("2026-08-04T00:00:00Z"));
        assert_eq!(
            validate_channel_shape(&source),
            Err(ChannelShapeError::PresentedCredentialPresent)
        );

        let mut presented = shaped_evidence(SubjectBindingMode::HolderBound);
        let (channel, member) =
            AssertionChannel::HolderPresented(credential("2026-08-04T00:00:00Z")).into_members();
        presented.channel = channel;
        presented.presented_credential = member;
        assert!(matches!(
            validate_channel_shape(&presented),
            Ok(AssertionChannel::HolderPresented(_))
        ));

        presented.presented_credential = None;
        assert_eq!(
            validate_channel_shape(&presented),
            Err(ChannelShapeError::PresentedCredentialMissing)
        );

        let (_, later) =
            AssertionChannel::HolderPresented(credential("2026-08-05T00:00:01Z")).into_members();
        presented.presented_credential = later;
        assert_eq!(
            validate_channel_shape(&presented),
            Err(ChannelShapeError::CredentialIssuedAfterObservation)
        );
    }

    #[test]
    fn a_presented_credential_states_only_in_contract_members() {
        let issued: DateTime<Utc> = "2026-08-04T00:00:00Z".parse().expect("time parses");
        let build = |entry: &str, issuer: &str, kind: &str| {
            PresentedCredential::new(entry, issuer, kind, issued, SubjectLinkMode::Possession)
        };
        assert_eq!(
            build("Bad Entry", "https://issuer.example", "t"),
            Err(PresentedCredentialError::TrustEntry)
        );
        assert_eq!(build("e", "", "t"), Err(PresentedCredentialError::Issuer));
        assert_eq!(
            build("e", &"i".repeat(513), "t"),
            Err(PresentedCredentialError::Issuer)
        );
        assert_eq!(
            build("e", "https://issuer.example", ""),
            Err(PresentedCredentialError::CredentialType)
        );
        assert_eq!(
            build("e", "https://issuer.example", &"t".repeat(513)),
            Err(PresentedCredentialError::CredentialType)
        );
    }

    #[test]
    fn the_channel_serializes_to_its_contract_spelling() {
        assert_eq!(
            serde_json::to_value(ChannelKind::Source).expect("serializes"),
            Value::String("source".to_owned())
        );
        assert_eq!(
            serde_json::to_value(ChannelKind::HolderPresented).expect("serializes"),
            Value::String("holder-presented".to_owned())
        );
        let source = serde_json::to_value(shaped_evidence(SubjectBindingMode::HolderBound))
            .expect("serializes");
        assert_eq!(source["channel"], "source");
        assert!(source.get("presentedCredential").is_none());
    }
}

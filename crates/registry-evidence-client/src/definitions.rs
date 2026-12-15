//! The requester-scoped definitions document, as discovery returns it.
//!
//! Discovery answers one question: which complete request shapes may this
//! requester send. It is not a trust anchor and it grants no authority. The
//! values here are useful for authoring a relying procedure once, after which
//! the procedure itself, not a fresh discovery response, supplies the
//! verification expectations for every request.
//!
//! These types are owned here rather than imported from the runtime. The
//! integration suite proves they agree with a real deployment.

use registry_evidence_verifier::{
    model::{ChannelKind, SubjectBindingMode},
    verifier::{
        ExpectedFormDocument, ExpectedListDocument, ExpectedListFormDocument,
        ExpectedListItemFormDocument, ExpectedOutputDocument, ExpectedScalarFormDocument,
    },
    AssuranceProfile,
};
use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDate;
use registry_platform_yaml::{tagged_union, LocalizedText};
use serde::{
    de::{Error as _, IgnoredAny},
    ser::SerializeMap as _,
    Deserialize, Deserializer, Serialize, Serializer,
};
use url::Url;

use crate::{
    error::EvidenceClientError,
    prepare::{
        MAXIMUM_HOLDER_KEYS, MAXIMUM_IDENTIFIER_BYTES, MAXIMUM_SELECTOR_INTEGER,
        MINIMUM_SELECTOR_INTEGER,
    },
    request::SelectorValue,
    EvidenceResponseFormat,
};

pub const EVIDENCE_DEFINITIONS_SCHEMA_V1: &str = "registry.evidence-definitions/v1";

const fn default_maximum_holder_bound_batch_size() -> u16 {
    1
}

fn deserialize_maximum_holder_bound_batch_size<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let value = u16::deserialize(deserializer)?;
    if value == 0 || usize::from(value) > MAXIMUM_HOLDER_KEYS {
        return Err(D::Error::custom(
            "the holder-bound batch maximum must be 1..=16",
        ));
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceDefinitionsDocument {
    pub schema: String,
    pub assurance_profile: AssuranceProfile,
    pub audience: String,
    pub issued_by: String,
    pub provided_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_display: Option<IssuerDisplay>,
    /// Effective holder-bound batch ceiling published by the deployment.
    ///
    /// A missing member is read as one for compatibility with a deployment
    /// predating batch-ceiling discovery. One is the only safe inference: it
    /// never causes a caller or protocol adapter to advertise a wider batch
    /// than that deployment can honor.
    #[serde(
        default = "default_maximum_holder_bound_batch_size",
        deserialize_with = "deserialize_maximum_holder_bound_batch_size"
    )]
    pub maximum_holder_bound_batch_size: u16,
    pub definitions: Vec<EvidenceDefinition>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EvidenceDefinitionsDocumentWire {
    schema: String,
    assurance_profile: AssuranceProfile,
    audience: String,
    issued_by: String,
    provided_by: String,
    issuer_display: Option<IssuerDisplay>,
    #[serde(
        default = "default_maximum_holder_bound_batch_size",
        deserialize_with = "deserialize_maximum_holder_bound_batch_size"
    )]
    maximum_holder_bound_batch_size: u16,
    definitions: Vec<EvidenceDefinition>,
    #[serde(flatten)]
    additive: BTreeMap<String, IgnoredAny>,
}

impl<'de> Deserialize<'de> for EvidenceDefinitionsDocument {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = EvidenceDefinitionsDocumentWire::deserialize(deserializer)?;
        if wire.additive.contains_key("holderBoundBatchMaxSize") {
            return Err(D::Error::unknown_field(
                "holderBoundBatchMaxSize",
                &[
                    "schema",
                    "assuranceProfile",
                    "audience",
                    "issuedBy",
                    "providedBy",
                    "issuerDisplay",
                    "maximumHolderBoundBatchSize",
                    "definitions",
                ],
            ));
        }
        Ok(Self {
            schema: wire.schema,
            assurance_profile: wire.assurance_profile,
            audience: wire.audience,
            issued_by: wire.issued_by,
            provided_by: wire.provided_by,
            issuer_display: wire.issuer_display,
            maximum_holder_bound_batch_size: wire.maximum_holder_bound_batch_size,
            definitions: wire.definitions,
        })
    }
}

impl EvidenceDefinitionsDocument {
    /// Validate the complete client-safe catalog before any definition is used
    /// to prepare a request.
    ///
    /// Deserialization preserves every known member's type while ignoring
    /// additive response members outside the closed display objects. This
    /// method checks relationships JSON types cannot express, including
    /// handle and role uniqueness, ordered bounds, format compatibility and the
    /// list uniqueness invariant. Progressive selection and protocol adapters
    /// use this same check before turning catalog entries into requests.
    pub fn validate_for_request(&self) -> Result<(), EvidenceClientError> {
        if self.schema != EVIDENCE_DEFINITIONS_SCHEMA_V1
            || !bounded_uri(&self.audience)
            || !bounded_uri(&self.issued_by)
            || !bounded_uri(&self.provided_by)
            || self.definitions.len() > 16_384
        {
            return Err(invalid_contract());
        }

        let mut definition_handles = BTreeSet::new();
        for definition in &self.definitions {
            if !valid_handle(&definition.handle)
                || !definition_handles.insert(definition.handle.as_str())
                || !bounded_uri(&definition.requirement)
                || !configuration_revision(&definition.configuration_revision)
                || !bounded_uri(&definition.evidence_type)
                || !valid_purpose(&definition.purpose)
                || !(1..=16).contains(&definition.reference_frameworks.len())
                || !(1..=8).contains(&definition.subjects.len())
                || !(1..=16).contains(&definition.concepts.len())
                || !unique_uris(&definition.reference_frameworks)
                || !valid_formats(definition)
                || !valid_subjects(&definition.subjects)
                || !valid_alternatives(definition)
                || !valid_concepts(&definition.concepts)
            {
                return Err(invalid_contract());
            }
        }
        Ok(())
    }

    /// The single definition for one requirement identifier, when the
    /// requester is entitled to exactly one shape of it.
    ///
    /// A deployment keys its authorized shapes on requirement, purpose, and
    /// selector profile together, so one requirement may carry several. This
    /// answers `None` for an ambiguous requirement rather than picking one,
    /// because `purpose` is policy bearing on both ends: it travels in the
    /// request and the verifier compares it. Read `definitions` directly to
    /// choose between the shapes.
    #[must_use]
    pub fn definition(&self, requirement: &str) -> Option<&EvidenceDefinition> {
        let mut matching = self
            .definitions
            .iter()
            .filter(|definition| definition.requirement == requirement);
        let first = matching.next()?;
        matching.next().is_none().then_some(first)
    }
}

/// The issuing organisation's wallet name and optional logo.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerDisplay {
    pub label: LocalizedText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<DisplayLogo>,
}

/// Wallet presentation of one definition. Order entries are output handles.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DefinitionDisplay {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<DisplayLogo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_color: Option<String>,
}

/// A logo for the issuer or an individual credential.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisplayLogo {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt_text: Option<LocalizedText>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceDefinition {
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<LocalizedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<DefinitionDisplay>,
    pub requirement: String,
    /// The revision an assertion for this requirement carries. It covers this
    /// requirement's own configuration and artifact closure, so pinning it does
    /// not couple a relying procedure to the rest of the deployment.
    pub configuration_revision: String,
    pub kind: DefinitionKind,
    /// What the subject bindings in this requirement's assertions are derived
    /// under. Absent means audience-scoped, the mode every requirement already
    /// had, so a document served before binding modes existed still parses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_binding_mode: Option<SubjectBindingMode>,
    pub evidence_type: String,
    pub purpose: String,
    pub response_formats: Vec<DefinitionResponseFormat>,
    pub reference_frameworks: Vec<String>,
    pub subjects: Vec<DefinitionSubject>,
    pub concepts: Vec<DefinitionConcept>,
    /// The acquisition channel of this entry's own `subjects`. Absent means
    /// the source channel, the only channel a definition without a
    /// holder-presented acquisition has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<ChannelKind>,
    /// The request shapes of the other channels of this definition that the
    /// requester is entitled to. Absent when there are none, and a client that
    /// ignores it keeps requesting through the entry's own channel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<DefinitionAlternative>,
}

/// One more channel of a definition: the grant-dependent members that can
/// differ from the entry's own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefinitionAlternative {
    pub channel: ChannelKind,
    pub response_formats: Vec<DefinitionResponseFormat>,
    pub subjects: Vec<DefinitionSubject>,
}

/// The request shape of one channel of a definition: the members a request
/// through that channel takes from the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefinitionRequestShape<'a> {
    pub channel: ChannelKind,
    pub response_formats: &'a [DefinitionResponseFormat],
    pub subjects: &'a [DefinitionSubject],
}

impl EvidenceDefinition {
    /// The channel of the entry's own `subjects`.
    #[must_use]
    pub fn own_channel(&self) -> ChannelKind {
        self.channel.unwrap_or(ChannelKind::Source)
    }

    /// The channels the requester may request this definition through, the
    /// entry's own first.
    #[must_use]
    pub fn channels(&self) -> Vec<ChannelKind> {
        std::iter::once(self.own_channel())
            .chain(
                self.alternatives
                    .iter()
                    .map(|alternative| alternative.channel),
            )
            .collect()
    }

    /// The request shape for `channel`, or `None` when the requester is not
    /// entitled to that channel of this definition.
    #[must_use]
    pub fn request_shape(&self, channel: ChannelKind) -> Option<DefinitionRequestShape<'_>> {
        if channel == self.own_channel() {
            return Some(DefinitionRequestShape {
                channel,
                response_formats: &self.response_formats,
                subjects: &self.subjects,
            });
        }
        self.alternatives
            .iter()
            .find(|alternative| alternative.channel == channel)
            .map(|alternative| DefinitionRequestShape {
                channel,
                response_formats: &alternative.response_formats,
                subjects: &alternative.subjects,
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefinitionKind {
    Criterion,
    InformationRequirement,
    Constraint,
}

/// Every effective response format a deployment may publish.
///
/// This is deliberately wider than [`EvidenceResponseFormat`], which names
/// only formats this verifying client can request and consume. `unsigned-json`
/// remains discoverable for catalog fidelity without becoming requestable by
/// the progressive API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefinitionResponseFormat {
    SignedJws,
    UnsignedJson,
    SdJwtVc,
    SdJwtVcBatch,
}

impl DefinitionResponseFormat {
    #[must_use]
    pub fn supports(self, requested: EvidenceResponseFormat) -> bool {
        matches!(
            (self, requested),
            (Self::SignedJws, EvidenceResponseFormat::SignedJws)
                | (Self::SdJwtVc, EvidenceResponseFormat::SdJwtVc)
                | (Self::SdJwtVcBatch, EvidenceResponseFormat::SdJwtVcBatch)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DefinitionSubject {
    pub role: String,
    pub cardinality: DefinitionCardinality,
    pub selector: DefinitionSelector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefinitionCardinality {
    One,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefinitionSelector {
    pub profile: String,
    pub value_origin: SelectorValueOrigin,
    pub maximum_aggregate_bytes: u64,
    pub fields: Vec<SelectorField>,
}

/// Where a selector's values come from. Only `Request` values are carried in
/// the request body; the other two are resolved from the authenticated caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SelectorValueOrigin {
    Request,
    AuthenticatedContext,
    AuthenticatedGrant,
}

/// Public validation metadata for one selector field.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum SelectorField {
    String {
        name: String,
        #[serde(rename = "minimumBytes")]
        minimum_bytes: u64,
        #[serde(rename = "maximumBytes")]
        maximum_bytes: u64,
    },
    Date {
        name: String,
    },
    Uuid {
        name: String,
    },
    Integer {
        name: String,
        minimum: i64,
        maximum: i64,
    },
    Boolean {
        name: String,
    },
    ControlledCode {
        name: String,
        scheme: String,
        version: String,
        #[serde(rename = "maximumBytes")]
        maximum_bytes: u64,
    },
}

impl SelectorField {
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::String { name, .. }
            | Self::Date { name }
            | Self::Uuid { name }
            | Self::Integer { name, .. }
            | Self::Boolean { name }
            | Self::ControlledCode { name, .. } => name,
        }
    }

    /// Whether a caller-supplied selector value has this published field's
    /// exact scalar type and falls inside its public bounds.
    pub(crate) fn accepts(&self, value: &SelectorValue) -> bool {
        match (self, value) {
            (
                Self::String {
                    minimum_bytes,
                    maximum_bytes,
                    ..
                },
                SelectorValue::String(value),
            ) => (*minimum_bytes..=*maximum_bytes).contains(&(value.len() as u64)),
            (Self::Date { .. }, SelectorValue::String(value)) => canonical_date(value),
            (Self::Uuid { .. }, SelectorValue::String(value)) => canonical_uuid(value),
            (
                Self::Integer {
                    minimum, maximum, ..
                },
                SelectorValue::Integer(value),
            ) => (*minimum..=*maximum).contains(value),
            (Self::Boolean { .. }, SelectorValue::Boolean(_)) => true,
            (Self::ControlledCode { maximum_bytes, .. }, SelectorValue::String(value)) => {
                !value.is_empty() && value.len() as u64 <= *maximum_bytes
            }
            _ => false,
        }
    }
}

impl DefinitionSelector {
    /// Whether a caller-supplied value map exactly satisfies this published
    /// request-origin selector declaration.
    ///
    /// This is the definitions contract's single field-set, scalar-type,
    /// per-field bound, and aggregate-byte ceiling check. Protocol adapters
    /// can use it before creating single-use state without restating Evidence
    /// selector semantics.
    #[must_use]
    pub fn accepts_request_values(&self, values: &BTreeMap<String, SelectorValue>) -> bool {
        if self.value_origin != SelectorValueOrigin::Request || values.len() != self.fields.len() {
            return false;
        }
        let fields = self
            .fields
            .iter()
            .map(SelectorField::name)
            .collect::<BTreeSet<_>>();
        if fields != values.keys().map(String::as_str).collect::<BTreeSet<_>>() {
            return false;
        }
        let mut total = 0_u64;
        for field in &self.fields {
            let Some(value) = values.get(field.name()) else {
                return false;
            };
            if !field.accepts(value) {
                return false;
            }
            let Some(next) = total.checked_add(aggregate_bytes(value)) else {
                return false;
            };
            total = next;
        }
        total <= self.maximum_aggregate_bytes
    }
}

fn aggregate_bytes(value: &SelectorValue) -> u64 {
    match value {
        SelectorValue::String(value) => value.len() as u64,
        SelectorValue::Integer(value) => value.to_string().len() as u64,
        SelectorValue::Boolean(_) => 1,
    }
}

// UUID selectors take only the RFC 9562 canonical form: lowercase hexadecimal
// in hyphenated 8-4-4-4-12 groups. One subject has one spelling, so it has one
// audit pseudonym and matches what a registry source accepts.
fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                matches!(byte, b'0'..=b'9' | b'a'..=b'f')
            }
        })
}

/// Whether `value` is a calendar date spelled exactly `YYYY-MM-DD`: the
/// runtime's selector rule, which also refuses spellings Chrono parses but
/// does not format back to the same bytes, such as `+2024-1-01`.
fn canonical_date(value: &str) -> bool {
    value.len() == 10
        && NaiveDate::parse_from_str(value, "%Y-%m-%d")
            .is_ok_and(|date| date.format("%Y-%m-%d").to_string() == value)
}

fn invalid_contract() -> EvidenceClientError {
    EvidenceClientError::configuration(
        "the client contract is malformed, ambiguous, or outside its closed bounds",
    )
}

fn valid_handle(value: &str) -> bool {
    bounded_lowercase_name(value, 128)
}

fn valid_purpose(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b':' | b'-')
        })
}

fn bounded_lowercase_name(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn bounded_uri(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAXIMUM_IDENTIFIER_BYTES
        && Url::parse(value).is_ok_and(|url| !url.scheme().is_empty())
}

fn configuration_revision(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn unique_uris(values: &[String]) -> bool {
    let mut unique = BTreeSet::new();
    values
        .iter()
        .all(|value| bounded_uri(value) && unique.insert(value.as_str()))
}

fn valid_formats(definition: &EvidenceDefinition) -> bool {
    valid_format_set(
        &definition.response_formats,
        definition.subject_binding_mode,
    )
}

/// An alternative is announced by an entry that states its own channel, names
/// a channel the entry and the other alternatives do not, and is held to the
/// same format and subject rules as the entry.
fn valid_alternatives(definition: &EvidenceDefinition) -> bool {
    if definition.alternatives.is_empty() {
        return true;
    }
    let Some(own_channel) = definition.channel else {
        return false;
    };
    let mut channels = vec![own_channel];
    definition.alternatives.iter().all(|alternative| {
        let new_channel = !channels.contains(&alternative.channel);
        channels.push(alternative.channel);
        new_channel
            && valid_format_set(
                &alternative.response_formats,
                definition.subject_binding_mode,
            )
            && (1..=8).contains(&alternative.subjects.len())
            && valid_subjects(&alternative.subjects)
    })
}

fn valid_format_set(
    formats: &[DefinitionResponseFormat],
    subject_binding_mode: Option<SubjectBindingMode>,
) -> bool {
    if formats.is_empty() || formats.len() > 4 {
        return false;
    }
    let mut unique = BTreeSet::new();
    if !formats.iter().all(|format| unique.insert(*format)) {
        return false;
    }
    match subject_binding_mode.unwrap_or(SubjectBindingMode::AudienceScoped) {
        SubjectBindingMode::AudienceScoped => {
            !formats.contains(&DefinitionResponseFormat::SdJwtVcBatch)
        }
        SubjectBindingMode::HolderBound => {
            !formats.contains(&DefinitionResponseFormat::SignedJws)
                && !formats.contains(&DefinitionResponseFormat::UnsignedJson)
        }
    }
}

fn valid_subjects(subjects: &[DefinitionSubject]) -> bool {
    let mut roles = BTreeSet::new();
    subjects.iter().all(|subject| {
        bounded_lowercase_name(&subject.role, 64)
            && roles.insert(subject.role.as_str())
            && bounded_lowercase_name(&subject.selector.profile, 128)
            && (1..=8192).contains(&subject.selector.maximum_aggregate_bytes)
            && (1..=16).contains(&subject.selector.fields.len())
            && valid_selector_fields(
                &subject.selector.fields,
                subject.selector.maximum_aggregate_bytes,
            )
    })
}

fn valid_selector_fields(fields: &[SelectorField], maximum_aggregate_bytes: u64) -> bool {
    let mut names = BTreeSet::new();
    fields.iter().all(|field| {
        if !bounded_lowercase_name(field.name(), 64) || !names.insert(field.name()) {
            return false;
        }
        match field {
            SelectorField::String {
                minimum_bytes,
                maximum_bytes,
                ..
            } => {
                (1..=8192).contains(minimum_bytes)
                    && (1..=8192).contains(maximum_bytes)
                    && minimum_bytes <= maximum_bytes
                    && *maximum_bytes <= maximum_aggregate_bytes
            }
            SelectorField::Uuid { .. } => maximum_aggregate_bytes >= 36,
            SelectorField::Date { .. } | SelectorField::Boolean { .. } => true,
            SelectorField::Integer {
                minimum, maximum, ..
            } => {
                (MINIMUM_SELECTOR_INTEGER..=MAXIMUM_SELECTOR_INTEGER).contains(minimum)
                    && (MINIMUM_SELECTOR_INTEGER..=MAXIMUM_SELECTOR_INTEGER).contains(maximum)
                    && minimum <= maximum
            }
            SelectorField::ControlledCode {
                scheme,
                version,
                maximum_bytes,
                ..
            } => {
                bounded_uri(scheme)
                    && !version.is_empty()
                    && version.len() <= 128
                    && (1..=8192).contains(maximum_bytes)
                    && *maximum_bytes <= maximum_aggregate_bytes
            }
        }
    })
}

fn valid_concepts(concepts: &[DefinitionConcept]) -> bool {
    let mut handles = BTreeSet::new();
    let mut identifiers = BTreeSet::new();
    concepts.iter().all(|concept| {
        valid_handle(&concept.handle)
            && handles.insert(concept.handle.as_str())
            && bounded_uri(&concept.concept)
            && identifiers.insert(concept.concept.as_str())
            && match &concept.form {
                DefinitionConceptForm::Scalar(_) => true,
                DefinitionConceptForm::List(form) => {
                    form.list.unique
                        && (1..=64).contains(&form.list.minimum_items)
                        && (1..=64).contains(&form.list.maximum_items)
                        && form.list.minimum_items <= form.list.maximum_items
                }
            }
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefinitionConcept {
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<LocalizedText>,
    pub concept: String,
    /// Claim name when a structured value is projected into an SD-JWT VC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sd_jwt_vc_claim: Option<String>,
    pub required: bool,
    pub form: DefinitionConceptForm,
}

impl DefinitionConcept {
    /// The verification expectation for a concept whose declared form is a
    /// scalar. Returns `None` for the two collection forms, whose expectation
    /// needs the cardinality the relying procedure states.
    #[must_use]
    pub fn scalar_expected_output(&self) -> Option<ExpectedOutputDocument> {
        self.form.scalar_form().map(|form| ExpectedOutputDocument {
            handle: self.handle.clone(),
            concept: self.concept.clone(),
            required: self.required,
            form: ExpectedFormDocument::Scalar(form),
        })
    }

    /// The verification expectation for a concept whose declared form is a
    /// collection. The complete published definition supplies the bounds.
    #[must_use]
    pub fn list_expected_output(&self) -> Option<ExpectedOutputDocument> {
        self.form.list().map(|list| ExpectedOutputDocument {
            handle: self.handle.clone(),
            concept: self.concept.clone(),
            required: self.required,
            form: ExpectedFormDocument::List(ExpectedListFormDocument {
                list: ExpectedListDocument {
                    items: match list.items {
                        DefinitionListItemForm::String => ExpectedListItemFormDocument::String,
                        DefinitionListItemForm::EntityReference => {
                            ExpectedListItemFormDocument::EntityReference
                        }
                    },
                    minimum_items: list.minimum_items,
                    maximum_items: list.maximum_items,
                    unique: list.unique,
                },
            }),
        })
    }
}

/// The declared public form of one concept. It is written as a mapping whose
/// `type` member names the form, with a list's members beside `type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefinitionConceptForm {
    Scalar(ConceptForm),
    List(DefinitionListForm),
}

impl Serialize for DefinitionConceptForm {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Scalar(form) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("type", form)?;
                map.end()
            }
            Self::List(form) => {
                let mut map = serializer.serialize_map(Some(5))?;
                map.serialize_entry("type", "list")?;
                map.serialize_entry("items", &form.list.items)?;
                map.serialize_entry("minimumItems", &form.list.minimum_items)?;
                map.serialize_entry("maximumItems", &form.list.maximum_items)?;
                map.serialize_entry("unique", &form.list.unique)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for DefinitionConceptForm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match <TaggedConceptForm as Deserialize>::deserialize(deserializer)?.into_definition() {
            Ok(form) => Ok(form),
            Err(refusal) => Err(D::Error::unknown_field(refusal.member, refusal.expected)),
        }
    }
}

/// The form as it is written: one variant per `type` value. Additive response
/// members are ignored, while known members that would change another
/// variant's semantics remain visible for explicit refusal.
#[derive(Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum TaggedConceptForm {
    Boolean {
        #[serde(flatten)]
        additive: BTreeMap<String, IgnoredAny>,
    },
    Integer {
        #[serde(flatten)]
        additive: BTreeMap<String, IgnoredAny>,
    },
    String {
        #[serde(flatten)]
        additive: BTreeMap<String, IgnoredAny>,
    },
    DateBucket {
        #[serde(flatten)]
        additive: BTreeMap<String, IgnoredAny>,
    },
    TimeBucket {
        #[serde(flatten)]
        additive: BTreeMap<String, IgnoredAny>,
    },
    EntityReference {
        #[serde(flatten)]
        additive: BTreeMap<String, IgnoredAny>,
    },
    Structured {
        #[serde(flatten)]
        additive: BTreeMap<String, IgnoredAny>,
    },
    List {
        items: DefinitionListItemForm,
        minimum_items: usize,
        maximum_items: usize,
        unique: bool,
        #[serde(flatten)]
        additive: BTreeMap<String, IgnoredAny>,
    },
}

tagged_union!(TaggedConceptForm);

struct RefusedConceptFormMember {
    member: &'static str,
    expected: &'static [&'static str],
}

impl TaggedConceptForm {
    fn into_definition(self) -> Result<DefinitionConceptForm, RefusedConceptFormMember> {
        const SCALAR_MEMBERS: &[&str] = &["type"];
        const LIST_MEMBERS: &[&str] = &["type", "items", "minimumItems", "maximumItems", "unique"];
        const LIST_ONLY_MEMBERS: &[&str] =
            &["items", "minimumItems", "maximumItems", "unique", "ordered"];

        let scalar = |additive: &BTreeMap<String, IgnoredAny>, form| {
            if let Some(member) = LIST_ONLY_MEMBERS
                .iter()
                .copied()
                .find(|member| additive.contains_key(*member))
            {
                return Err(RefusedConceptFormMember {
                    member,
                    expected: SCALAR_MEMBERS,
                });
            }
            Ok(DefinitionConceptForm::Scalar(form))
        };

        match self {
            Self::Boolean { additive } => scalar(&additive, ConceptForm::Boolean),
            Self::Integer { additive } => scalar(&additive, ConceptForm::Integer),
            Self::String { additive } => scalar(&additive, ConceptForm::String),
            Self::DateBucket { additive } => scalar(&additive, ConceptForm::DateBucket),
            Self::TimeBucket { additive } => scalar(&additive, ConceptForm::TimeBucket),
            Self::EntityReference { additive } => scalar(&additive, ConceptForm::EntityReference),
            Self::Structured { additive } => scalar(&additive, ConceptForm::Structured),
            Self::List {
                items,
                minimum_items,
                maximum_items,
                unique,
                additive,
            } => {
                if additive.contains_key("ordered") {
                    return Err(RefusedConceptFormMember {
                        member: "ordered",
                        expected: LIST_MEMBERS,
                    });
                }
                Ok(DefinitionConceptForm::List(DefinitionListForm {
                    list: DefinitionList {
                        items,
                        minimum_items,
                        maximum_items,
                        unique,
                    },
                }))
            }
        }
    }
}

impl DefinitionConceptForm {
    fn scalar_form(&self) -> Option<ExpectedScalarFormDocument> {
        match self {
            Self::Scalar(form) => Some(form.expected()),
            Self::List(_) => None,
        }
    }

    fn list(&self) -> Option<&DefinitionList> {
        match self {
            Self::Scalar(_) => None,
            Self::List(form) => Some(&form.list),
        }
    }

    /// Whether this published output is a bounded list form.
    #[must_use]
    pub fn is_list(&self) -> bool {
        matches!(self, Self::List(_))
    }
}

/// The list form's members, held apart from the form that names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionListForm {
    pub list: DefinitionList,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionList {
    pub items: DefinitionListItemForm,
    pub minimum_items: usize,
    pub maximum_items: usize,
    pub unique: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefinitionListItemForm {
    String,
    EntityReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConceptForm {
    Boolean,
    Integer,
    String,
    DateBucket,
    TimeBucket,
    EntityReference,
    Structured,
}

impl ConceptForm {
    /// The published value form each declared concept form takes on the wire.
    ///
    /// The mapping is stated by `products/evidence/contracts/`
    /// `supported-value-forms.yaml`. A bounded decimal is a JSON string
    /// carrying canonical decimal text, so its expected form is a string.
    #[must_use]
    pub fn expected(self) -> ExpectedScalarFormDocument {
        match self {
            Self::Boolean => ExpectedScalarFormDocument::Boolean,
            Self::Integer => ExpectedScalarFormDocument::Integer,
            Self::String => ExpectedScalarFormDocument::String,
            Self::DateBucket => ExpectedScalarFormDocument::DateBucket,
            Self::TimeBucket => ExpectedScalarFormDocument::TimeBucket,
            Self::EntityReference => ExpectedScalarFormDocument::EntityReference,
            Self::Structured => ExpectedScalarFormDocument::Structured,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCUMENT: &str = r#"{
      "schema": "registry.evidence-definitions/v1",
      "assuranceProfile": "local",
      "audience": "urn:example:client:audience:relying-party",
      "issuedBy": "urn:example:client:issuer",
      "providedBy": "urn:example:client:provider",
      "maximumHolderBoundBatchSize": 4,
      "definitions": [
        {
          "handle": "status-holds",
          "requirement": "urn:example:client:requirement:status:v1",
          "configurationRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
          "kind": "criterion",
          "evidenceType": "urn:example:client:evidence-type:status:v1",
          "purpose": "example-decision",
          "responseFormats": ["signed-jws", "sd-jwt-vc"],
          "referenceFrameworks": ["urn:example:client:framework:status:v1"],
          "subjects": [
            {
              "role": "subject",
              "cardinality": "one",
              "selector": {
                "profile": "record-lookup-v1",
                "valueOrigin": "request",
                "maximumAggregateBytes": 420,
                "fields": [
                  {"type": "string", "name": "record_reference", "minimumBytes": 1, "maximumBytes": 200},
                  {"type": "date", "name": "recorded_on"},
                  {"type": "integer", "name": "sequence", "minimum": 0, "maximum": 10},
                  {"type": "boolean", "name": "confirmed"},
                  {"type": "controlled-code", "name": "office", "scheme": "urn:example:client:scheme:office", "version": "1", "maximumBytes": 32}
                ]
              }
            }
          ],
          "concepts": [{"handle": "status-holds", "concept": "urn:example:client:concept:status-holds", "required": true, "form": {"type": "boolean"}}]
        }
      ]
    }"#;

    fn document() -> EvidenceDefinitionsDocument {
        serde_json::from_str(DOCUMENT).expect("the discovery document parses")
    }

    #[test]
    fn the_discovery_document_parses_into_closed_types() {
        let document = document();
        assert_eq!(document.schema, EVIDENCE_DEFINITIONS_SCHEMA_V1);
        assert_eq!(document.assurance_profile, AssuranceProfile::Local);
        assert_eq!(document.maximum_holder_bound_batch_size, 4);
        let definition = document
            .definition("urn:example:client:requirement:status:v1")
            .expect("the requirement is present");
        assert_eq!(definition.kind, DefinitionKind::Criterion);
        assert_eq!(
            definition.subjects[0].cardinality,
            DefinitionCardinality::One
        );
        assert_eq!(
            definition.subjects[0].selector.value_origin,
            SelectorValueOrigin::Request
        );
        assert_eq!(
            definition.subjects[0]
                .selector
                .fields
                .iter()
                .map(SelectorField::name)
                .collect::<Vec<_>>(),
            [
                "record_reference",
                "recorded_on",
                "sequence",
                "confirmed",
                "office"
            ]
        );
        assert!(document
            .definition("urn:example:client:requirement:absent")
            .is_none());
    }

    #[test]
    fn a_definitions_document_without_display_still_parses() {
        let parsed = document();
        let wire = serde_json::to_value(&parsed).expect("the discovery document serializes");
        let definition = &wire["definitions"][0];
        let concept = &definition["concepts"][0];
        assert!(wire.get("issuerDisplay").is_none());
        assert!(definition.get("label").is_none());
        assert!(definition.get("display").is_none());
        assert!(concept.get("label").is_none());
        assert!(concept.get("sdJwtVcClaim").is_none());
    }

    fn document_with_display() -> serde_json::Value {
        use serde_json::json;

        let mut wire: serde_json::Value = serde_json::from_str(DOCUMENT).expect("valid fixture");
        wire["issuerDisplay"] = json!({
            "label": {"en": "Registry", "fr": "Registre"},
            "logo": {"uri": "https://example.org/seal.png", "altText": "Seal"}
        });
        let definition = &mut wire["definitions"][0];
        definition["label"] = json!({"en": "Status certificate", "fr": "Attestation de statut"});
        definition["display"] = json!({
            "order": ["status-record", "status-holds"],
            "logo": {
                "uri": "https://example.org/card.png?v=3",
                "altText": {"en": "Certificate", "fr": "Attestation"}
            },
            "backgroundColor": "#12107C",
            "textColor": "#FFFFFF"
        });
        let concepts = definition["concepts"]
            .as_array_mut()
            .expect("the definition lists its concepts");
        concepts[0]["label"] = json!({"en": "Active", "fr": "Actif"});
        concepts.push(json!({
            "handle": "status-record",
            "concept": "urn:example:client:concept:status-record",
            "required": true,
            "form": {"type": "structured"},
            "label": "Status details",
            "sdJwtVcClaim": "status_details"
        }));
        wire
    }

    #[test]
    fn display_members_round_trip() {
        let wire = document_with_display();
        let parsed: EvidenceDefinitionsDocument =
            serde_json::from_value(wire.clone()).expect("the document with display parses");
        assert_eq!(
            serde_json::to_value(&parsed).expect("the discovery document serializes"),
            wire
        );
    }

    #[test]
    fn display_objects_reject_unknown_members() {
        for path in [
            "/issuerDisplay",
            "/issuerDisplay/logo",
            "/definitions/0/display",
            "/definitions/0/display/logo",
        ] {
            let mut wire = document_with_display();
            wire.pointer_mut(path).expect("display object")["unexpected"] = true.into();
            let Err(error) = serde_json::from_value::<EvidenceDefinitionsDocument>(wire) else {
                panic!("{path} accepted an unknown member");
            };
            assert!(
                error.to_string().contains("unknown field `unexpected`"),
                "{path}"
            );
        }
    }

    fn valid_selector_values() -> BTreeMap<String, SelectorValue> {
        BTreeMap::from([
            (
                "record_reference".to_owned(),
                SelectorValue::String("record-1".to_owned()),
            ),
            (
                "recorded_on".to_owned(),
                SelectorValue::String("2026-09-30".to_owned()),
            ),
            ("sequence".to_owned(), SelectorValue::Integer(4)),
            ("confirmed".to_owned(), SelectorValue::Boolean(true)),
            (
                "office".to_owned(),
                SelectorValue::String("central".to_owned()),
            ),
        ])
    }

    #[test]
    fn request_selector_values_must_match_the_published_types_and_bounds() {
        let selector = &document().definitions[0].subjects[0].selector;
        assert!(selector.accepts_request_values(&valid_selector_values()));

        let mut cases = Vec::new();
        let mut wrong_type = valid_selector_values();
        wrong_type.insert("record_reference".to_owned(), SelectorValue::Integer(1));
        cases.push(("wrong scalar type", wrong_type));

        let mut short_string = valid_selector_values();
        short_string.insert(
            "record_reference".to_owned(),
            SelectorValue::String(String::new()),
        );
        cases.push(("string below minimumBytes", short_string));

        let mut long_string = valid_selector_values();
        long_string.insert(
            "record_reference".to_owned(),
            SelectorValue::String("x".repeat(201)),
        );
        cases.push(("string above maximumBytes", long_string));

        let mut invalid_date = valid_selector_values();
        invalid_date.insert(
            "recorded_on".to_owned(),
            SelectorValue::String("2026-02-30".to_owned()),
        );
        cases.push(("invalid date", invalid_date));

        for spelling in ["+2024-1-01", "2024-01- 1", "-024-01-01"] {
            let mut non_canonical_date = valid_selector_values();
            non_canonical_date.insert(
                "recorded_on".to_owned(),
                SelectorValue::String(spelling.to_owned()),
            );
            cases.push(("non-canonical date spelling", non_canonical_date));
        }

        let mut integer_outside_range = valid_selector_values();
        integer_outside_range.insert("sequence".to_owned(), SelectorValue::Integer(11));
        cases.push(("integer outside range", integer_outside_range));

        let mut empty_code = valid_selector_values();
        empty_code.insert("office".to_owned(), SelectorValue::String(String::new()));
        cases.push(("empty controlled code", empty_code));

        let mut long_code = valid_selector_values();
        long_code.insert("office".to_owned(), SelectorValue::String("x".repeat(33)));
        cases.push(("controlled code above maximumBytes", long_code));

        let mut missing_field = valid_selector_values();
        missing_field.remove("office");
        cases.push(("missing field", missing_field));

        for (label, values) in cases {
            assert!(
                !selector.accepts_request_values(&values),
                "{label} was accepted"
            );
        }
    }

    #[test]
    fn non_request_selector_origins_do_not_accept_caller_values() {
        let mut selector = document().definitions[0].subjects[0].selector.clone();
        selector.value_origin = SelectorValueOrigin::AuthenticatedContext;
        assert!(!selector.accepts_request_values(&valid_selector_values()));
    }

    #[test]
    fn a_missing_holder_bound_batch_maximum_defaults_to_one() {
        let earlier = DOCUMENT.replace(r#""maximumHolderBoundBatchSize": 4,"#, "");
        let document: EvidenceDefinitionsDocument =
            serde_json::from_str(&earlier).expect("the earlier v1 document parses");
        assert_eq!(document.maximum_holder_bound_batch_size, 1);
    }

    #[test]
    fn the_retired_holder_bound_batch_member_is_refused_as_an_unknown_member() {
        assert!(DOCUMENT.contains(r#""maximumHolderBoundBatchSize": 4,"#));
        let retired = DOCUMENT.replace(
            r#""maximumHolderBoundBatchSize": 4,"#,
            r#""holderBoundBatchMaxSize": 4,"#,
        );
        let error = serde_json::from_str::<EvidenceDefinitionsDocument>(&retired)
            .expect_err("the retired member is not read");
        assert!(
            error.to_string().contains("unknown field"),
            "the retired member is refused as any unknown member is: {error}"
        );
    }

    #[test]
    fn a_discovered_holder_bound_batch_maximum_must_be_one_through_sixteen() {
        for value in [0, 17, u16::MAX] {
            let outside_contract = DOCUMENT.replace(
                r#""maximumHolderBoundBatchSize": 4"#,
                &format!(r#""maximumHolderBoundBatchSize": {value}"#),
            );
            assert!(
                serde_json::from_str::<EvidenceDefinitionsDocument>(&outside_contract).is_err(),
                "a ceiling of {value} must be refused"
            );
        }
    }

    #[test]
    fn a_requirement_with_two_authorized_shapes_yields_no_single_definition() {
        // A deployment keys its discovery candidates on requirement, purpose,
        // and selector profile together, so one requirement can carry several
        // authorized shapes. Answering with whichever happened to serialize
        // first would have the relying party author a request, and close a
        // verification policy, for a purpose it never chose, and verification
        // would pass because the deployment did issue for that purpose.
        let mut document = document();
        let mut other_purpose = document.definitions[0].clone();
        other_purpose.purpose = "other-decision".to_owned();
        document.definitions.push(other_purpose);
        // Two shapes of one requirement are distinct items, so the definitions
        // contract's `uniqueItems` does not stop a deployment sending this.
        let round_tripped: EvidenceDefinitionsDocument = serde_json::from_str(
            &serde_json::to_string(&document).expect("the two shape document serializes"),
        )
        .expect("the two shape document parses");
        assert_eq!(round_tripped.definitions.len(), 2);
        assert!(round_tripped
            .definition("urn:example:client:requirement:status:v1")
            .is_none());
        // The entries stay visible, so a caller that wants to disambiguate on
        // purpose or selector profile still can.
        assert!(round_tripped
            .definitions
            .iter()
            .any(|definition| definition.purpose == "other-decision"));
    }

    #[test]
    fn each_definition_carries_its_own_configuration_revision() {
        // A deployment serves several requirements from one bundle and each
        // publishes the revision its own assertions carry. A relying procedure
        // that pinned a document-level value would break whenever an unrelated
        // requirement's configuration changed, so the field lives here.
        let mut document = document();
        let mut other_requirement = document.definitions[0].clone();
        other_requirement.requirement = "urn:example:client:requirement:other:v1".to_owned();
        other_requirement.configuration_revision = format!("sha256:{}", "1".repeat(64));
        document.definitions.push(other_requirement);
        let round_tripped: EvidenceDefinitionsDocument = serde_json::from_str(
            &serde_json::to_string(&document).expect("the two requirement document serializes"),
        )
        .expect("the two requirement document parses");
        assert_eq!(
            round_tripped
                .definition("urn:example:client:requirement:status:v1")
                .expect("the first requirement is present")
                .configuration_revision,
            format!("sha256:{}", "0".repeat(64))
        );
        assert_eq!(
            round_tripped
                .definition("urn:example:client:requirement:other:v1")
                .expect("the second requirement is present")
                .configuration_revision,
            format!("sha256:{}", "1".repeat(64))
        );
    }

    #[test]
    fn an_additive_document_member_is_ignored() {
        let document_level = DOCUMENT.replace(
            r#""assuranceProfile": "local","#,
            r#""assuranceProfile": "local", "configurationRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000","#,
        );
        let parsed: EvidenceDefinitionsDocument =
            serde_json::from_str(&document_level).expect("additive members are ignored");
        assert_eq!(parsed, document());
    }

    #[test]
    fn a_definition_without_the_binding_mode_key_deserializes_to_no_mode() {
        // Absence means audience-scoped, and a definitions document served
        // before binding modes existed carries no such key at all, so this
        // must parse rather than fail.
        let definition = &document().definitions[0];
        assert_eq!(definition.subject_binding_mode, None);
    }

    #[test]
    fn a_definition_with_the_holder_bound_key_deserializes_to_the_holder_bound_mode() {
        let holder_bound = DOCUMENT.replace(
            r#""kind": "criterion","#,
            r#""kind": "criterion", "subjectBindingMode": "holder-bound","#,
        );
        assert_ne!(holder_bound, DOCUMENT, "the binding mode rewrite applies");
        let document: EvidenceDefinitionsDocument =
            serde_json::from_str(&holder_bound).expect("the holder-bound document parses");
        assert_eq!(
            document.definitions[0].subject_binding_mode,
            Some(SubjectBindingMode::HolderBound)
        );
    }

    #[test]
    fn an_audience_scoped_definition_reserializes_without_the_binding_mode_key() {
        // Absence is the audience-scoped mode, so re-emitting the key as an
        // explicit null would publish a shape the definitions contract does not
        // describe, and would hand a relying party a value to resolve where the
        // deployment stated none.
        let value =
            serde_json::to_value(&document().definitions[0]).expect("the definition serializes");
        assert!(!value
            .as_object()
            .expect("a definition serializes as an object")
            .contains_key("subjectBindingMode"));
    }

    const ALTERNATIVES: &str = r#""channel": "source", "alternatives": [{
      "channel": "holder-presented",
      "responseFormats": ["signed-jws"],
      "subjects": [{
        "role": "subject",
        "cardinality": "one",
        "selector": {
          "profile": "session-reference-v1",
          "valueOrigin": "request",
          "maximumAggregateBytes": 128,
          "fields": [{"type": "string", "name": "session_reference", "minimumBytes": 1, "maximumBytes": 128}]
        }
      }]
    }],"#;

    fn two_channel_document(alternatives: &str) -> String {
        DOCUMENT.replace(
            r#""kind": "criterion","#,
            &format!(r#""kind": "criterion", {alternatives}"#),
        )
    }

    #[test]
    fn a_definition_granted_on_two_channels_parses_and_picks_a_shape_by_channel() {
        let parsed: EvidenceDefinitionsDocument =
            serde_json::from_str(&two_channel_document(ALTERNATIVES)).expect("the document parses");
        parsed.validate_for_request().expect("the catalog is valid");
        let definition = &parsed.definitions[0];
        assert_eq!(definition.channel, Some(ChannelKind::Source));
        assert_eq!(
            definition.channels(),
            [ChannelKind::Source, ChannelKind::HolderPresented]
        );
        let source = definition.request_shape(ChannelKind::Source).unwrap();
        assert_eq!(source.subjects[0].selector.profile, "record-lookup-v1");
        assert_eq!(
            source.response_formats,
            [
                DefinitionResponseFormat::SignedJws,
                DefinitionResponseFormat::SdJwtVc
            ]
        );
        let presented = definition
            .request_shape(ChannelKind::HolderPresented)
            .unwrap();
        assert_eq!(presented.channel, ChannelKind::HolderPresented);
        assert_eq!(
            presented.subjects[0].selector.profile,
            "session-reference-v1"
        );
        assert_eq!(
            presented.response_formats,
            [DefinitionResponseFormat::SignedJws]
        );
        let reserialized: EvidenceDefinitionsDocument =
            serde_json::from_value(serde_json::to_value(&parsed).unwrap()).unwrap();
        assert_eq!(reserialized, parsed);
    }

    #[test]
    fn a_definition_without_channel_members_is_the_source_channel_alone() {
        let parsed = document();
        parsed.validate_for_request().expect("the catalog is valid");
        let definition = &parsed.definitions[0];
        assert_eq!(definition.channel, None);
        assert_eq!(definition.own_channel(), ChannelKind::Source);
        assert_eq!(definition.channels(), [ChannelKind::Source]);
        assert!(definition.request_shape(ChannelKind::Source).is_some());
        assert!(definition
            .request_shape(ChannelKind::HolderPresented)
            .is_none());
        let wire = serde_json::to_value(&parsed).unwrap();
        assert!(wire["definitions"][0].get("channel").is_none());
        assert!(wire["definitions"][0].get("alternatives").is_none());
    }

    #[test]
    fn an_unknown_channel_name_is_refused() {
        for document in [
            two_channel_document(ALTERNATIVES)
                .replace(r#""channel": "source""#, r#""channel": "carrier-pigeon""#),
            two_channel_document(ALTERNATIVES).replace(
                r#""channel": "holder-presented""#,
                r#""channel": "carrier-pigeon""#,
            ),
        ] {
            assert!(serde_json::from_str::<EvidenceDefinitionsDocument>(&document).is_err());
        }
    }

    #[test]
    fn a_repeated_or_unannounced_channel_is_refused_by_catalog_validation() {
        let same_as_own = two_channel_document(ALTERNATIVES)
            .replace(r#""channel": "holder-presented""#, r#""channel": "source""#);
        let without_own = two_channel_document(ALTERNATIVES).replace(
            r#""channel": "source", "alternatives""#,
            r#""alternatives""#,
        );
        let presented_own = two_channel_document(ALTERNATIVES).replace(
            r#""channel": "source", "alternatives""#,
            r#""channel": "holder-presented", "alternatives""#,
        );
        let duplicated = {
            let one = &ALTERNATIVES
                [ALTERNATIVES.find("[{").unwrap() + 1..ALTERNATIVES.rfind("}]").unwrap() + 1];
            two_channel_document(&format!(
                r#""channel": "source", "alternatives": [{one}, {one}],"#
            ))
        };
        for (name, document) in [
            ("alternative repeats the entry's channel", same_as_own),
            ("alternatives without a stated channel", without_own),
            (
                "alternative repeats the entry's holder-presented channel",
                presented_own,
            ),
            ("alternative channel listed twice", duplicated),
        ] {
            let parsed: EvidenceDefinitionsDocument = serde_json::from_str(&document).expect(name);
            assert!(parsed.validate_for_request().is_err(), "{name}");
        }
    }

    #[test]
    fn an_alternative_is_validated_like_the_entry_it_belongs_to() {
        for (name, document) in [
            (
                "format outside the closed set",
                two_channel_document(ALTERNATIVES).replace(r#""responseFormats": ["signed-jws"],"#, r#""responseFormats": ["signed-jws", "signed-jws"],"#),
            ),
            (
                "invalid selector profile",
                two_channel_document(ALTERNATIVES).replace("session-reference-v1", "Session"),
            ),
            (
                "no selector fields",
                two_channel_document(ALTERNATIVES).replace(
                    r#"[{"type": "string", "name": "session_reference", "minimumBytes": 1, "maximumBytes": 128}]"#,
                    "[]",
                ),
            ),
            (
                "alternative field bound above aggregate ceiling",
                two_channel_document(ALTERNATIVES).replace(
                    r#""maximumAggregateBytes": 128,"#,
                    r#""maximumAggregateBytes": 64,"#,
                ),
            ),
        ] {
            let parsed: EvidenceDefinitionsDocument = serde_json::from_str(&document).expect(name);
            assert!(parsed.validate_for_request().is_err(), "{name}");
        }
    }

    #[test]
    fn additive_members_are_ignored_at_each_response_object_boundary() {
        let extended = DOCUMENT
            .replace(
                r#""schema": "registry.evidence-definitions/v1","#,
                r#""schema": "registry.evidence-definitions/v1", "sourcePlan": "leaked","#,
            )
            .replace(
                r#""handle": "status-holds","#,
                r#""handle": "status-holds", "futureDefinitionMember": true,"#,
            )
            .replace(
                r#""role": "subject","#,
                r#""role": "subject", "futureSubjectMember": true,"#,
            )
            .replace(
                r#""profile": "record-lookup-v1","#,
                r#""profile": "record-lookup-v1", "futureSelectorMember": true,"#,
            )
            .replace(
                r#""type": "string", "name": "record_reference","#,
                r#""type": "string", "futureFieldMember": true, "name": "record_reference","#,
            )
            .replace(
                r#""form": {"type": "boolean"}"#,
                r#""form": {"type": "boolean", "futureFormMember": true}"#,
            );
        let parsed: EvidenceDefinitionsDocument =
            serde_json::from_str(&extended).expect("additive members are ignored");
        assert_eq!(parsed, document());
    }

    #[test]
    fn progressive_catalog_validation_closes_handles_roles_concepts_and_formats() {
        let cases = [
            (
                "invalid definition handle",
                DOCUMENT.replace(r#""handle": "status-holds""#, r#""handle": "Uppercase""#),
            ),
            (
                "invalid purpose",
                DOCUMENT.replace(
                    r#""purpose": "example-decision""#,
                    r#""purpose": "https://purpose.example.org""#,
                ),
            ),
            (
                "invalid role",
                DOCUMENT.replace(r#""role": "subject""#, r#""role": "Subject""#),
            ),
            (
                "invalid selector profile",
                DOCUMENT.replace(
                    r#""profile": "record-lookup-v1""#,
                    r#""profile": "urn:example:selector""#,
                ),
            ),
            (
                "invalid selector field name",
                DOCUMENT.replace(
                    r#""name": "record_reference""#,
                    r#""name": "RecordReference""#,
                ),
            ),
            ("invalid output handle", {
                let mut document = document();
                document.definitions[0].concepts[0].handle = "StatusHolds".to_owned();
                serde_json::to_string(&document).expect("document serializes")
            }),
            ("duplicate definition handle", {
                let mut document = document();
                let mut duplicate = document.definitions[0].clone();
                duplicate.requirement = "urn:example:other".to_owned();
                document.definitions.push(duplicate);
                serde_json::to_string(&document).expect("document serializes")
            }),
            ("duplicate role", {
                let mut document = document();
                let duplicate = document.definitions[0].subjects[0].clone();
                document.definitions[0].subjects.push(duplicate);
                serde_json::to_string(&document).expect("document serializes")
            }),
            ("duplicate concept handle", {
                let mut document = document();
                let mut duplicate = document.definitions[0].concepts[0].clone();
                duplicate.concept = "urn:example:another-concept".to_owned();
                document.definitions[0].concepts.push(duplicate);
                serde_json::to_string(&document).expect("document serializes")
            }),
            ("duplicate concept identifier", {
                let mut document = document();
                let mut duplicate = document.definitions[0].concepts[0].clone();
                duplicate.handle = "another-concept".to_owned();
                document.definitions[0].concepts.push(duplicate);
                serde_json::to_string(&document).expect("document serializes")
            }),
            ("duplicate response format", {
                let mut document = document();
                document.definitions[0]
                    .response_formats
                    .push(DefinitionResponseFormat::SignedJws);
                serde_json::to_string(&document).expect("document serializes")
            }),
        ];
        for (label, serialized) in cases {
            let document: EvidenceDefinitionsDocument =
                serde_json::from_str(&serialized).expect("shape remains strict JSON");
            assert!(
                document.validate_for_request().is_err(),
                "{label} was accepted"
            );
        }
    }

    #[test]
    fn progressive_catalog_validation_closes_selector_and_list_bounds() {
        let list_document = |minimum_items, maximum_items, unique| {
            let mut document = document();
            document.definitions[0].concepts[0].form =
                DefinitionConceptForm::List(DefinitionListForm {
                    list: DefinitionList {
                        items: DefinitionListItemForm::String,
                        minimum_items,
                        maximum_items,
                        unique,
                    },
                });
            document
        };
        for document in [
            list_document(0, 1, true),
            list_document(2, 1, true),
            list_document(1, 65, true),
            list_document(1, 2, false),
        ] {
            assert!(document.validate_for_request().is_err());
        }

        let mut string_bounds = document();
        string_bounds.definitions[0].subjects[0].selector.fields[0] = SelectorField::String {
            name: "record_reference".to_owned(),
            minimum_bytes: 5,
            maximum_bytes: 4,
        };
        assert!(string_bounds.validate_for_request().is_err());

        let mut integer_bounds = document();
        integer_bounds.definitions[0].subjects[0].selector.fields[2] = SelectorField::Integer {
            name: "sequence".to_owned(),
            minimum: 11,
            maximum: 10,
        };
        assert!(integer_bounds.validate_for_request().is_err());
    }

    #[test]
    fn progressive_catalog_validation_closes_schema_selector_and_binding_mode_drift() {
        let mut wrong_schema = document();
        wrong_schema.schema = "registry.evidence-client-contracts/v1".to_owned();
        assert!(wrong_schema.validate_for_request().is_err());

        let mut duplicate_selector = document();
        let duplicate = duplicate_selector.definitions[0].subjects[0]
            .selector
            .fields[0]
            .clone();
        duplicate_selector.definitions[0].subjects[0]
            .selector
            .fields
            .push(duplicate);
        assert!(duplicate_selector.validate_for_request().is_err());

        let mut audience_batch = document();
        audience_batch.definitions[0]
            .response_formats
            .push(DefinitionResponseFormat::SdJwtVcBatch);
        assert!(audience_batch.validate_for_request().is_err());

        let mut holder_signed = document();
        holder_signed.definitions[0].subject_binding_mode = Some(SubjectBindingMode::HolderBound);
        assert!(holder_signed.validate_for_request().is_err());
    }

    #[test]
    fn every_scalar_concept_form_maps_to_one_expected_value_form() {
        let cases = [
            (ConceptForm::Boolean, ExpectedScalarFormDocument::Boolean),
            (ConceptForm::String, ExpectedScalarFormDocument::String),
            (ConceptForm::Integer, ExpectedScalarFormDocument::Integer),
            (
                ConceptForm::DateBucket,
                ExpectedScalarFormDocument::DateBucket,
            ),
            (
                ConceptForm::TimeBucket,
                ExpectedScalarFormDocument::TimeBucket,
            ),
            (
                ConceptForm::EntityReference,
                ExpectedScalarFormDocument::EntityReference,
            ),
            (
                ConceptForm::Structured,
                ExpectedScalarFormDocument::Structured,
            ),
        ];
        for (form, expected) in cases {
            let concept = DefinitionConcept {
                handle: "one".to_owned(),
                label: None,
                concept: "urn:example:client:concept:one".to_owned(),
                sd_jwt_vc_claim: None,
                required: true,
                form: DefinitionConceptForm::Scalar(form),
            };
            let output = concept
                .scalar_expected_output()
                .expect("a scalar form has a scalar expectation");
            // The verification policy types carry no equality, so the wire
            // form they serialize to is what these tests compare.
            assert_eq!(
                serde_json::to_value(&output.form).expect("the form serializes"),
                serde_json::to_value(ExpectedFormDocument::Scalar(expected))
                    .expect("the form serializes")
            );
            assert!(concept.list_expected_output().is_none());
        }
    }

    #[test]
    fn a_collection_concept_form_needs_caller_supplied_bounds() {
        for items in [
            DefinitionListItemForm::String,
            DefinitionListItemForm::EntityReference,
        ] {
            let concept = DefinitionConcept {
                handle: "many".to_owned(),
                label: None,
                concept: "urn:example:client:concept:many".to_owned(),
                sd_jwt_vc_claim: None,
                required: true,
                form: DefinitionConceptForm::List(DefinitionListForm {
                    list: DefinitionList {
                        items,
                        minimum_items: 1,
                        maximum_items: 4,
                        unique: true,
                    },
                }),
            };
            assert!(concept.scalar_expected_output().is_none());
            let output = concept
                .list_expected_output()
                .expect("a collection form has a collection expectation");
            assert_eq!(
                serde_json::to_value(&output.form).expect("the form serializes"),
                serde_json::json!({"type": "list", "items": match items { DefinitionListItemForm::String => "string", DefinitionListItemForm::EntityReference => "entity-reference" }, "minimumItems": 1, "maximumItems": 4, "unique": true})
            );
        }
    }

    fn list_form(items: DefinitionListItemForm) -> DefinitionConceptForm {
        DefinitionConceptForm::List(DefinitionListForm {
            list: DefinitionList {
                items,
                minimum_items: 1,
                maximum_items: 4,
                unique: true,
            },
        })
    }

    #[test]
    fn a_concept_form_is_a_mapping_tagged_by_type() {
        for (form, written) in [
            (ConceptForm::Boolean, "boolean"),
            (ConceptForm::Integer, "integer"),
            (ConceptForm::String, "string"),
            (ConceptForm::DateBucket, "date-bucket"),
            (ConceptForm::TimeBucket, "time-bucket"),
            (ConceptForm::EntityReference, "entity-reference"),
            (ConceptForm::Structured, "structured"),
        ] {
            let form = DefinitionConceptForm::Scalar(form);
            let wire = serde_json::to_value(&form).expect("the form serializes");
            assert_eq!(wire, serde_json::json!({"type": written}));
            assert_eq!(
                serde_json::from_value::<DefinitionConceptForm>(wire).expect("the form reads back"),
                form
            );
        }
        for (items, written) in [
            (DefinitionListItemForm::String, "string"),
            (DefinitionListItemForm::EntityReference, "entity-reference"),
        ] {
            let form = list_form(items);
            let wire = serde_json::to_value(&form).expect("the form serializes");
            assert_eq!(
                wire,
                serde_json::json!({
                    "type": "list",
                    "items": written,
                    "minimumItems": 1,
                    "maximumItems": 4,
                    "unique": true
                })
            );
            assert_eq!(
                serde_json::from_value::<DefinitionConceptForm>(wire).expect("the form reads back"),
                form
            );
        }
    }

    #[test]
    fn an_untagged_concept_form_is_refused() {
        for written in [
            serde_json::json!("boolean"),
            serde_json::json!("entity-reference"),
            serde_json::json!({"list": {"items": "string", "minimumItems": 1, "maximumItems": 4, "unique": true}}),
            serde_json::json!({"items": "string", "minimumItems": 1, "maximumItems": 4, "unique": true}),
            serde_json::json!({"boolean": {}}),
            serde_json::json!({}),
        ] {
            assert!(
                serde_json::from_value::<DefinitionConceptForm>(written.clone()).is_err(),
                "{written} read as a concept form"
            );
        }
    }

    #[test]
    fn a_concept_form_refuses_known_members_that_do_not_belong_to_its_variant() {
        for written in [
            serde_json::json!({"type": "boolean", "unique": true}),
            serde_json::json!({"type": "structured", "items": "string"}),
            serde_json::json!({"type": "list", "items": "string", "minimumItems": 1, "maximumItems": 4, "unique": true, "ordered": true}),
            serde_json::json!({"type": "list", "items": "string", "minimumItems": 1, "maximumItems": 4}),
            serde_json::json!({"type": "list", "items": "boolean", "minimumItems": 1, "maximumItems": 4, "unique": true}),
        ] {
            assert!(
                serde_json::from_value::<DefinitionConceptForm>(written.clone()).is_err(),
                "{written} read as a concept form"
            );
        }
        let refusal =
            serde_json::from_value::<DefinitionConceptForm>(serde_json::json!({"type": "decimal"}))
                .expect_err("an unknown form is refused")
                .to_string();
        for form in [
            "boolean",
            "integer",
            "string",
            "date-bucket",
            "time-bucket",
            "entity-reference",
            "structured",
            "list",
        ] {
            assert!(refusal.contains(&format!("`{form}`")), "{form}: {refusal}");
        }
    }

    #[test]
    fn a_known_wrong_variant_member_is_reported_as_the_unknown_member() {
        for (written, member) in [
            (
                serde_json::json!({"type": "boolean", "unique": true}),
                "unique",
            ),
            (
                serde_json::json!({
                    "type": "list",
                    "items": "string",
                    "minimumItems": 1,
                    "maximumItems": 4,
                    "unique": true,
                    "ordered": true
                }),
                "ordered",
            ),
        ] {
            let refusal = serde_json::from_value::<DefinitionConceptForm>(written.clone())
                .expect_err("the known wrong-variant member is refused")
                .to_string();
            assert!(
                refusal.starts_with(&format!("unknown field `{member}`")),
                "{written} reported the wrong refusal: {refusal}"
            );
        }
    }

    #[test]
    fn accepts_request_values_refuses_values_over_the_aggregate_ceiling() {
        let selector: DefinitionSelector = serde_json::from_value(serde_json::json!({
            "profile": "two-field-v1",
            "valueOrigin": "request",
            "maximumAggregateBytes": 8192,
            "fields": [
                {"type": "string", "name": "first", "minimumBytes": 1, "maximumBytes": 8192},
                {"type": "string", "name": "second", "minimumBytes": 1, "maximumBytes": 8192}
            ]
        }))
        .expect("two-field selector parses");

        let over_ten_thousand = BTreeMap::from([
            ("first".to_owned(), SelectorValue::String("a".repeat(5_000))),
            (
                "second".to_owned(),
                SelectorValue::String("b".repeat(5_000)),
            ),
        ]);
        assert!(
            !selector.accepts_request_values(&over_ten_thousand),
            "5,000 + 5,000 bytes exceeds an 8,192-byte aggregate ceiling"
        );

        let exact_ceiling = BTreeMap::from([
            ("first".to_owned(), SelectorValue::String("a".repeat(4_096))),
            (
                "second".to_owned(),
                SelectorValue::String("b".repeat(4_096)),
            ),
        ]);
        assert!(
            selector.accepts_request_values(&exact_ceiling),
            "4,096 + 4,096 bytes equals the 8,192-byte ceiling and must pass"
        );

        let one_over = BTreeMap::from([
            ("first".to_owned(), SelectorValue::String("a".repeat(4_096))),
            (
                "second".to_owned(),
                SelectorValue::String("b".repeat(4_097)),
            ),
        ]);
        assert!(
            !selector.accepts_request_values(&one_over),
            "4,096 + 4,097 bytes exceeds the 8,192-byte ceiling by one byte"
        );

        // Multi-byte UTF-8 characters count their UTF-8 byte length, not character count.
        let utf8_exact = BTreeMap::from([
            (
                "first".to_owned(),
                SelectorValue::String("\u{00e9}".repeat(2_048)),
            ),
            (
                "second".to_owned(),
                SelectorValue::String("\u{00e9}".repeat(2_048)),
            ),
        ]);
        assert!(
            selector.accepts_request_values(&utf8_exact),
            "4,096 + 4,096 UTF-8 bytes equals the ceiling"
        );
        let utf8_over = BTreeMap::from([
            (
                "first".to_owned(),
                SelectorValue::String("\u{00e9}".repeat(2_048)),
            ),
            (
                "second".to_owned(),
                SelectorValue::String(format!("{}x", "\u{00e9}".repeat(2_048))),
            ),
        ]);
        assert!(
            !selector.accepts_request_values(&utf8_over),
            "4,096 + 4,097 UTF-8 bytes exceeds the ceiling"
        );
    }

    #[test]
    fn aggregate_counts_integers_and_booleans_as_the_runtime_does() {
        // -1234 (5) + true (1) + uuid (36) + date (10) + controlled-code "R-\u{00e9}" (4) + string "a\u{00e9}" (3) = 59 bytes
        let selector_with_ceiling = |ceiling: u64| -> DefinitionSelector {
            serde_json::from_value(serde_json::json!({
                "profile": "mixed-v1",
                "valueOrigin": "request",
                "maximumAggregateBytes": ceiling,
                "fields": [
                    {"type": "integer", "name": "signed_count", "minimum": -10000, "maximum": 10000},
                    {"type": "boolean", "name": "confirmed"},
                    {"type": "uuid", "name": "subject_uuid"},
                    {"type": "date", "name": "recorded_on"},
                    {"type": "controlled-code", "name": "office", "scheme": "urn:example:client:scheme:office", "version": "1", "maximumBytes": 32},
                    {"type": "string", "name": "label", "minimumBytes": 1, "maximumBytes": 32}
                ]
            }))
            .expect("mixed selector parses")
        };

        let values = BTreeMap::from([
            ("signed_count".to_owned(), SelectorValue::Integer(-1234)),
            ("confirmed".to_owned(), SelectorValue::Boolean(true)),
            (
                "subject_uuid".to_owned(),
                SelectorValue::String("12345678-1234-1234-1234-123456789abc".to_owned()),
            ),
            (
                "recorded_on".to_owned(),
                SelectorValue::String("2026-09-30".to_owned()),
            ),
            (
                "office".to_owned(),
                SelectorValue::String("R-\u{00e9}".to_owned()),
            ),
            (
                "label".to_owned(),
                SelectorValue::String("a\u{00e9}".to_owned()),
            ),
        ]);

        assert!(
            selector_with_ceiling(59).accepts_request_values(&values),
            "5 + 1 + 36 + 10 + 4 + 3 = 59 must fit ceiling 59"
        );
        assert!(
            !selector_with_ceiling(58).accepts_request_values(&values),
            "5 + 1 + 36 + 10 + 4 + 3 = 59 must fail ceiling 58"
        );

        // Removing the minus sign saves exactly one byte (58 fits ceiling 58).
        let mut positive = values.clone();
        positive.insert("signed_count".to_owned(), SelectorValue::Integer(1234));
        assert!(
            selector_with_ceiling(58).accepts_request_values(&positive),
            "positive 1234 counts 4 bytes instead of 5"
        );
        assert!(
            !selector_with_ceiling(57).accepts_request_values(&positive),
            "58 total bytes must fail ceiling 57"
        );

        // Boolean false also counts 1 byte, and integer 0 counts 1 byte.
        let mut zero_and_false = values;
        zero_and_false.insert("signed_count".to_owned(), SelectorValue::Integer(0));
        zero_and_false.insert("confirmed".to_owned(), SelectorValue::Boolean(false));
        assert!(
            selector_with_ceiling(55).accepts_request_values(&zero_and_false),
            "1 + 1 + 36 + 10 + 4 + 3 = 55 must fit ceiling 55"
        );
        assert!(
            !selector_with_ceiling(54).accepts_request_values(&zero_and_false),
            "55 total bytes must fail ceiling 54"
        );
    }

    #[test]
    fn catalog_without_a_selector_aggregate_ceiling_fails_to_parse() {
        let missing = serde_json::json!({
            "schema": "registry.evidence-definitions/v1",
            "assuranceProfile": "local",
            "audience": "urn:example:client:audience:relying-party",
            "issuedBy": "urn:example:client:issuer",
            "providedBy": "urn:example:client:provider",
            "maximumHolderBoundBatchSize": 1,
            "definitions": [{
                "handle": "status-holds",
                "requirement": "urn:example:client:requirement:status:v1",
                "configurationRevision": format!("sha256:{}", "0".repeat(64)),
                "kind": "criterion",
                "evidenceType": "urn:example:client:evidence-type:status:v1",
                "purpose": "example-decision",
                "responseFormats": ["signed-jws"],
                "referenceFrameworks": ["urn:example:client:framework:status:v1"],
                "subjects": [{
                    "role": "subject",
                    "cardinality": "one",
                    "selector": {
                        "profile": "record-lookup-v1",
                        "valueOrigin": "request",
                        "fields": [{"type": "string", "name": "record_reference", "minimumBytes": 1, "maximumBytes": 64}]
                    }
                }],
                "concepts": [{"handle": "status-holds", "concept": "urn:example:client:concept:status-holds", "required": true, "form": {"type": "boolean"}}]
            }]
        });
        let error = serde_json::from_value::<EvidenceDefinitionsDocument>(missing)
            .expect_err("a selector without maximumAggregateBytes must fail to parse");
        assert!(
            error.to_string().contains("maximumAggregateBytes"),
            "unexpected parse error: {error}"
        );

        let missing_in_alternative = serde_json::json!({
            "schema": "registry.evidence-definitions/v1",
            "assuranceProfile": "local",
            "audience": "urn:example:client:audience:relying-party",
            "issuedBy": "urn:example:client:issuer",
            "providedBy": "urn:example:client:provider",
            "maximumHolderBoundBatchSize": 1,
            "definitions": [{
                "handle": "status-holds",
                "requirement": "urn:example:client:requirement:status:v1",
                "configurationRevision": format!("sha256:{}", "0".repeat(64)),
                "kind": "criterion",
                "channel": "source",
                "evidenceType": "urn:example:client:evidence-type:status:v1",
                "purpose": "example-decision",
                "responseFormats": ["signed-jws"],
                "referenceFrameworks": ["urn:example:client:framework:status:v1"],
                "subjects": [{
                    "role": "subject",
                    "cardinality": "one",
                    "selector": {
                        "profile": "record-lookup-v1",
                        "valueOrigin": "request",
                        "maximumAggregateBytes": 64,
                        "fields": [{"type": "string", "name": "record_reference", "minimumBytes": 1, "maximumBytes": 64}]
                    }
                }],
                "alternatives": [{
                    "channel": "holder-presented",
                    "responseFormats": ["signed-jws"],
                    "subjects": [{
                        "role": "subject",
                        "cardinality": "one",
                        "selector": {
                            "profile": "session-reference-v1",
                            "valueOrigin": "request",
                            "fields": [{"type": "string", "name": "session_reference", "minimumBytes": 1, "maximumBytes": 64}]
                        }
                    }]
                }],
                "concepts": [{"handle": "status-holds", "concept": "urn:example:client:concept:status-holds", "required": true, "form": {"type": "boolean"}}]
            }]
        });
        let error = serde_json::from_value::<EvidenceDefinitionsDocument>(missing_in_alternative)
            .expect_err("an alternative selector without maximumAggregateBytes must fail to parse");
        assert!(
            error.to_string().contains("maximumAggregateBytes"),
            "unexpected alternative parse error: {error}"
        );
    }

    #[test]
    fn catalog_with_a_field_bound_above_the_aggregate_ceiling_is_invalid() {
        let base_doc = |selector: serde_json::Value| -> EvidenceDefinitionsDocument {
            serde_json::from_value(serde_json::json!({
                "schema": "registry.evidence-definitions/v1",
                "assuranceProfile": "local",
                "audience": "urn:example:client:audience:relying-party",
                "issuedBy": "urn:example:client:issuer",
                "providedBy": "urn:example:client:provider",
                "maximumHolderBoundBatchSize": 1,
                "definitions": [{
                    "handle": "status-holds",
                    "requirement": "urn:example:client:requirement:status:v1",
                    "configurationRevision": format!("sha256:{}", "0".repeat(64)),
                    "kind": "criterion",
                    "evidenceType": "urn:example:client:evidence-type:status:v1",
                    "purpose": "example-decision",
                    "responseFormats": ["signed-jws"],
                    "referenceFrameworks": ["urn:example:client:framework:status:v1"],
                    "subjects": [{
                        "role": "subject",
                        "cardinality": "one",
                        "selector": selector
                    }],
                    "concepts": [{"handle": "status-holds", "concept": "urn:example:client:concept:status-holds", "required": true, "form": {"type": "boolean"}}]
                }]
            }))
            .expect("catalog fixture parses")
        };

        for (label, selector) in [
            (
                "ceiling zero",
                serde_json::json!({
                    "profile": "record-lookup-v1",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 0,
                    "fields": [{"type": "boolean", "name": "confirmed"}]
                }),
            ),
            (
                "ceiling above 8192",
                serde_json::json!({
                    "profile": "record-lookup-v1",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 8193,
                    "fields": [{"type": "boolean", "name": "confirmed"}]
                }),
            ),
            (
                "string maximumBytes above ceiling",
                serde_json::json!({
                    "profile": "record-lookup-v1",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 64,
                    "fields": [{"type": "string", "name": "record_reference", "minimumBytes": 1, "maximumBytes": 65}]
                }),
            ),
            (
                "controlled-code maximumBytes above ceiling",
                serde_json::json!({
                    "profile": "record-lookup-v1",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 16,
                    "fields": [{"type": "controlled-code", "name": "office", "scheme": "urn:example:client:scheme:office", "version": "1", "maximumBytes": 17}]
                }),
            ),
            (
                "uuid with ceiling below 36",
                serde_json::json!({
                    "profile": "record-lookup-v1",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 35,
                    "fields": [{"type": "uuid", "name": "subject_uuid"}]
                }),
            ),
        ] {
            let parsed = base_doc(selector);
            assert!(
                matches!(
                    parsed.validate_for_request(),
                    Err(EvidenceClientError::Configuration { .. })
                ),
                "{label} must fail catalog validation"
            );
        }

        // Exact boundaries pass validation.
        for (label, selector) in [
            (
                "uuid at ceiling 36",
                serde_json::json!({
                    "profile": "record-lookup-v1",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 36,
                    "fields": [{"type": "uuid", "name": "subject_uuid"}]
                }),
            ),
            (
                "two fields each equal to ceiling 8192",
                serde_json::json!({
                    "profile": "record-lookup-v1",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 8192,
                    "fields": [
                        {"type": "string", "name": "first", "minimumBytes": 1, "maximumBytes": 8192},
                        {"type": "string", "name": "second", "minimumBytes": 1, "maximumBytes": 8192}
                    ]
                }),
            ),
        ] {
            base_doc(selector)
                .validate_for_request()
                .unwrap_or_else(|error| panic!("{label} must pass catalog validation: {error:?}"));
        }
    }
}

#[cfg(test)]
mod uuid_selector_tests {
    use super::*;
    #[test]
    fn uuid_metadata_enforces_exact_lexical_values() {
        let field: SelectorField =
            serde_json::from_value(serde_json::json!({"type":"uuid","name":"reference"})).unwrap();
        assert!(field.accepts(&SelectorValue::String(
            "12345678-1234-1234-1234-123456789abc".to_owned()
        )));
        for value in [
            "12345678-1234-1234-1234-123456789ABC",
            "zzzzzzzz-1234-1234-1234-123456789abc",
            "12345678_1234-1234-1234-123456789abc",
            "12345678123412341234123456789abc",
        ] {
            assert!(!field.accepts(&SelectorValue::String(value.to_owned())));
        }
        assert!(!field.accepts(&SelectorValue::Integer(36)));
    }
}

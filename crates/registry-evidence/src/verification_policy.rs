// SPDX-License-Identifier: Apache-2.0
//! The two relying-procedure verification policy documents: the
//! audience-scoped document `evidence verify` reads and the holder-bound
//! document `evidence verify-presentation` reads, each at version 1 or at
//! version 2, which adds `credentialStatus`.
//!
//! Both are read through the shared configuration reader into closed reader
//! types, checked, and only then handed to the portable verifier's document
//! types, which stay the serde wire types the client bindings share. A
//! refusal names the file, the member, its line and column, and the fix, and
//! never repeats a value: a policy pins nonces and subject bindings
//! (CFG-SEC-3). `evidence check-policy` reports those diagnostics; the two
//! verify commands report only their closed `malformed` class, as their
//! frozen contracts state.

use std::path::Path;

use registry_evidence_verifier::model::ChannelKind;
use registry_evidence_verifier::status_list::WhenUnavailable;
use registry_evidence_verifier::verifier::{
    EvidenceVerificationPolicyDocument, HolderBoundDeclaration,
    HolderBoundPresentationPolicyDocument, MAXIMUM_ASSERTION_LIFETIME_SECONDS,
    MAXIMUM_CLOCK_SKEW_SECONDS, MAXIMUM_CREDENTIAL_AGE_SECONDS, MAXIMUM_EXPECTED_LIST_ITEMS,
    MAXIMUM_KEY_BINDING_AGE_SECONDS, MINIMUM_ASSERTION_LIFETIME_SECONDS,
    MINIMUM_CREDENTIAL_AGE_SECONDS, MINIMUM_EXPECTED_LIST_ITEMS, MINIMUM_KEY_BINDING_AGE_SECONDS,
};
use registry_evidence_verifier::AssuranceProfile;
use registry_platform_yaml::{
    tagged_union, ApiVersion, BoundedU32, BoundedU64, Diagnostic, Digest, Document, EnvelopeRule,
    Expect, FormatSpec, Reader, Refusal, RemovedKey, Report, ScalarHook, ScalarSite, Severity,
    UniqueList, MAXIMUM_DOCUMENT_BYTES,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, Serializer};

use registry_platform_config::contains_environment_expression;

pub use registry_evidence_verifier::verifier::{
    HOLDER_BOUND_POLICY_API_VERSION, HOLDER_BOUND_POLICY_API_VERSION_V2, HOLDER_BOUND_POLICY_KIND,
    VERIFICATION_POLICY_API_VERSION, VERIFICATION_POLICY_API_VERSION_V2, VERIFICATION_POLICY_KIND,
};

/// The Version 1 verification policy format. The shared reader validates the
/// envelope before decoding the complete portable policy document.
pub const VERIFICATION_POLICY_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: VERIFICATION_POLICY_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[
            ApiVersion::current(VERIFICATION_POLICY_API_VERSION),
            ApiVersion::current(VERIFICATION_POLICY_API_VERSION_V2),
        ],
        retired_api_versions: &[],
    },
    removed_keys: POLICY_REMOVED_KEYS,
};

/// The holder-bound verification policy format, told apart by its `kind`
/// and by its required `subjectBinding`.
pub const HOLDER_BOUND_POLICY_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: HOLDER_BOUND_POLICY_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[
            ApiVersion::current(HOLDER_BOUND_POLICY_API_VERSION),
            ApiVersion::current(HOLDER_BOUND_POLICY_API_VERSION_V2),
        ],
        retired_api_versions: &[],
    },
    removed_keys: POLICY_REMOVED_KEYS,
};

/// The members both policy formats no longer read, each with the member that
/// replaces it.
const POLICY_REMOVED_KEYS: &[RemovedKey<'static>] = &[RemovedKey {
    pointer: "/expectedOutputs/*/form/list",
    replacement:
        "A form is a mapping named by `type`: write `type: list` and the list's members beside it.",
}];

/// Most expected subjects one policy pins, as both contracts state.
const MAXIMUM_EXPECTED_SUBJECTS: usize = 8;
/// Most expected outputs one policy pins, as both contracts state.
const MAXIMUM_EXPECTED_OUTPUTS: usize = 16;
/// Most revoked service-key thumbprints one policy lists, as both contracts
/// state.
const MAXIMUM_REVOKED_KEY_IDS: usize = 33;

// The list bounds below are written as literals because a const generic
// cannot convert the verifier's `usize` constants; these hold them equal.
const _: () = assert!(MINIMUM_EXPECTED_LIST_ITEMS == 1 && MAXIMUM_EXPECTED_LIST_ITEMS == 64);

type AssertionLifetime =
    BoundedU64<MINIMUM_ASSERTION_LIFETIME_SECONDS, MAXIMUM_ASSERTION_LIFETIME_SECONDS>;
type ClockSkew = BoundedU64<0, MAXIMUM_CLOCK_SKEW_SECONDS>;
type KeyBindingAge = BoundedU64<MINIMUM_KEY_BINDING_AGE_SECONDS, MAXIMUM_KEY_BINDING_AGE_SECONDS>;
type CredentialAge = BoundedU64<MINIMUM_CREDENTIAL_AGE_SECONDS, MAXIMUM_CREDENTIAL_AGE_SECONDS>;
/// Most channels `acceptedChannels` can name: the closed vocabulary has two.
const MAXIMUM_ACCEPTED_CHANNELS: usize = 2;
type ListItems = BoundedU32<1, 64>;

/// Read a Version 1 verification policy. `file` is the name the diagnostics
/// carry.
pub fn read_verification_policy(
    file: &str,
    bytes: &[u8],
) -> Result<EvidenceVerificationPolicyDocument, Report> {
    read::<VerificationPolicyFile, _>(file, bytes, &VERIFICATION_POLICY_FORMAT)
}

/// Read a holder-bound verification policy. `file` is the name the
/// diagnostics carry.
pub fn read_holder_bound_policy(
    file: &str,
    bytes: &[u8],
) -> Result<HolderBoundPresentationPolicyDocument, Report> {
    read::<HolderBoundPolicyFile, _>(file, bytes, &HOLDER_BOUND_POLICY_FORMAT)
}

/// Which policy document a check reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyKind {
    /// The Version 1 document `evidence verify` reads.
    Verification,
    /// The holder-bound document `evidence verify-presentation` reads.
    HolderBound,
}

/// The outcome of checking one policy file offline.
pub struct PolicyCheck {
    /// Every diagnostic found, with the number of files read.
    pub report: Report,
    /// The file could not be read, so the check could not finish (exit 3).
    pub unavailable: bool,
}

/// Check one policy file offline, exactly as the verify command that reads
/// it would read it.
///
/// At most one byte more than the reader's size cap is read, so an oversized
/// file reaches the reader as oversized and is refused there with the
/// diagnostic every format shares.
pub fn check_policy(path: &Path, kind: PolicyKind) -> PolicyCheck {
    let file = path.display().to_string();
    let readable = std::fs::metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|_| read_capped(path).ok());
    let Some(bytes) = readable else {
        let mut diagnostic = Diagnostic::error(
            "evidence.policy.unavailable",
            "",
            "the policy file could not be read",
            "Pass the path of a readable regular file.",
        );
        diagnostic.source = Some(registry_platform_yaml::Source {
            file,
            line: None,
            column: None,
        });
        let mut report = Report::new(vec![diagnostic]);
        report.set_files_checked(1);
        return PolicyCheck {
            report,
            unavailable: true,
        };
    };
    let outcome = match kind {
        PolicyKind::Verification => read_verification_policy(&file, &bytes).map(|_| ()),
        PolicyKind::HolderBound => read_holder_bound_policy(&file, &bytes).map(|_| ()),
    };
    let mut report = outcome.err().unwrap_or_else(|| Report::new(Vec::new()));
    report.set_files_checked(1);
    PolicyCheck {
        report,
        unavailable: false,
    }
}

/// Read at most one byte more than the reader's size cap.
fn read_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;

    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAXIMUM_DOCUMENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The reader-side shape of one policy document: decoded closed, checked
/// across members, then converted to the verifier's document type.
trait PolicyFile: DeserializeOwned + Serialize {
    fn check(&self, document: &Document) -> Vec<Diagnostic>;
}

fn read<F: PolicyFile, D: DeserializeOwned>(
    file: &str,
    bytes: &[u8],
    format: &FormatSpec<'_>,
) -> Result<D, Report> {
    let mut hook = PolicyExpressions;
    let decoded = Reader::new(file)
        .with_hook(&mut hook)
        .decode::<F>(bytes, &Expect::one(format))?;
    let diagnostics = decoded.value.check(&decoded.document);
    if !diagnostics.is_empty() {
        return Err(Report::new(diagnostics));
    }
    // The verifier's document type is the one wire shape the runtime and the
    // client bindings share, so it is built from what the reader accepted
    // rather than duplicated here. It accepts everything the reader does.
    serde_json::to_value(&decoded.value)
        .and_then(serde_json::from_value)
        .map_err(|_| {
            Report::new(vec![decoded.document.diagnostic_at_value(
                Severity::Error,
                "evidence.policy.not-verifiable",
                "",
                "the verifier refused a policy document the reader accepted",
                "Report this defect with the document's shape, never its values.",
            )])
        })
}

/// A Version 1 verification policy as written.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerificationPolicyFile {
    api_version: registry_evidence_verifier::verifier::VerificationPolicyApiVersion,
    kind: registry_evidence_verifier::verifier::VerificationPolicyKind,
    expected_assurance_profile: AssuranceProfile,
    issued_by: String,
    provided_by: String,
    requirement: String,
    evidence_type: String,
    purpose: String,
    audience: String,
    configuration_revision: String,
    request_nonce: String,
    expected_subjects: UniqueList<ExpectedSubject>,
    expected_outputs: UniqueList<ExpectedOutput>,
    revoked_key_ids: UniqueList<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted_channels: Option<UniqueList<ChannelKind>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maximum_credential_age_seconds: Option<CredentialAge>,
    maximum_assertion_lifetime_seconds: AssertionLifetime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clock_skew_seconds: Option<ClockSkew>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_status: Option<CredentialStatusFile>,
}

impl PolicyFile for VerificationPolicyFile {
    fn check(&self, document: &Document) -> Vec<Diagnostic> {
        let mut diagnostics = check_expectations(
            document,
            &self.expected_subjects,
            &self.expected_outputs,
            &self.revoked_key_ids,
            self.accepted_channels.as_deref(),
        );
        diagnostics.extend(check_credential_status_version(
            document,
            self.api_version
                == registry_evidence_verifier::verifier::VerificationPolicyApiVersion::V2,
            self.credential_status.is_some(),
        ));
        diagnostics.extend(check_texts(
            document,
            &[
                ("/issuedBy", &self.issued_by, PINNED_URI),
                ("/providedBy", &self.provided_by, PINNED_URI),
                ("/requirement", &self.requirement, PINNED_URI),
                ("/evidenceType", &self.evidence_type, PINNED_URI),
                ("/purpose", &self.purpose, PURPOSE),
                ("/audience", &self.audience, PINNED_URI),
                (
                    "/configurationRevision",
                    &self.configuration_revision,
                    REVISION,
                ),
                ("/requestNonce", &self.request_nonce, NONCE),
            ],
        ));
        diagnostics
    }
}

/// A holder-bound verification policy as written.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HolderBoundPolicyFile {
    api_version: registry_evidence_verifier::verifier::HolderBoundPolicyApiVersion,
    kind: registry_evidence_verifier::verifier::HolderBoundPolicyKind,
    subject_binding: HolderBoundDeclaration,
    expected_assurance_profile: AssuranceProfile,
    issued_by: String,
    provided_by: String,
    requirement: String,
    evidence_type: String,
    expected_issuance_purpose: String,
    configuration_revision: String,
    expected_subjects: UniqueList<ExpectedSubject>,
    expected_outputs: UniqueList<ExpectedOutput>,
    revoked_key_ids: UniqueList<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted_channels: Option<UniqueList<ChannelKind>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maximum_credential_age_seconds: Option<CredentialAge>,
    maximum_assertion_lifetime_seconds: AssertionLifetime,
    key_binding_audience: String,
    key_binding_nonce: String,
    maximum_key_binding_age_seconds: KeyBindingAge,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clock_skew_seconds: Option<ClockSkew>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_holder_key_thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_status: Option<CredentialStatusFile>,
}

impl PolicyFile for HolderBoundPolicyFile {
    fn check(&self, document: &Document) -> Vec<Diagnostic> {
        let mut diagnostics = check_expectations(
            document,
            &self.expected_subjects,
            &self.expected_outputs,
            &self.revoked_key_ids,
            self.accepted_channels.as_deref(),
        );
        diagnostics.extend(check_credential_status_version(
            document,
            self.api_version
                == registry_evidence_verifier::verifier::HolderBoundPolicyApiVersion::V2,
            self.credential_status.is_some(),
        ));
        diagnostics.extend(check_texts(
            document,
            &[
                ("/issuedBy", &self.issued_by, PINNED_URI),
                ("/providedBy", &self.provided_by, PINNED_URI),
                ("/requirement", &self.requirement, PINNED_URI),
                ("/evidenceType", &self.evidence_type, PINNED_URI),
                (
                    "/expectedIssuancePurpose",
                    &self.expected_issuance_purpose,
                    PURPOSE,
                ),
                (
                    "/configurationRevision",
                    &self.configuration_revision,
                    REVISION,
                ),
                (
                    "/keyBindingAudience",
                    &self.key_binding_audience,
                    PINNED_URI,
                ),
                ("/keyBindingNonce", &self.key_binding_nonce, NONCE),
            ],
        ));
        if let Some(thumbprint) = &self.expected_holder_key_thumbprint {
            diagnostics.extend(check_texts(
                document,
                &[("/expectedHolderKeyThumbprint", thumbprint, THUMBPRINT)],
            ));
        }
        diagnostics
    }
}

/// The `credentialStatus` member of a version 2 policy, as written. Its
/// member may be omitted for its default.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CredentialStatusFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    when_unavailable: Option<WhenUnavailable>,
}

/// `credentialStatus` is a version 2 member: a version 1 document stays
/// closed to it, so it keeps refusing every credential that carries status.
fn check_credential_status_version(
    document: &Document,
    version_2: bool,
    states_credential_status: bool,
) -> Option<Diagnostic> {
    (states_credential_status && !version_2).then(|| {
        document.diagnostic_at_key(
            Severity::Error,
            "evidence.policy.credential-status-version",
            "/credentialStatus",
            "credentialStatus is a version 2 member; a version 1 policy refuses every credential that carries status",
            "Declare the version 2 apiVersion to judge credential status, or remove credentialStatus.",
        )
    })
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExpectedSubject {
    role: String,
    binding: String,
}

/// One expected output. `handle` and `required` may be omitted by a stored
/// legacy procedure; the verifier supplies the same defaults it always has.
#[derive(Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExpectedOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    concept: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    required: Option<bool>,
    form: ExpectedForm,
}

/// A form is a mapping whose `type` member names it. Only the list form has
/// members of its own, written beside `type`: `items` and `unique` are
/// written together, or both omitted by a stored legacy procedure.
#[derive(Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum ExpectedForm {
    Boolean {},
    Integer {},
    String {},
    DateBucket {},
    TimeBucket {},
    EntityReference {},
    Structured {},
    List {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        items: Option<ListItemForm>,
        minimum_items: ListItems,
        maximum_items: ListItems,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unique: Option<bool>,
    },
}

tagged_union!(ExpectedForm);

impl Serialize for ExpectedForm {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::config::serialize_tagged(
            Self::serialize(self, serde_json::value::Serializer),
            "type",
            serializer,
        )
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
enum ListItemForm {
    String,
    EntityReference,
}

/// One text rule both contracts state: whether the text keeps it, and the
/// sentence that states it.
type TextRule = (fn(&str) -> bool, &'static str);

const PINNED_URI: TextRule = (
    |text| text.chars().count() <= 512,
    "a URI holds at most 512 characters",
);
const PURPOSE: TextRule = (
    |text| lowercase_name(text, 128, b"._:-"),
    "a purpose is a lowercase letter, then at most 127 lowercase letters, digits, `.`, `_`, `:` or `-`",
);
const ROLE: TextRule = (
    |text| lowercase_name(text, 64, b"._-"),
    "a subject role is a lowercase letter, then at most 63 lowercase letters, digits, `.`, `_` or `-`",
);
const HANDLE: TextRule = (
    |text| lowercase_name(text, 128, b"._-"),
    "an output handle is a lowercase letter, then at most 127 lowercase letters, digits, `.`, `_` or `-`",
);
const REVISION: TextRule = (
    |text| Digest::new(text).is_ok(),
    "a configuration revision is `sha256:` followed by 64 lowercase hex digits",
);
const NONCE: TextRule = (
    base64url_43,
    "a nonce is 43 base64url characters without padding",
);
const BINDING: TextRule = (
    |text| {
        text.strip_prefix("urn:evidence:subject:v")
            .and_then(|rest| rest.split_once('_'))
            .is_some_and(|(version, binding)| {
                !version.starts_with('0')
                    && !version.is_empty()
                    && version.bytes().all(|byte| byte.is_ascii_digit())
                    && base64url_43(binding)
            })
    },
    "a subject binding is `urn:evidence:subject:v`, a key version, `_` and 43 base64url characters",
);
const THUMBPRINT: TextRule = (
    crate::binding::is_canonical_thumbprint,
    "a key thumbprint is a 43-character base64url RFC 7638 SHA-256 thumbprint",
);

fn lowercase_name(text: &str, maximum: usize, marks: &[u8]) -> bool {
    text.len() <= maximum
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || marks.contains(&byte))
}

fn base64url_43(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Refuse each text that breaks its rule, at its member and without the
/// value. A text the contract refuses can never match a signed assertion, so
/// the check says so instead of every later verification failing.
fn check_texts(document: &Document, texts: &[(&str, &str, TextRule)]) -> Vec<Diagnostic> {
    texts
        .iter()
        .filter(|(_, text, (keeps, _))| !keeps(text))
        .map(|(pointer, _, (_, rule))| {
            document.diagnostic_at_value(
                Severity::Error,
                "evidence.policy.invalid-text",
                pointer,
                rule,
                "Copy the value the original request or accepted transaction pinned.",
            )
        })
        .collect()
}

/// The rules that span members, and the texts of the lists both documents
/// carry: how many subjects, outputs, and revoked
/// keys a policy pins, that a list form writes `items` and `unique`
/// together, that `unique` is true, and that its bounds are not inverted.
fn check_expectations(
    document: &Document,
    subjects: &[ExpectedSubject],
    outputs: &[ExpectedOutput],
    revoked_key_ids: &[String],
    accepted_channels: Option<&[ChannelKind]>,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for (index, subject) in subjects.iter().enumerate() {
        diagnostics.extend(check_texts(
            document,
            &[
                (
                    &format!("/expectedSubjects/{index}/role"),
                    &subject.role,
                    ROLE,
                ),
                (
                    &format!("/expectedSubjects/{index}/binding"),
                    &subject.binding,
                    BINDING,
                ),
            ],
        ));
    }
    for (index, output) in outputs.iter().enumerate() {
        if let Some(handle) = &output.handle {
            diagnostics.extend(check_texts(
                document,
                &[(&format!("/expectedOutputs/{index}/handle"), handle, HANDLE)],
            ));
        }
        diagnostics.extend(check_texts(
            document,
            &[(
                &format!("/expectedOutputs/{index}/concept"),
                &output.concept,
                PINNED_URI,
            )],
        ));
    }
    for (index, key_id) in revoked_key_ids.iter().enumerate() {
        diagnostics.extend(check_texts(
            document,
            &[(&format!("/revokedKeyIds/{index}"), key_id, THUMBPRINT)],
        ));
    }
    let mut count =
        |pointer: &str, length: usize, minimum: usize, maximum: usize, message: &str| {
            if !(minimum..=maximum).contains(&length) {
                diagnostics.push(document.diagnostic_at_value(
                Severity::Error,
                "evidence.policy.invalid-count",
                pointer,
                message,
                "Pin only what the original transaction accepted, within the contract's bounds.",
            ));
            }
        };
    count(
        "/expectedSubjects",
        subjects.len(),
        1,
        MAXIMUM_EXPECTED_SUBJECTS,
        "expectedSubjects pins 1 to 8 subjects",
    );
    count(
        "/expectedOutputs",
        outputs.len(),
        1,
        MAXIMUM_EXPECTED_OUTPUTS,
        "expectedOutputs pins 1 to 16 outputs",
    );
    count(
        "/revokedKeyIds",
        revoked_key_ids.len(),
        0,
        MAXIMUM_REVOKED_KEY_IDS,
        "revokedKeyIds lists at most 33 key ids",
    );
    if let Some(channels) = accepted_channels {
        count(
            "/acceptedChannels",
            channels.len(),
            1,
            MAXIMUM_ACCEPTED_CHANNELS,
            "acceptedChannels names 1 or 2 channels; omit it to accept source only",
        );
    }
    for (index, output) in outputs.iter().enumerate() {
        if let ExpectedForm::List {
            items,
            minimum_items,
            maximum_items,
            unique,
        } = &output.form
        {
            if items.is_some() != unique.is_some() {
                diagnostics.push(document.diagnostic_at_value(
                    Severity::Error,
                    "evidence.policy.unpaired-list-form",
                    &format!("/expectedOutputs/{index}/form"),
                    "a list form writes items and unique together, or neither",
                    "Write both `items` and `unique`; only a stored legacy procedure omits both.",
                ));
            }
            if *unique == Some(false) {
                diagnostics.push(document.diagnostic_at_value(
                    Severity::Error,
                    "evidence.policy.list-not-unique",
                    &format!("/expectedOutputs/{index}/form/unique"),
                    "a list form's items are unique, so unique is true",
                    "Write `unique: true`; the verifier refuses a list that repeats an item.",
                ));
            }
            if minimum_items.get() > maximum_items.get() {
                diagnostics.push(document.diagnostic_at_value(
                    Severity::Error,
                    "evidence.policy.list-bounds-inverted",
                    &format!("/expectedOutputs/{index}/form/minimumItems"),
                    "minimumItems exceeds maximumItems",
                    "Write a minimumItems that is at most maximumItems.",
                ));
            }
        }
    }
    diagnostics
}

/// A policy states every expectation literally: it is the relying party's
/// own retained state, and a `${...}` expression in it would stand for a
/// value no reviewer saw.
struct PolicyExpressions;

impl PolicyExpressions {
    fn check(text: &str) -> Result<(), Refusal> {
        if contains_environment_expression(text) {
            return Err(Refusal {
                code: "config.substitution-not-allowed".to_owned(),
                message: "a `${...}` expression is written in a verification policy, \
                          which states every expectation literally"
                    .to_owned(),
                suggested_action: "Write the value in the policy directly.".to_owned(),
            });
        }
        Ok(())
    }
}

impl ScalarHook for PolicyExpressions {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        Self::check(site.text)
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        Self::check(site.text).map(|()| None)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use super::*;

    const REVISION: &str =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const CANARY: &str = "canary-7f3a";

    fn verification_policy() -> String {
        format!(
            "apiVersion: id.registrystack.org/formats/evidence/verification-policy/v1
kind: EvidenceVerificationPolicy
expectedAssuranceProfile: evidence-grade
issuedBy: https://evidence.example.test
providedBy: https://registry.example.test
requirement: https://registry.example.test/requirements/adult-status
evidenceType: https://registry.example.test/evidence/adult-status
purpose: benefit.eligibility
audience: https://relying.example.test
configurationRevision: {REVISION}
requestNonce: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
expectedSubjects:
  - {{role: subject, binding: urn:evidence:subject:v1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}}
expectedOutputs:
  - handle: adult
    concept: https://registry.example.test/concepts/adult
    required: true
    form: {{type: boolean}}
  - handle: regions
    concept: https://registry.example.test/concepts/regions
    required: false
    form: {{type: list, items: string, minimumItems: 1, maximumItems: 4, unique: true}}
revokedKeyIds: []
maximumAssertionLifetimeSeconds: 3600
"
        )
    }

    fn holder_bound_policy() -> String {
        verification_policy()
            .replace(
                "formats/evidence/verification-policy/v1",
                "formats/evidence/holder-bound-verification-policy/v1",
            )
            .replace(
                "kind: EvidenceVerificationPolicy",
                "kind: EvidenceHolderBoundVerificationPolicy",
            )
            .replace("purpose:", "expectedIssuancePurpose:")
            .replace("audience: https://relying.example.test\n", "")
            .replace(
                "requestNonce: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
                "keyBindingAudience: https://relying.example.test\n\
                 keyBindingNonce: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
                 maximumKeyBindingAgeSeconds: 60\n",
            )
            .replacen(
                "expectedAssuranceProfile",
                "subjectBinding: holder-bound\nexpectedAssuranceProfile",
                1,
            )
    }

    #[test]
    fn reads_both_documents_into_the_verifier_types() {
        let policy = read_verification_policy("policy.yaml", verification_policy().as_bytes())
            .expect("the Version 1 policy reads");
        assert_eq!(policy.expected_outputs.len(), 2);
        assert_eq!(policy.clock_skew_seconds, 0);
        let holder_bound =
            read_holder_bound_policy("policy.yaml", holder_bound_policy().as_bytes())
                .expect("the holder-bound policy reads");
        assert_eq!(holder_bound.maximum_key_binding_age_seconds, 60);
    }

    /// Absence of the channel members keeps the original behaviour: `source`
    /// only and no credential age bound, in both documents.
    #[test]
    fn channel_members_default_to_source_only() {
        let policy = read_verification_policy("policy.yaml", verification_policy().as_bytes())
            .expect("the Version 1 policy reads");
        assert_eq!(policy.accepted_channels, vec![ChannelKind::Source]);
        assert_eq!(policy.maximum_credential_age_seconds, None);
        let holder_bound =
            read_holder_bound_policy("policy.yaml", holder_bound_policy().as_bytes())
                .expect("the holder-bound policy reads");
        assert_eq!(holder_bound.accepted_channels, vec![ChannelKind::Source]);
        assert_eq!(holder_bound.maximum_credential_age_seconds, None);
    }

    #[test]
    fn both_documents_read_the_accepted_channels_and_the_credential_age() {
        let members =
            "acceptedChannels: [source, holder-presented]\nmaximumCredentialAgeSeconds: 86400\n";
        let policy = read_verification_policy(
            "policy.yaml",
            format!("{}{members}", verification_policy()).as_bytes(),
        )
        .expect("the Version 1 policy reads");
        assert_eq!(
            policy.accepted_channels,
            vec![ChannelKind::Source, ChannelKind::HolderPresented]
        );
        assert_eq!(policy.maximum_credential_age_seconds, Some(86_400));
        let holder_bound = read_holder_bound_policy(
            "policy.yaml",
            format!("{}{members}", holder_bound_policy()).as_bytes(),
        )
        .expect("the holder-bound policy reads");
        assert_eq!(
            holder_bound.accepted_channels,
            vec![ChannelKind::Source, ChannelKind::HolderPresented]
        );
        assert_eq!(holder_bound.maximum_credential_age_seconds, Some(86_400));
    }

    #[test]
    fn the_channel_members_refuse_what_the_contract_forbids() {
        for (label, members, code, path) in [
            (
                "empty list",
                "acceptedChannels: []\n".to_owned(),
                "evidence.policy.invalid-count",
                "/acceptedChannels",
            ),
            (
                "repeated channel",
                "acceptedChannels: [source, source]\n".to_owned(),
                "config.duplicate-item",
                "/acceptedChannels/1",
            ),
            (
                "unknown channel",
                format!("acceptedChannels: [{CANARY}]\n"),
                "config.unknown-variant",
                "/acceptedChannels/0",
            ),
            (
                "age below the minimum",
                "maximumCredentialAgeSeconds: 0\n".to_owned(),
                "config.out-of-range",
                "/maximumCredentialAgeSeconds",
            ),
            (
                "age above the maximum",
                "maximumCredentialAgeSeconds: 315360001\n".to_owned(),
                "config.out-of-range",
                "/maximumCredentialAgeSeconds",
            ),
        ] {
            for text in [
                format!("{}{members}", verification_policy()),
                format!("{}{members}", holder_bound_policy()),
            ] {
                let report = if text.contains("holder-bound-verification-policy") {
                    read_holder_bound_policy("policy.yaml", text.as_bytes()).map(|_| ())
                } else {
                    read_verification_policy("policy.yaml", text.as_bytes()).map(|_| ())
                }
                .expect_err(label);
                let diagnostic = &report.diagnostics()[0];
                assert_eq!(diagnostic.code, code, "{label}: {diagnostic:?}");
                assert_eq!(diagnostic.path, path, "{label}");
                assert!(!report.render_human().contains(CANARY), "{label}");
            }
        }
    }

    /// Version 2 of both documents adds `credentialStatus`; version 1 stays
    /// closed to it, and the member is closed to anything but `whenUnavailable`.
    #[test]
    fn credential_status_reads_under_version_2_only() {
        let version_2 = |text: String| text.replacen("-policy/v1\n", "-policy/v2\n", 1);
        let status = "credentialStatus:\n  whenUnavailable: accept\n";
        let policy = read_verification_policy(
            "policy.yaml",
            format!("{}{status}", version_2(verification_policy())).as_bytes(),
        )
        .expect("the version 2 policy reads");
        let stated = policy.credential_status.expect("credentialStatus is read");
        assert_eq!(stated.when_unavailable, WhenUnavailable::Accept);
        let holder_bound =
            read_holder_bound_policy("policy.yaml", version_2(holder_bound_policy()).as_bytes())
                .expect("the version 2 holder-bound policy reads");
        assert!(holder_bound.credential_status.is_none());

        for (label, text, code, path) in [
            (
                "version 1",
                format!("{}{status}", verification_policy()),
                "evidence.policy.credential-status-version",
                "/credentialStatus",
            ),
            (
                "holder-bound version 1",
                format!("{}{status}", holder_bound_policy()),
                "evidence.policy.credential-status-version",
                "/credentialStatus",
            ),
            (
                "a list size bound, which is fixed",
                format!(
                    "{}credentialStatus:\n  maximumListBytes: 1048576\n",
                    version_2(verification_policy())
                ),
                "config.unknown-key",
                "/credentialStatus/maximumListBytes",
            ),
            (
                "unknown member",
                format!(
                    "{}credentialStatus:\n  cacheSeconds: 1\n",
                    version_2(verification_policy())
                ),
                "config.unknown-key",
                "/credentialStatus/cacheSeconds",
            ),
        ] {
            let report = if text.contains("holder-bound-verification-policy") {
                read_holder_bound_policy("policy.yaml", text.as_bytes()).map(|_| ())
            } else {
                read_verification_policy("policy.yaml", text.as_bytes()).map(|_| ())
            }
            .expect_err(label);
            let diagnostic = &report.diagnostics()[0];
            assert_eq!(diagnostic.code, code, "{label}: {diagnostic:?}");
            assert_eq!(diagnostic.path, path, "{label}");
            assert!(!report.render_human().contains(CANARY), "{label}");
        }
    }

    #[test]
    fn a_stored_legacy_procedure_keeps_the_verifier_defaults() {
        let legacy = verification_policy()
            .replace("  - handle: adult\n    concept:", "  - concept:")
            .replace("    required: true\n", "")
            .replace("items: string, ", "")
            .replace(", unique: true", "");
        let policy = read_verification_policy("policy.yaml", legacy.as_bytes())
            .expect("the legacy policy reads");
        let output = &policy.expected_outputs[0];
        assert!(output.handle.starts_with("concept-"));
        assert!(output.required);
    }

    #[test]
    fn neither_document_reads_as_the_other() {
        let as_holder_bound =
            read_holder_bound_policy("policy.yaml", verification_policy().as_bytes())
                .expect_err("a Version 1 policy is not a holder-bound policy");
        let as_verification =
            read_verification_policy("policy.yaml", holder_bound_policy().as_bytes())
                .expect_err("a holder-bound policy is not a Version 1 policy");
        for report in [as_holder_bound, as_verification] {
            let diagnostic = &report.diagnostics()[0];
            assert_eq!(diagnostic.code, "config.wrong-kind", "{diagnostic:?}");
            assert_eq!(diagnostic.path, "/kind");
        }
    }

    /// A policy written before the envelope names neither `apiVersion` nor
    /// `kind`; the refusal names the two lines to write and repeats no value.
    #[test]
    fn a_policy_without_the_envelope_is_refused_with_the_two_lines_named() {
        let unenveloped = |text: String| -> String {
            text.lines()
                .filter(|line| !line.starts_with("apiVersion:") && !line.starts_with("kind:"))
                .map(|line| format!("{line}\n"))
                .collect()
        };
        let cases = [
            (
                read_verification_policy(
                    "policy.yaml",
                    unenveloped(verification_policy()).as_bytes(),
                )
                .map(|_| ()),
                VERIFICATION_POLICY_API_VERSION,
                VERIFICATION_POLICY_KIND,
            ),
            (
                read_holder_bound_policy(
                    "policy.yaml",
                    unenveloped(holder_bound_policy()).as_bytes(),
                )
                .map(|_| ()),
                HOLDER_BOUND_POLICY_API_VERSION,
                HOLDER_BOUND_POLICY_KIND,
            ),
        ];
        for (read, api_version, kind) in cases {
            let report = read.expect_err("a policy without the envelope is refused");
            let diagnostics = report.diagnostics();
            assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
            let diagnostic = &diagnostics[0];
            assert_eq!(diagnostic.code, "config.missing-envelope");
            assert_eq!(diagnostic.path, "");
            assert!(diagnostic.suggested_action.contains(api_version));
            assert!(diagnostic.suggested_action.contains(kind));
            let rendered = report.render_human();
            assert!(!rendered.contains("AAAAAAAA"), "{rendered}");
            assert!(!rendered.contains(REVISION));
        }
    }

    #[test]
    fn refuses_each_rule_at_its_member_without_the_value() {
        let base = verification_policy();
        let subject = "  - {role: subject, binding: urn:evidence:subject:v1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}\n";
        let cases: Vec<(&str, String, &str, &str, usize)> = vec![
            (
                "unknown member",
                format!("{base}{CANARY}: true\n"),
                "config.unknown-key",
                "/canary-7f3a",
                25,
            ),
            (
                "lifetime out of range",
                base.replace("Seconds: 3600", "Seconds: 0"),
                "config.out-of-range",
                "/maximumAssertionLifetimeSeconds",
                24,
            ),
            (
                "clock skew out of range",
                format!("{base}clockSkewSeconds: 301\n"),
                "config.out-of-range",
                "/clockSkewSeconds",
                25,
            ),
            (
                "list bound out of range",
                base.replace("maximumItems: 4", "maximumItems: 65"),
                "config.out-of-range",
                "/expectedOutputs/1/form/maximumItems",
                22,
            ),
            (
                "unknown form",
                base.replace("type: boolean", &format!("type: {CANARY}")),
                "config.unknown-variant",
                "/expectedOutputs/0/form/type",
                18,
            ),
            (
                "a form written as a bare name",
                base.replace("form: {type: boolean}", "form: boolean"),
                "config.invalid-type",
                "/expectedOutputs/0/form",
                18,
            ),
            (
                "a form without its type",
                base.replace("form: {type: boolean}", "form: {}"),
                "config.missing-key",
                "/expectedOutputs/0/form",
                18,
            ),
            (
                "a member beside a form that declares none",
                base.replace(
                    "form: {type: boolean}",
                    "form: {type: boolean, unique: true}",
                ),
                "config.unknown-key",
                "/expectedOutputs/0/form/unique",
                18,
            ),
            (
                "a member the list form does not declare",
                base.replace(
                    "maximumItems: 4,",
                    &format!("maximumItems: 4, {CANARY}: 1,"),
                ),
                "config.unknown-key",
                "/expectedOutputs/1/form/canary-7f3a",
                22,
            ),
            (
                "repeated subject",
                base.replace(subject, &format!("{subject}{subject}")),
                "config.duplicate-item",
                "/expectedSubjects/1",
                14,
            ),
            (
                "no subject",
                base.replace(
                    &format!("expectedSubjects:\n{subject}"),
                    "expectedSubjects: []\n",
                ),
                "evidence.policy.invalid-count",
                "/expectedSubjects",
                12,
            ),
            (
                "unpaired list form",
                base.replace(", unique: true", ""),
                "evidence.policy.unpaired-list-form",
                "/expectedOutputs/1/form",
                22,
            ),
            (
                "list that is not unique",
                base.replace("unique: true", "unique: false"),
                "evidence.policy.list-not-unique",
                "/expectedOutputs/1/form/unique",
                22,
            ),
            (
                "inverted list bounds",
                base.replace(
                    "minimumItems: 1, maximumItems: 4",
                    "minimumItems: 5, maximumItems: 4",
                ),
                "evidence.policy.list-bounds-inverted",
                "/expectedOutputs/1/form/minimumItems",
                22,
            ),
            (
                "substitution",
                base.replace("purpose: benefit.eligibility", "purpose: ${PURPOSE}"),
                "config.substitution-not-allowed",
                "/purpose",
                8,
            ),
        ];
        for (label, text, code, path, line) in cases {
            let report = read_verification_policy("policy.yaml", text.as_bytes()).expect_err(label);
            let diagnostic = &report.diagnostics()[0];
            assert_eq!(diagnostic.code, code, "{label}");
            assert_eq!(diagnostic.path, path, "{label}");
            let source = diagnostic.source.as_ref().expect("a positioned diagnostic");
            assert_eq!(source.line, Some(line), "{label}");
            let rendered = report.render_human();
            assert!(!rendered.contains("AAAAAAAA"), "{label}: {rendered}");
            assert!(!rendered.contains(REVISION), "{label}");
        }
    }

    /// Each text rule the contracts state is refused at its member, by the
    /// rule and without the value.
    #[test]
    fn a_text_the_contracts_refuse_is_refused_at_its_member() {
        let long = format!("https://{CANARY}.example.test/{}", "a".repeat(512));
        let key = "A".repeat(43);
        for (written, changed, path) in [
            (
                "issuedBy: https://evidence.example.test",
                format!("issuedBy: {long}"),
                "/issuedBy",
            ),
            (
                "purpose: benefit.eligibility",
                format!("purpose: Benefit.{CANARY}"),
                "/purpose",
            ),
            (
                &format!("configurationRevision: {REVISION}"),
                format!("configurationRevision: {CANARY}"),
                "/configurationRevision",
            ),
            (
                &format!("requestNonce: {key}"),
                format!("requestNonce: {CANARY}"),
                "/requestNonce",
            ),
            (
                "{role: subject,",
                format!("{{role: Subject {CANARY},"),
                "/expectedSubjects/0/role",
            ),
            (
                "urn:evidence:subject:v1_",
                "urn:evidence:subject:v0_".to_owned(),
                "/expectedSubjects/0/binding",
            ),
            (
                "handle: adult",
                format!("handle: adult/{CANARY}"),
                "/expectedOutputs/0/handle",
            ),
            (
                "revokedKeyIds: []",
                format!("revokedKeyIds: [{CANARY}]"),
                "/revokedKeyIds/0",
            ),
        ] {
            let base = verification_policy();
            assert!(base.contains(written), "{written}");
            let report = read_verification_policy(
                "policy.yaml",
                base.replacen(written, &changed, 1).as_bytes(),
            )
            .expect_err(path);
            let [diagnostic] = report.diagnostics() else {
                panic!("{path}: {report}");
            };
            assert_eq!(diagnostic.code, "evidence.policy.invalid-text", "{path}");
            assert_eq!(diagnostic.path, path);
            assert!(!report.render_human().contains(CANARY), "{path}");
        }

        for (written, changed, path) in [
            (
                "keyBindingAudience: https://relying.example.test",
                format!("keyBindingAudience: {long}"),
                "/keyBindingAudience",
            ),
            (
                &format!("keyBindingNonce: {key}"),
                format!("keyBindingNonce: {CANARY}"),
                "/keyBindingNonce",
            ),
            (
                "expectedIssuancePurpose: benefit",
                "expectedIssuancePurpose: 9benefit".to_owned(),
                "/expectedIssuancePurpose",
            ),
        ] {
            let base = holder_bound_policy();
            assert!(base.contains(written), "{written}");
            let report = read_holder_bound_policy(
                "policy.yaml",
                base.replacen(written, &changed, 1).as_bytes(),
            )
            .expect_err(path);
            let [diagnostic] = report.diagnostics() else {
                panic!("{path}: {report}");
            };
            assert_eq!(diagnostic.code, "evidence.policy.invalid-text", "{path}");
            assert_eq!(diagnostic.path, path);
            assert!(!report.render_human().contains(CANARY), "{path}");
        }
    }

    /// The holder-bound policy shares the form, so it refuses the bare name
    /// the same way.
    #[test]
    fn the_holder_bound_policy_refuses_the_untagged_form() {
        let base = holder_bound_policy();
        let text = base.replace("form: {type: boolean}", "form: boolean");
        assert_ne!(text, base);
        let report = read_holder_bound_policy("policy.yaml", text.as_bytes())
            .expect_err("the untagged form is refused");
        let diagnostic = &report.diagnostics()[0];
        assert_eq!(diagnostic.code, "config.invalid-type");
        assert_eq!(diagnostic.path, "/expectedOutputs/0/form");
    }

    /// A list form still written under `list` is refused twice over, at the
    /// form for the `type` it lacks and at `list` with the shape to write.
    #[test]
    fn a_list_form_under_the_removed_list_member_names_the_shape_to_write() {
        let tagged =
            "form: {type: list, items: string, minimumItems: 1, maximumItems: 4, unique: true}";
        let nested =
            "form: {list: {items: string, minimumItems: 1, maximumItems: 4, unique: true}}";
        let reads = [
            read_verification_policy(
                "policy.yaml",
                verification_policy().replace(tagged, nested).as_bytes(),
            )
            .map(|_| ()),
            read_holder_bound_policy(
                "policy.yaml",
                holder_bound_policy().replace(tagged, nested).as_bytes(),
            )
            .map(|_| ()),
        ];
        for read in reads {
            let report = read.expect_err("the nested list form is refused");
            let found: Vec<(&str, &str)> = report
                .diagnostics()
                .iter()
                .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
                .collect();
            assert_eq!(
                found,
                [
                    ("config.missing-key", "/expectedOutputs/1/form"),
                    ("config.removed-key", "/expectedOutputs/1/form/list"),
                ]
            );
            let removed = &report.diagnostics()[1];
            assert!(
                removed.suggested_action.contains("type: list"),
                "{removed:?}"
            );
            let rendered = report.render_human();
            assert!(!rendered.contains("AAAAAAAA"), "{rendered}");
        }
    }

    /// A refusal of an unknown form names every form the policy accepts.
    #[test]
    fn an_unknown_form_names_the_accepted_forms() {
        let text = verification_policy().replace("type: boolean", "type: decimal");
        let report = read_verification_policy("policy.yaml", text.as_bytes())
            .expect_err("an unknown form is refused");
        let rendered = report.render_human();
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
            assert!(rendered.contains(form), "{form}: {rendered}");
        }
    }

    /// The verifier document a read policy becomes carries each form as the
    /// policy wrote it.
    #[test]
    fn a_read_policy_carries_each_form_to_the_verifier() {
        use registry_evidence_verifier::verifier::{
            ExpectedFormDocument, ExpectedScalarFormDocument,
        };
        let policy = read_verification_policy("policy.yaml", verification_policy().as_bytes())
            .expect("the policy reads");
        assert!(matches!(
            policy.expected_outputs[0].form,
            ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean)
        ));
        assert!(matches!(
            policy.expected_outputs[1].form,
            ExpectedFormDocument::List(_)
        ));
    }

    /// The examples the format registry names are read as the verify
    /// commands read them, and satisfy the frozen contracts.
    #[test]
    fn the_registered_examples_read_and_satisfy_the_contracts() {
        let cases: [(&[u8], &[u8], PolicyKind); 2] = [
            (
                include_bytes!("../../../products/evidence/examples/verification.policy.yaml"),
                include_bytes!("../../../products/evidence/contracts/verification-policy.schema.yaml"),
                PolicyKind::Verification,
            ),
            (
                include_bytes!("../../../products/evidence/examples/holder-bound.policy.yaml"),
                include_bytes!(
                    "../../../products/evidence/contracts/holder-bound-verification-policy.schema.yaml"
                ),
                PolicyKind::HolderBound,
            ),
        ];
        for (example, contract, kind) in cases {
            let read = match kind {
                PolicyKind::Verification => {
                    read_verification_policy("example", example).map(|_| ())
                }
                PolicyKind::HolderBound => read_holder_bound_policy("example", example).map(|_| ()),
            };
            if let Err(report) = read {
                panic!(
                    "the {kind:?} example is refused:\n{}",
                    report.render_human()
                );
            }
            let contract: serde_json::Value =
                serde_norway::from_slice(contract).expect("the contract is YAML");
            let instance: serde_json::Value =
                serde_norway::from_slice(example).expect("the example is YAML");
            let compiled = jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .should_validate_formats(true)
                .compile(&contract)
                .expect("the contract compiles");
            assert!(
                compiled.is_valid(&instance),
                "the {kind:?} example does not satisfy its contract"
            );
        }
    }

    #[test]
    fn a_check_of_an_unreadable_file_is_unavailable() {
        let missing = Path::new("/nonexistent/evidence/policy.yaml");
        let check = check_policy(missing, PolicyKind::Verification);
        assert!(check.unavailable);
        assert_eq!(
            check.report.diagnostics()[0].code,
            "evidence.policy.unavailable"
        );
    }
}

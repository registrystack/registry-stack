//! The authored Evidence formats, and the one way each is read.
//!
//! Every document an adopter writes under an authoring project is read here,
//! through the shared Registry Stack reader: one YAML subset, one envelope
//! check, typed decoding, and diagnostics that carry a code, a JSON pointer,
//! a line and column, a message, and the action that fixes the problem. The
//! command line and the language server both call these functions, so they
//! report the same sentences at the same places.
//!
//! An authored file is never expanded: a `${...}` expression in one is
//! refused where it is written (CFG-SEC-2). Substitution belongs to the
//! runtime's operator file alone.
//!
//! Like the rest of this crate, nothing here reads a file. The caller hands
//! over the bytes and the name the diagnostics should carry.

use registry_platform_yaml::{
    ApiVersion, Decoded, Diagnostic, Document, EnvelopeRule, Expect, FormatSpec, Node, Reader,
    Refusal, RemovedKey, Report, RetiredApiVersion, ScalarHook, ScalarSite, Severity,
};
use serde::de::DeserializeOwned;

use crate::finding::Finding;

/// The published `$id` of a local access client's JSON Schema.
pub const ACCESS_CLIENT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/evidence/access-client/access-client.v1alpha1.schema.json";
/// The `apiVersion` of a local access client under `access/clients/`.
pub const ACCESS_CLIENT_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/access-client/v1alpha1";
/// The `kind` of a local access client.
pub const ACCESS_CLIENT_KIND: &str = "EvidenceAccessClient";
/// The published `$id` of a materialized source mock plan's JSON Schema.
pub const MOCK_PLAN_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/evidence/mock-plan/mock-plan.v1alpha1.schema.json";
/// The `apiVersion` of a materialized source mock plan.
pub const MOCK_PLAN_API_VERSION: &str = "id.registrystack.org/formats/evidence/mock-plan/v1alpha1";
/// The `kind` of a materialized source mock plan.
pub const MOCK_PLAN_KIND: &str = "EvidenceMockPlan";
/// The `apiVersion` of a Source fragment published for import.
pub const SOURCE_FRAGMENT_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/source/v1alpha1";
/// The `kind` of a Source fragment published for import.
pub const SOURCE_FRAGMENT_KIND: &str = "EvidenceSource";
/// The `apiVersion` of a selector fragment published for import.
pub const SELECTOR_FRAGMENT_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/selector/v1alpha1";
/// The `kind` of a selector fragment published for import.
pub const SELECTOR_FRAGMENT_KIND: &str = "EvidenceSelector";
/// The `apiVersion` of an authored or compiler-emitted codelist.
pub const CODELIST_API_VERSION: &str = "id.registrystack.org/formats/evidence/codelist/v1";
/// The `kind` of a codelist.
pub const CODELIST_KIND: &str = "EvidenceCodelist";

/// A codelist asset referenced from an authored Output or lookup field.
pub const CODELIST: FormatSpec<'static> = FormatSpec {
    kind: CODELIST_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(CODELIST_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "id.registrystack.org/formats/evidence/codelist/v1alpha1",
            replacement: "Write apiVersion: id.registrystack.org/formats/evidence/codelist/v1.",
        }],
    },
    removed_keys: &[],
};

const NO_FORMAT_VERSION: &str = "Remove `version`; `apiVersion` names the format version.";

/// One local access client.
pub const ACCESS_CLIENT: FormatSpec<'static> = FormatSpec {
    kind: ACCESS_CLIENT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ACCESS_CLIENT_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[RemovedKey {
        pointer: "/version",
        replacement: NO_FORMAT_VERSION,
    }],
};

/// A materialized source mock plan.
pub const MOCK_PLAN: FormatSpec<'static> = FormatSpec {
    kind: MOCK_PLAN_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(MOCK_PLAN_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[RemovedKey {
        pointer: "/version",
        replacement: NO_FORMAT_VERSION,
    }],
};

/// A Source fragment carried by a local source export.
pub const SOURCE_FRAGMENT: FormatSpec<'static> = FormatSpec {
    kind: SOURCE_FRAGMENT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(SOURCE_FRAGMENT_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// A selector fragment carried by a local source export.
pub const SELECTOR_FRAGMENT: FormatSpec<'static> = FormatSpec {
    kind: SELECTOR_FRAGMENT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(SELECTOR_FRAGMENT_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// The formats an authoring project's files may declare by envelope, for a
/// read that identifies a file by its `kind`.
pub const ENVELOPED_FORMATS: &[FormatSpec<'static>] = &[
    crate::project::PROJECT,
    crate::target::TARGET,
    crate::target::AUTHORITY,
    ACCESS_CLIENT,
    MOCK_PLAN,
];

/// The code a `${...}` expression in an authored file is refused with.
pub const SUBSTITUTION_NOT_ALLOWED: &str = "config.substitution-not-allowed";

/// Refuses every environment expression in an authored file, at the key or
/// value it is written in.
pub(crate) struct AuthoredExpressions;

impl AuthoredExpressions {
    fn check(text: &str) -> Result<(), Refusal> {
        if contains_environment_expression(text) {
            return Err(Refusal {
                code: SUBSTITUTION_NOT_ALLOWED.to_owned(),
                message: "a `${...}` expression is written in an authored file; substitution \
                          applies to runtime.yaml only"
                    .to_owned(),
                suggested_action: "Write the value in the authored file directly; authored \
                                   files are not expanded."
                    .to_owned(),
            });
        }
        Ok(())
    }
}

impl ScalarHook for AuthoredExpressions {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        Self::check(site.text)
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        Self::check(site.text).map(|()| None)
    }
}

/// Whether `text` holds a `${NAME}`, `${NAME:-...}`, or `${NAME:?...}`
/// expression, the forms the runtime's operator file expands.
#[must_use]
pub fn contains_environment_expression(text: &str) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let name_end = after
            .find(|character: char| character != '_' && !character.is_ascii_alphanumeric())
            .unwrap_or(after.len());
        let name = &after[..name_end];
        let tail = &after[name_end..];
        if valid_environment_name(name)
            && (tail.starts_with('}') || tail.starts_with(":-") || tail.starts_with(":?"))
        {
            return true;
        }
        rest = after;
    }
    false
}

fn valid_environment_name(name: &str) -> bool {
    let mut characters = name.chars();
    matches!(characters.next(), Some(first) if first == '_' || first.is_ascii_alphabetic())
        && characters.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

/// Read one authored document of `format`: its YAML, its envelope, and its
/// removed keys, refusing every `${...}` expression.
///
/// # Errors
///
/// Returns every diagnostic the reader found.
pub fn read_authored(
    file: &str,
    bytes: &[u8],
    format: &FormatSpec<'_>,
) -> Result<Document, Report> {
    let mut hook = AuthoredExpressions;
    Reader::new(file)
        .with_hook(&mut hook)
        .read(bytes, &Expect::one(format))
}

/// Read one authored document that may be any of `formats`, identified by its
/// envelope.
///
/// # Errors
///
/// Returns every diagnostic the reader found, including a foreign `kind`.
pub fn read_authored_any(
    file: &str,
    bytes: &[u8],
    formats: &[FormatSpec<'_>],
) -> Result<Document, Report> {
    let mut hook = AuthoredExpressions;
    Reader::new(file)
        .with_hook(&mut hook)
        .read(bytes, &Expect::new(formats))
}

/// Read one authored document of `format` and decode it into `T`.
///
/// # Errors
///
/// Returns every diagnostic the reader found.
pub fn decode_authored<T: DeserializeOwned>(
    file: &str,
    bytes: &[u8],
    format: &FormatSpec<'_>,
) -> Result<Decoded<T>, Report> {
    let mut hook = AuthoredExpressions;
    Reader::new(file)
        .with_hook(&mut hook)
        .decode(bytes, &Expect::one(format))
}

/// Read an authored file whose grammar Registry Stack does not own, such as
/// a reviewed JSON Schema, through the shared YAML subset alone: no envelope
/// and no typed decoding, but the same size bound, the same refusals, and no
/// `${...}` expression.
///
/// # Errors
///
/// Returns every diagnostic the reader found.
pub fn scan_authored(file: &str, bytes: &[u8]) -> Result<Option<Node>, Report> {
    let mut hook = AuthoredExpressions;
    Reader::new(file).with_hook(&mut hook).scan(bytes)
}

/// Every finding of an authoring check as an error diagnostic, placed at the
/// value it concerns or, when that value is absent, at the nearest member
/// that is written.
#[must_use]
pub fn findings_report(document: &Document, area: &str, findings: Vec<Finding>) -> Report {
    let mut report = Report::new(
        findings
            .iter()
            .map(|finding| finding_diagnostic(document, area, finding))
            .collect(),
    );
    report.set_files_checked(1);
    report
}

/// One finding as a diagnostic: the code under `evidence.<area>.`, the
/// finding's sentence, and the action that answers it.
#[must_use]
pub fn finding_diagnostic(document: &Document, area: &str, finding: &Finding) -> Diagnostic {
    let pointer = finding.field.to_json_pointer();
    diagnostic_near(
        document,
        &finding_code(area, finding.code),
        &pointer,
        &finding.message,
        finding_action(finding.code),
    )
}

/// An error about `pointer`, placed at its value or at the nearest written
/// ancestor when the member is absent. The path stays the one the problem
/// concerns.
#[must_use]
pub fn diagnostic_near(
    document: &Document,
    code: &str,
    pointer: &str,
    message: &str,
    suggested_action: &str,
) -> Diagnostic {
    let mut placed = pointer;
    while document.span_of(placed).is_none() && !placed.is_empty() {
        placed = placed.rfind('/').map_or("", |slash| &placed[..slash]);
    }
    let mut diagnostic = if placed == pointer {
        document.diagnostic_at_value(Severity::Error, code, placed, message, suggested_action)
    } else {
        document.diagnostic_at_key(Severity::Error, code, placed, message, suggested_action)
    };
    diagnostic.path = pointer.to_owned();
    diagnostic
}

/// The diagnostic code of one finding: `evidence.<area>.<condition>`, with the
/// area dropped from the front of the finding's own code when it repeats it.
/// A finding that already carries a full dotted code keeps it.
#[must_use]
pub fn finding_code(area: &str, code: &str) -> String {
    if code.contains('.') {
        return code.to_owned();
    }
    let condition = code
        .strip_prefix(area)
        .and_then(|rest| rest.strip_prefix('-'))
        .unwrap_or(code);
    format!("evidence.{area}.{condition}")
}

/// The action that answers one finding, by its code.
#[must_use]
pub fn finding_action(code: &str) -> &'static str {
    match code {
        "definition-question" => "Write the question as one bounded human-readable sentence.",
        "definition-count" | "requirement-unique" => "Give each assertion definition a stable local ID and distinct Requirement URI.",
        "subject-count" | "subject-role-unique" | "subject-profile-reference" => "Declare complete subject roles and named selector profile references.",
        "acquisition-source" | "source-reference" => "Name a Source declared in this EvidenceProject and preserve the acquisition contract.",
        "source-projection-mapping" => "Review the model and selected pack tables, update the file digest and regenerate the projection with adapterctl mapping generate.",
        "output-type" | "output-bounds" | "output-concept" => "Declare one retained Output type with exactly its required constraints and an absolute concept URI.",
        "output-schema" | "codelist-asset" | "codelist-identity" => "Supply the reviewed project-relative schema or codelist asset and matching identity/version.",
        "derivation-compile" | "derivation-signature" | "derivation-interface" | "derivation-source" => "Correct the named Derivation and its declared interface, then check its call sites.",
        "derivation-fact-undeclared" => "Read only facts supplied to this definition's derivation by its acquisition plan.",
        "authority-ceiling" | "authority-definition" => "Declare complete grants using existing definitions and stay within every definition ceiling.",
        "authority-value-claims" | "authority-claim-path" | "authority-request-claims" => "Match valueClaims exactly to the selected profile for authenticated values, and omit them for request values.",
        "authority-task-clients" | "authority-task-issuer" | "authority-task-only" => "Declare requester clients and the trusted issuer exactly when a subject uses authenticated-grant values.",
        "public-check-status-output" | "public-check-fields-output" | "public-check-same-output" => "Point publicCheck at two different Outputs: a controlled category limited to the four statuses and a reviewed structured value.",
        "public-check-subject-shape" | "public-check-acquisition" => "Give the definition one subject role, one selector profile with one text field (string, uuid, date or controlled-code), and one acquiring Source.",
        "public-check-entity-reference-output" => "Remove the entity-reference Outputs from a definition that has publicCheck; a public check has no relying party to scope them to.",
        "public-check-existence-disclosure" => "Remove existenceDisclosure or set it to collapse-unresolved.",
        "public-check-code-fact" => "Name a string fact the Source's facts schema declares, and keep it out of the Source's inputs.",
        "public-check-facts-content" => "Keep only `type` on each fact and remove the required list, then check content in the Derivation. For a BReg Source, export it again with `bregctl generate evidence-source --public-check`.",
        "representation-binding" => "Remove the representation this subjectBinding does not offer, or change subjectBinding.",
        "credential-status-representation" => "List only sd-jwt-vc and sd-jwt-vc-batch in the definition's representations, or remove credentialStatus.",
        "credential-status-source-publisher" => "Name the publisher by the absolute URI its hooks carry as their source.",
        "credential-status-source-subject" => "Give the definition one subject role with one lookup, or remove sourceChanges.",
        "credential-status-source-fields" => "Name every selector field of the definition's lookup under fields, and no other, each with the source field that carries it.",
        "credential-status-source-values" => "Name between 1 and 64 source status values under statusValues, each mapped to valid, suspended or revoked.",
        "authority-public-check" => "Activate a definition that exists in the project and declares publicCheck.",
        "selector-field-bounds" => "Declare the closed selector field type and its required bounds or codelist reference.",
        "comparison-paired" => "Declare comparedClaim and comparedSelector together for attribute-match, or remove both (and normalisationProfile) for possession.",
        "comparison-claim-name" => "Name the credential claim in comparedClaim with 1 to 128 bytes of visible text and no control characters.",
        "comparison-claim-reserved" => "Name a subject claim the credential discloses in comparedClaim, not a protocol-reserved claim such as iss, vct, cnf or status.",
        "comparison-normalisation-profile" => "Set normalisationProfile to name-match-v1, or remove it to compare the values exactly.",
        "comparison-selector-role" => "Set comparedSelector.role to one of the definition's subject roles.",
        "comparison-selector-profile" => "Set comparedSelector.profile to a selector profile the named role's selectors list.",
        "comparison-selector-channel" => "Add comparedSelector.profile to holderPresented.lookups, or point comparedSelector at a lookup already listed there.",
        "comparison-selector-coverage" => "List only comparedSelector.profile in holderPresented.lookups for the compared role, and move other lookups to a separate definition.",
        "comparison-selector-field" => "Set comparedSelector.field to a field declared by the comparedSelector.profile selector profile.",
        "comparison-selector-field-type" => "Point comparedSelector.field at a string, uuid or controlled-code selector field.",
        "comparison-selector-field-bytes" => "Lower the compared selector field's maximumBytes to 512 or less.",
        "comparison-protocol-config" => "Correct the wallet presentation config so subjectLink is attribute-match or possession and disclosedClaims lists claim names, then update its pinned digest.",
        "comparison-attribute-match-fields" => "Declare comparedClaim and comparedSelector, or set the wallet presentation config's subjectLink to possession.",
        "comparison-claim-undisclosed" => "Name one of the wallet presentation config's disclosedClaims in comparedClaim, or add the claim to disclosedClaims.",
        "comparison-possession-fields" => "Remove comparedClaim, comparedSelector and normalisationProfile, or set the wallet presentation config's subjectLink to attribute-match.",
        "kebab-case" | "date-time" | "x-evidencectl-mock" | "x-evidencectl-recursive-ref" => "Correct the inspected OpenAPI description as the message describes.",
        _ => "Correct the named member as the message describes, then check the project again.",
    }
}

/// The first line an authored file carries, naming the published `$id` of
/// its format's JSON Schema, so a YAML editor finds the schema without
/// configuration.
#[must_use]
pub fn schema_modeline(schema_id: &str) -> String {
    format!("# yaml-language-server: $schema={schema_id}\n")
}

/// The envelope lines an authored file of `format` opens with, after its
/// modeline.
#[must_use]
pub fn envelope_lines(api_version: &str, kind: &str) -> String {
    format!("apiVersion: {api_version}\nkind: {kind}\n")
}

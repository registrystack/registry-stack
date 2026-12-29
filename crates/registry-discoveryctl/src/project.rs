// SPDX-License-Identifier: Apache-2.0

//! The Discovery authoring project, read through the shared reader.
//!
//! A project is one directory: `origins.yaml`, a `mappings` directory of
//! evidence mapping files, and usually the runtime file `runtime.yaml`. The
//! authored files are reviewed and packaged as written, so a `${...}`
//! expression in one is refused (CFG-SEC-2). Every file is read before
//! anything is judged, a value check runs only on a file that decoded
//! cleanly, and every finding names its position and its fix (CFG-DIAG-5,
//! CFG-DIAG-6).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf};

use registry_discovery::{check_runtime, LOOPBACK_CATALOG_URL, RUNTIME_KIND};
use registry_platform_config::{
    DeclaredPosture, FoundSetting, Posture, PostureReport, PostureSource, SettingOrigin,
};
use registry_platform_httputil::client::is_loopback_host;
use registry_platform_yaml::{
    ApiVersion, Diagnostic, Document, EnvelopeRule, Expect, FormatSpec, Identified, LocalId,
    NodeValue, Position, Reader, Related, RemovedKey, Report, RetiredApiVersion, Severity, Source,
    UniqueList, Url, MAXIMUM_DOCUMENT_BYTES,
};
use serde::{Deserialize, Serialize};

/// The `apiVersion` an origins file writes.
pub const ORIGINS_API_VERSION: &str = "id.registrystack.org/formats/discovery/origins/v1";
/// The `apiVersion` an evidence mapping file writes.
pub const MAPPING_API_VERSION: &str = "id.registrystack.org/formats/discovery/evidence-mapping/v1";
/// The `kind` an origins file writes.
pub const ORIGINS_KIND: &str = "DiscoveryOrigins";
/// The `kind` an evidence mapping file writes.
pub const MAPPING_KIND: &str = "DiscoveryEvidenceMapping";
pub const ORIGINS_FILE: &str = "origins.yaml";
pub const MAPPINGS_DIRECTORY: &str = "mappings";
pub const MAX_ORIGINS: usize = 128;
pub const MAX_CONTRACTS_PER_ORIGIN: usize = 64;
pub const MAX_MAPPINGS: usize = 2_048;
pub const MAX_ALTERNATIVES: usize = 32;
pub const MAX_EVIDENCE_TYPES_PER_ALTERNATIVE: usize = 32;
const MAX_IDENTIFIER_CHARACTERS: usize = 4_096;
const MAX_CONTRACT_FILE_CHARACTERS: usize = 1_024;
const MAX_DSP_PATH_CHARACTERS: usize = 1_024;
#[cfg(feature = "schema")]
const IDENTIFIER_PATTERN: &str = "^[^\\s\\u0000-\\u001F\\u007F-\\u009F]+$";
#[cfg(feature = "schema")]
const CATALOG_URL_PATTERN: &str = "^https://[^\\s\\u0000-\\u001F\\u007F-\\u009F/?#@]+(?!.*//)(?:/[^\\s\\u0000-\\u001F\\u007F-\\u009F?#]*)?$";
#[cfg(feature = "schema")]
const CONTRACT_FILE_PATTERN: &str =
    "^(?!/)(?!.*(?:^|/)\\.\\.?(?:/|$))[^\\\\\\u0000-\\u001F\\u007F-\\u009F]+$";
#[cfg(feature = "schema")]
const DSP_PATH_PATTERN: &str =
    "^/(?!.*(?://|(?:/|^)\\.\\.?(?:/|$)))[^\\s?#\\u0000-\\u001F\\u007F-\\u009F]*$";

const ORIGINS_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: ORIGINS_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ORIGINS_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "id.registrystack.org/formats/discovery/origins/v1alpha1",
            replacement: "Write apiVersion: id.registrystack.org/formats/discovery/origins/v1.",
        }],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/schemaVersion",
            replacement: "Write apiVersion: id.registrystack.org/formats/discovery/origins/v1 \
                          and kind: DiscoveryOrigins instead.",
        },
        RemovedKey {
            pointer: "/origins/*/id",
            replacement: "Write origins as a mapping from each id to the rest of its entry, \
                          origins: {evidence-one: {catalogUrl: https://evidence.example/catalog.jsonld, \
                          profile: registry-discovery-v1}}, with no id member.",
        },
    ],
};

const MAPPING_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: MAPPING_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(MAPPING_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "id.registrystack.org/formats/discovery/evidence-mapping/v1alpha1",
            replacement:
                "Write apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1.",
        }],
    },
    removed_keys: &[RemovedKey {
        pointer: "/schemaVersion",
        replacement: "Write apiVersion: \
                      id.registrystack.org/formats/discovery/evidence-mapping/v1 and kind: \
                      DiscoveryEvidenceMapping instead.",
    }],
};

/// The publication profile an approved origin implements.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OriginProfile {
    #[serde(rename = "registry-discovery-v1")]
    RegistryDiscoveryV1,
    #[serde(rename = "dcat-jsonld")]
    DcatJsonLd,
    #[serde(rename = "dsp-2025-1")]
    Dsp2025_1,
}

/// One operator-approved OpenAPI contract for a `dcat-jsonld` origin.
///
/// Discovery reads an OpenAPI document only when its URL matches a service's
/// `dcat:endpointDescription` and appears in this list.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApprovedContract {
    /// Exact contract URL matching a service's `dcat:endpointDescription`.
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = CATALOG_URL_PATTERN)))]
    pub url: Url,
    /// Optional project-relative regular file holding the approved OpenAPI JSON
    /// document, read instead of fetching `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "String",
            length(min = 1, max = MAX_CONTRACT_FILE_CHARACTERS),
            regex(pattern = CONTRACT_FILE_PATTERN)
        )
    )]
    pub contract_file: Option<String>,
}

/// Eclipse Dataspace Protocol 2025-1 endpoint selection for a `dsp-2025-1` origin.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DspOriginConfig {
    /// Protocol base path announced by `/.well-known/dspace-version`, starting with `/`.
    #[cfg_attr(
        feature = "schema",
        schemars(
            length(min = 1, max = MAX_DSP_PATH_CHARACTERS),
            regex(pattern = DSP_PATH_PATTERN)
        )
    )]
    pub path: String,
    /// Optional DSP `serviceId` to disambiguate multiple `2025-1` HTTPS entries sharing `path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "String",
            length(min = 1, max = MAX_IDENTIFIER_CHARACTERS),
            regex(pattern = IDENTIFIER_PATTERN)
        )
    )]
    pub service_id: Option<String>,
}

/// The origins the operator approves for one index.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OriginsFile {
    /// The format and version of this file.
    pub api_version: String,
    /// The kind of this file.
    pub kind: String,
    /// One to 128 approved origins, keyed by origin id and held in id order.
    #[serde(
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<ApprovedOrigin, 1, 128>"
        )
    )]
    pub origins: Vec<ApprovedOrigin>,
}

/// One approved origin: a provider whose public description the index
/// collects.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApprovedOrigin {
    /// The origin's name in this project, unique among its origins.
    pub id: LocalId,
    /// Exact production HTTPS URL without credentials, query, or fragment.
    /// Loopback HTTP is a development exception `discoveryctl` accepts only
    /// in the development posture. The schema describes production.
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = CATALOG_URL_PATTERN)))]
    pub catalog_url: Url,
    pub profile: OriginProfile,
    /// Whether `discoveryctl package` collects this origin. Absent, it does.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Operator-approved OpenAPI contracts for a `dcat-jsonld` origin.
    /// Omit when no contract is approved for this origin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = MAX_CONTRACTS_PER_ORIGIN))
    )]
    pub contracts: Vec<ApprovedContract>,
    /// Protocol endpoint selection required for a `dsp-2025-1` origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "DspOriginConfig"))]
    pub dsp: Option<DspOriginConfig>,
}

impl Identified for ApprovedOrigin {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

fn enabled_by_default() -> bool {
    true
}

/// One requirement and the evidence type alternatives that satisfy it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AuthoredEvidenceMapping {
    /// The format and version of this file.
    pub api_version: String,
    /// The kind of this file.
    pub kind: String,
    /// An absolute URI of at most 4096 characters, unique in the project.
    #[cfg_attr(
        feature = "schema",
        schemars(url, length(min = 1, max = MAX_IDENTIFIER_CHARACTERS), regex(pattern = IDENTIFIER_PATTERN))
    )]
    pub mapping_id: String,
    /// An absolute URI of at most 4096 characters.
    #[cfg_attr(
        feature = "schema",
        schemars(url, length(min = 1, max = MAX_IDENTIFIER_CHARACTERS), regex(pattern = IDENTIFIER_PATTERN))
    )]
    pub mapping_authority_id: String,
    /// An absolute URI of at most 4096 characters.
    #[cfg_attr(
        feature = "schema",
        schemars(url, length(min = 1, max = MAX_IDENTIFIER_CHARACTERS), regex(pattern = IDENTIFIER_PATTERN))
    )]
    pub requirement_id: String,
    /// An absolute URI of at most 4096 characters. Leave the key out for a
    /// mapping that applies in every jurisdiction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "String", url, length(min = 1, max = MAX_IDENTIFIER_CHARACTERS), regex(pattern = IDENTIFIER_PATTERN))
    )]
    pub jurisdiction: Option<String>,
    /// One to 32 alternatives; any one of them satisfies the requirement.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = MAX_ALTERNATIVES)))]
    pub alternatives: Vec<AuthoredEvidenceTypeAlternative>,
}

/// One evidence type list and the evidence types taken from it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AuthoredEvidenceTypeAlternative {
    /// An absolute URI of at most 4096 characters, unique in the mapping.
    #[cfg_attr(
        feature = "schema",
        schemars(url, length(min = 1, max = MAX_IDENTIFIER_CHARACTERS), regex(pattern = IDENTIFIER_PATTERN))
    )]
    pub evidence_type_list_id: String,
    /// One to 32 distinct absolute URIs, each of at most 4096 characters.
    #[cfg_attr(
        feature = "schema",
        schemars(
            length(min = 1, max = MAX_EVIDENCE_TYPES_PER_ALTERNATIVE),
            inner(url, length(min = 1, max = MAX_IDENTIFIER_CHARACTERS), regex(pattern = IDENTIFIER_PATTERN))
        )
    )]
    pub evidence_type_ids: UniqueList<String>,
}

/// A project that passed every check, with each mapping's alternatives and
/// evidence types in their canonical order.
#[derive(Clone, Debug)]
pub struct CheckedProject {
    pub origins: Vec<ApprovedOrigin>,
    pub mappings: Vec<AuthoredEvidenceMapping>,
}

/// How a project is checked.
#[derive(Clone, Copy, Debug)]
pub struct ProjectOptions {
    pub declared: DeclaredPosture,
    /// Fill the runtime file's `${NAME}` expressions from the process
    /// environment and check every value. Without it, a member that holds an
    /// expression is checked by syntax and position only.
    pub environment: bool,
}

impl Default for ProjectOptions {
    fn default() -> Self {
        Self {
            declared: DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Default,
            },
            environment: false,
        }
    }
}

/// Everything one project check found.
#[derive(Debug)]
pub struct ProjectReport {
    pub report: Report,
    /// A file or directory could not be read at all, as opposed to read and
    /// refused.
    pub unavailable: bool,
    /// The origins and mappings, when they passed every check.
    pub project: Option<CheckedProject>,
}

/// The authored files of a project were refused or could not be read.
#[derive(Debug)]
pub struct ProjectError {
    pub report: Report,
    pub unavailable: bool,
}

impl fmt::Display for ProjectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "the Discovery authoring project was refused:")?;
        formatter.write_str(self.report.render_human().trim_end())
    }
}

impl std::error::Error for ProjectError {}

/// Check every file of the project at `root` without network access
/// (CFG-CHECK-1, CFG-CHECK-2): `origins.yaml`, every file under `mappings`,
/// and each `.yaml` or `.yml` file beside them, which is checked as the
/// runtime file when it is one and refused when it is another kind.
#[must_use]
pub fn inspect_project(root: &Path, options: ProjectOptions) -> ProjectReport {
    let mut findings = Findings::default();
    let project = read_authored(root, options.declared, &mut findings);
    if !findings.unavailable {
        check_root_files(root, options.environment, options.declared, &mut findings);
    }
    let unavailable = findings.unavailable;
    let report = findings.into_report();
    let project = project.filter(|_| !report.has_errors());
    ProjectReport {
        report,
        unavailable,
        project,
    }
}

/// Read and check the authored files of the project at `root`, the
/// origins and the mappings, without network access.
pub fn check_project(
    root: &Path,
    declared: DeclaredPosture,
) -> Result<CheckedProject, ProjectError> {
    let mut findings = Findings::default();
    let project = read_authored(root, declared, &mut findings);
    let unavailable = findings.unavailable;
    let report = findings.into_report();
    match project {
        Some(project) if !report.has_errors() => Ok(project),
        _ => Err(ProjectError {
            report,
            unavailable,
        }),
    }
}

#[derive(Default)]
struct Findings {
    diagnostics: Vec<Diagnostic>,
    files: usize,
    unavailable: bool,
}

impl Findings {
    fn push(&mut self, diagnostic: Diagnostic) {
        self.diagnostics.push(diagnostic);
    }

    fn extend(&mut self, diagnostics: impl IntoIterator<Item = Diagnostic>) {
        self.diagnostics.extend(diagnostics);
    }

    fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
    }

    fn into_report(self) -> Report {
        let mut report = Report::new(self.diagnostics);
        report.set_files_checked(self.files);
        report
    }

    /// A finding about a file or directory as a whole.
    fn about(&mut self, severity: Severity, code: &str, file: &Path, message: &str, action: &str) {
        let mut diagnostic = match severity {
            Severity::Error => Diagnostic::error(code, "", message, action),
            Severity::Warning => Diagnostic::warning(code, "", message, action),
        };
        diagnostic.source = Some(Source {
            file: file.display().to_string(),
            line: None,
            column: None,
        });
        self.push(diagnostic);
    }

    fn unreadable(&mut self, file: &Path) {
        self.unavailable = true;
        self.about(
            Severity::Error,
            "discovery.project.unreadable",
            file,
            "the file or directory could not be read",
            "Check that it exists and that this user may read it, then run the check again.",
        );
    }
}

fn read_authored(
    root: &Path,
    declared: DeclaredPosture,
    findings: &mut Findings,
) -> Option<CheckedProject> {
    match fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            findings.unavailable = true;
            findings.about(
                Severity::Error,
                "discovery.project.not-a-directory",
                root,
                "the project path is not a directory",
                "Pass the directory that holds origins.yaml and the mappings directory.",
            );
            return None;
        }
        Err(_) => {
            findings.unreadable(root);
            return None;
        }
    }

    let origins_path = root.join(ORIGINS_FILE);
    let origins = read_document::<OriginsFile>(&origins_path, &ORIGINS_FORMAT, findings).and_then(
        |(document, origins)| {
            let before = findings.diagnostics.len();
            check_origins(root, &document, &origins, &origins_path, declared, findings);
            (!findings.diagnostics[before..]
                .iter()
                .any(|d| d.severity == Severity::Error))
            .then_some(origins.origins)
        },
    );

    let mappings = read_mappings(&root.join(MAPPINGS_DIRECTORY), findings);
    match (origins, mappings) {
        (Some(origins), Some(mappings)) if !findings.has_errors() => {
            Some(CheckedProject { origins, mappings })
        }
        _ => None,
    }
}

enum Contents {
    Bytes(Vec<u8>),
    Missing,
    NotRegular,
    Unreadable,
}

/// The file's bytes, up to one byte past the reader's size cap so the
/// reader refuses an oversized file itself.
fn contents(path: &Path) -> Contents {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Contents::Missing,
        Err(_) => return Contents::Unreadable,
    };
    if !metadata.file_type().is_file() {
        return Contents::NotRegular;
    }
    let Ok(file) = fs::File::open(path) else {
        return Contents::Unreadable;
    };
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAXIMUM_DOCUMENT_BYTES).map_or(u64::MAX, |bound| bound + 1);
    match file.take(limit).read_to_end(&mut bytes) {
        Ok(_) => Contents::Bytes(bytes),
        Err(_) => Contents::Unreadable,
    }
}

/// Read one authored file of `format`, refusing every `${...}` expression.
fn read_document<T: serde::de::DeserializeOwned>(
    path: &Path,
    format: &FormatSpec<'_>,
    findings: &mut Findings,
) -> Option<(Document, T)> {
    let bytes = match contents(path) {
        Contents::Bytes(bytes) => bytes,
        Contents::Missing => {
            findings.about(
                Severity::Error,
                "discovery.project.missing-file",
                path,
                "the project has no origins.yaml",
                "Write origins.yaml in the project directory, listing the approved origins.",
            );
            return None;
        }
        Contents::NotRegular => {
            findings.about(
                Severity::Error,
                "discovery.project.not-a-regular-file",
                path,
                "the file is not a regular file",
                "Replace the link or directory with a regular file.",
            );
            return None;
        }
        Contents::Unreadable => {
            findings.unreadable(path);
            return None;
        }
    };
    findings.files += 1;
    let mut hook = registry_platform_config::AuthoredExpressions;
    match Reader::new(path.display().to_string())
        .with_hook(&mut hook)
        .decode::<T>(&bytes, &Expect::one(format))
    {
        Ok(decoded) => {
            findings.extend(decoded.document.warnings().into_diagnostics());
            Some((decoded.document, decoded.value))
        }
        Err(report) => {
            findings.extend(report.into_diagnostics());
            None
        }
    }
}

fn error_at(
    document: &Document,
    code: &str,
    pointer: &str,
    message: &str,
    action: &str,
) -> Diagnostic {
    document.diagnostic_at_value(Severity::Error, code, pointer, message, action)
}

fn related(document: &Document, pointer: &str, message: &str) -> Related {
    let position = document.span_of(pointer).map(|span| span.start);
    related_at(document.file(), position, pointer, message)
}

fn related_at(file: &str, position: Option<Position>, pointer: &str, message: &str) -> Related {
    Related {
        file: file.to_owned(),
        line: position.map(|position| position.line),
        column: position.map(|position| position.column),
        path: pointer.to_owned(),
        message: message.to_owned(),
    }
}

fn check_origins(
    project_root: &Path,
    document: &Document,
    file: &OriginsFile,
    path: &Path,
    declared: DeclaredPosture,
    findings: &mut Findings,
) {
    if file.origins.is_empty() || file.origins.len() > MAX_ORIGINS {
        findings.push(error_at(
            document,
            "discovery.origins.origin-count",
            "/origins",
            "a project approves 1 to 128 origins",
            "List at least one origin, and at most 128.",
        ));
    }
    let mut posture = PostureReport::new(declared);
    let mut urls: BTreeMap<&str, String> = BTreeMap::new();
    for origin in &file.origins {
        let origin_pointer = format!("/origins/{}", origin.id.as_str());
        let url_pointer = format!("{origin_pointer}/catalogUrl");
        let parsed_url = origin.catalog_url.to_url();
        if parsed_url
            .host()
            .is_some_and(|host| is_loopback_host(&host))
            && valid_catalog_url(origin.catalog_url.as_str())
        {
            posture.record(FoundSetting {
                setting: &LOOPBACK_CATALOG_URL,
                position: document.span_of(&url_pointer).map(|span| span.start),
                pointer: Some(url_pointer.clone()),
                origin: SettingOrigin::Package,
            });
        }
        if !valid_catalog_url(origin.catalog_url.as_str()) {
            findings.push(error_at(
                document,
                "discovery.origins.catalog-url-not-allowed",
                &url_pointer,
                "a catalogUrl is an https URL with no query, fragment, empty path segment, \
                 whitespace, or control character",
                "Write an https catalog URL with no query or fragment, or, for an HTTP loopback origin, declare development with REGISTRY_STACK_POSTURE=development or --posture development.",
            ));
        } else if let Some(first) = urls.get(origin.catalog_url.as_str()) {
            let mut diagnostic = error_at(
                document,
                "discovery.origins.duplicate-catalog-url",
                &url_pointer,
                "an earlier origin already has this catalogUrl",
                "Approve each catalog once; remove the second origin.",
            );
            diagnostic.related.push(related(
                document,
                first,
                "the first origin with this catalogUrl",
            ));
            findings.push(diagnostic);
        } else {
            urls.insert(origin.catalog_url.as_str(), url_pointer);
        }

        let contracts_pointer = format!("{origin_pointer}/contracts");
        let contracts_written = document.span_of(&contracts_pointer).is_some();
        if origin.profile != OriginProfile::DcatJsonLd
            && (contracts_written || !origin.contracts.is_empty())
        {
            findings.push(error_at(
                document,
                "discovery.origins.contracts-not-allowed",
                &contracts_pointer,
                "contracts are only accepted for dcat-jsonld origins",
                "Remove contracts from this origin, or change its profile to dcat-jsonld.",
            ));
        } else if contracts_written && origin.contracts.is_empty() {
            findings.push(error_at(
                document,
                "discovery.origins.empty-contracts",
                &contracts_pointer,
                "contracts must list at least one approved OpenAPI contract when present",
                "Remove the empty contracts list, or add an approved contract entry.",
            ));
        } else if origin.contracts.len() > MAX_CONTRACTS_PER_ORIGIN {
            findings.push(error_at(
                document,
                "discovery.origins.contract-count",
                &contracts_pointer,
                "an origin approves at most 64 OpenAPI contracts",
                "Reduce contracts to at most 64 entries.",
            ));
        } else if origin.profile == OriginProfile::DcatJsonLd {
            let mut contract_urls: BTreeMap<&str, String> = BTreeMap::new();
            for (index, contract) in origin.contracts.iter().enumerate() {
                let contract_url_pointer = format!("{contracts_pointer}/{index}/url");
                if contract
                    .url
                    .to_url()
                    .host()
                    .is_some_and(|host| is_loopback_host(&host))
                    && valid_catalog_url(contract.url.as_str())
                {
                    posture.record(FoundSetting {
                        setting: &LOOPBACK_CATALOG_URL,
                        position: document
                            .span_of(&contract_url_pointer)
                            .map(|span| span.start),
                        pointer: Some(contract_url_pointer.clone()),
                        origin: SettingOrigin::Package,
                    });
                }
                if !valid_catalog_url(contract.url.as_str()) {
                    findings.push(error_at(
                        document,
                        "discovery.origins.contract-url-not-allowed",
                        &contract_url_pointer,
                        "a contract url is an https URL with no query, fragment, empty path \
                         segment, whitespace, or control character",
                        "Write an https OpenAPI contract URL with no query or fragment, or, for an HTTP loopback contract, declare development with REGISTRY_STACK_POSTURE=development or --posture development.",
                    ));
                } else if let Some(first) = contract_urls.get(contract.url.as_str()) {
                    let mut diagnostic = error_at(
                        document,
                        "discovery.origins.duplicate-contract-url",
                        &contract_url_pointer,
                        "an earlier contract for this origin already approves this url",
                        "Approve each contract URL once per origin; remove the duplicate entry.",
                    );
                    diagnostic.related.push(related(
                        document,
                        first,
                        "the first contract entry with this url",
                    ));
                    findings.push(diagnostic);
                } else {
                    contract_urls.insert(contract.url.as_str(), contract_url_pointer);
                }
                if let Some(relative) = &contract.contract_file {
                    let file_pointer = format!("{contracts_pointer}/{index}/contractFile");
                    match resolve_contract_file(project_root, relative) {
                        Ok(_) => {}
                        Err(ContractFileError::InvalidPath) => {
                            findings.push(error_at(
                                document,
                                "discovery.origins.invalid-contract-file",
                                &file_pointer,
                                "contractFile must be a relative regular file inside the project \
                                 directory with no `.`, `..`, symlink, or control character",
                                "Write a relative path to a regular file inside the project directory.",
                            ));
                        }
                        Err(ContractFileError::MissingOrNotRegular) => {
                            findings.push(error_at(
                                document,
                                "discovery.origins.missing-contract-file",
                                &file_pointer,
                                "contractFile does not name an existing regular file inside the \
                                 project directory",
                                "Create the contract file inside the project directory or update contractFile.",
                            ));
                        }
                    }
                }
            }
        }

        let dsp_pointer = format!("{origin_pointer}/dsp");
        match (origin.profile, &origin.dsp) {
            (OriginProfile::Dsp2025_1, None) => {
                findings.push(error_at(
                    document,
                    "discovery.origins.missing-dsp-config",
                    &origin_pointer,
                    "a dsp-2025-1 origin requires a dsp block naming its protocol path",
                    "Add `dsp: { path: /protocol }` matching the connector's /.well-known/dspace-version entry.",
                ));
            }
            (OriginProfile::Dsp2025_1, Some(dsp)) => {
                if !valid_dsp_path(&dsp.path) {
                    findings.push(error_at(
                        document,
                        "discovery.origins.invalid-dsp-path",
                        &format!("{dsp_pointer}/path"),
                        "dsp.path must start with `/`, stay within 1024 characters, and contain \
                         no `.` or `..` segments (including encoded dots), backslashes, `//`, `?`, `#`, \
                         whitespace, or control characters",
                        "Write the connector's protocol base path starting with `/`, such as `/protocol`.",
                    ));
                }
                if let Some(service_id) = &dsp.service_id {
                    if !registry_discovery::valid_identifier(service_id) {
                        findings.push(error_at(
                            document,
                            "discovery.origins.invalid-dsp-service-id",
                            &format!("{dsp_pointer}/serviceId"),
                            "dsp.serviceId must be a non-empty identifier of at most 4096 \
                             characters with no leading/trailing whitespace or control characters",
                            "Write the exact serviceId announced by /.well-known/dspace-version, or omit serviceId.",
                        ));
                    }
                }
            }
            (_, Some(_)) => {
                findings.push(error_at(
                    document,
                    "discovery.origins.dsp-not-allowed",
                    &dsp_pointer,
                    "dsp configuration is only accepted for dsp-2025-1 origins",
                    "Remove dsp from this origin, or change its profile to dsp-2025-1.",
                ));
            }
            (_, None) => {}
        }
    }
    findings.extend(posture.diagnostics(path));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContractFileError {
    InvalidPath,
    MissingOrNotRegular,
}

/// Resolve a project-relative OpenAPI contract file confined inside `project_root` (CFG-VAL-8).
/// Refuses absolute paths, `.` or `..` segments, backslashes, symlinks, and escapes.
pub(crate) fn resolve_contract_file(
    project_root: &Path,
    relative: &str,
) -> Result<PathBuf, ContractFileError> {
    if relative.is_empty()
        || relative.chars().count() > MAX_CONTRACT_FILE_CHARACTERS
        || relative.starts_with('/')
        || relative.contains('\\')
        || relative.trim() != relative
        || relative.chars().any(char::is_control)
    {
        return Err(ContractFileError::InvalidPath);
    }
    let rel_path = Path::new(relative);
    let mut components = Vec::new();
    for component in rel_path.components() {
        match component {
            Component::Normal(part) => components.push(part),
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(ContractFileError::InvalidPath);
            }
        }
    }
    if components.is_empty() {
        return Err(ContractFileError::InvalidPath);
    }
    let canonical_root =
        fs::canonicalize(project_root).map_err(|_| ContractFileError::MissingOrNotRegular)?;
    let mut current = project_root.to_path_buf();
    for (idx, part) in components.iter().enumerate() {
        current.push(part);
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(_) => return Err(ContractFileError::MissingOrNotRegular),
        };
        if metadata.file_type().is_symlink() {
            return Err(ContractFileError::InvalidPath);
        }
        if idx + 1 < components.len() {
            if !metadata.file_type().is_dir() {
                return Err(ContractFileError::MissingOrNotRegular);
            }
        } else if !metadata.file_type().is_file() {
            return Err(ContractFileError::MissingOrNotRegular);
        }
    }
    let canonical_target =
        fs::canonicalize(&current).map_err(|_| ContractFileError::MissingOrNotRegular)?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(ContractFileError::InvalidPath);
    }
    Ok(current)
}

/// Validate a DSP 2025-1 protocol base path.
#[must_use]
pub fn valid_dsp_path(path: &str) -> bool {
    path.starts_with('/')
        && path.chars().count() <= MAX_DSP_PATH_CHARACTERS
        && !path.contains("//")
        && !path
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '?' || ch == '#')
        // URL path normalization must not remove the approved connector root.
        && !path.contains('\\')
        && !path.split('/').any(|segment| {
            matches!(
                segment.to_ascii_lowercase().as_str(),
                "." | ".." | "%2e" | ".%2e" | "%2e." | "%2e%2e"
            )
        })
}

/// Where a mapping's identity was first written, for duplicate notes.
struct FirstMapping {
    file: String,
    position: Option<Position>,
}

fn read_mappings(
    directory: &Path,
    findings: &mut Findings,
) -> Option<Vec<AuthoredEvidenceMapping>> {
    let entries = match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_dir() => fs::read_dir(directory),
        Ok(_) => {
            findings.about(
                Severity::Error,
                "discovery.project.not-a-directory",
                directory,
                "mappings is not a directory",
                "Replace it with a directory of mapping files, empty when the project maps no \
                 requirement.",
            );
            return None;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            findings.about(
                Severity::Error,
                "discovery.project.missing-file",
                directory,
                "the project has no mappings directory",
                "Create the mappings directory, empty when the project maps no requirement.",
            );
            return None;
        }
        Err(_) => {
            findings.unreadable(directory);
            return None;
        }
    };
    let Ok(entries) = entries else {
        findings.unreadable(directory);
        return None;
    };
    let mut paths = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            findings.unreadable(directory);
            return None;
        };
        paths.push(entry.path());
    }
    paths.sort();
    if paths.len() > MAX_MAPPINGS {
        findings.about(
            Severity::Error,
            "discovery.project.mapping-count",
            directory,
            "a project holds at most 2048 mapping files",
            "Remove mapping files until at most 2048 remain.",
        );
    }

    let before = findings.diagnostics.len();
    let mut mappings = Vec::with_capacity(paths.len());
    let mut ids: BTreeMap<String, FirstMapping> = BTreeMap::new();
    let mut requirements: BTreeMap<(String, Option<String>), FirstMapping> = BTreeMap::new();
    for path in paths {
        if !is_yaml(&path)
            || !matches!(fs::symlink_metadata(&path), Ok(metadata) if metadata.file_type().is_file())
        {
            findings.about(
                Severity::Error,
                "discovery.project.unexpected-mapping-entry",
                &path,
                "the mappings directory holds an entry that is not a regular .yaml or .yml file",
                "Move it out of the mappings directory; it holds mapping files only.",
            );
            continue;
        }
        let Some((document, mapping)) =
            read_document::<AuthoredEvidenceMapping>(&path, &MAPPING_FORMAT, findings)
        else {
            continue;
        };
        if !check_mapping(&document, &mapping, findings) {
            continue;
        }
        let id_position = document.span_of("/mappingId").map(|span| span.start);
        if let Some(first) = ids.get(&mapping.mapping_id) {
            let mut diagnostic = error_at(
                &document,
                "discovery.project.duplicate-mapping-id",
                "/mappingId",
                "another mapping file already has this mappingId",
                "Give each mapping its own mappingId.",
            );
            diagnostic.related.push(related_at(
                &first.file,
                first.position,
                "/mappingId",
                "the first mapping with this mappingId",
            ));
            findings.push(diagnostic);
        } else {
            ids.insert(
                mapping.mapping_id.clone(),
                FirstMapping {
                    file: document.file().to_owned(),
                    position: id_position,
                },
            );
        }
        let requirement = (mapping.requirement_id.clone(), mapping.jurisdiction.clone());
        let requirement_position = document.span_of("/requirementId").map(|span| span.start);
        if let Some(first) = requirements.get(&requirement) {
            let mut diagnostic = error_at(
                &document,
                "discovery.project.duplicate-requirement",
                "/requirementId",
                "another mapping file already maps this requirementId in the same jurisdiction",
                "Merge the two mappings into one file, or correct the jurisdiction of one of them.",
            );
            diagnostic.related.push(related_at(
                &first.file,
                first.position,
                "/requirementId",
                "the first mapping of this requirement",
            ));
            findings.push(diagnostic);
        } else {
            requirements.insert(
                requirement,
                FirstMapping {
                    file: document.file().to_owned(),
                    position: requirement_position,
                },
            );
        }
        mappings.push(canonical_mapping(mapping));
    }
    if findings.diagnostics.len() != before {
        return None;
    }
    mappings.sort_by(|left, right| left.mapping_id.cmp(&right.mapping_id));
    Some(mappings)
}

/// The mapping with its evidence types sorted and its alternatives in order
/// of list identifier, then evidence types.
fn canonical_mapping(mut mapping: AuthoredEvidenceMapping) -> AuthoredEvidenceMapping {
    for alternative in &mut mapping.alternatives {
        let mut ids = std::mem::take(&mut alternative.evidence_type_ids).into_vec();
        ids.sort();
        alternative.evidence_type_ids =
            UniqueList::new(ids).expect("sorting a unique list keeps it unique");
    }
    mapping.alternatives.sort_by(|left, right| {
        left.evidence_type_list_id
            .cmp(&right.evidence_type_list_id)
            .then_with(|| left.evidence_type_ids[..].cmp(&right.evidence_type_ids[..]))
    });
    mapping
}

/// Check one decoded mapping's values. True when it passed.
fn check_mapping(
    document: &Document,
    mapping: &AuthoredEvidenceMapping,
    findings: &mut Findings,
) -> bool {
    let before = findings.diagnostics.len();
    let identifier = |pointer: &str, value: &str, findings: &mut Findings| {
        if !valid_identifier(value) {
            findings.push(error_at(
                document,
                "discovery.mapping.invalid-identifier",
                pointer,
                "this identifier is not an absolute URI of at most 4096 characters without \
                 whitespace or control characters",
                "Write an absolute URI, such as a `urn:` or `https:` identifier, with no spaces.",
            ));
        }
    };
    identifier("/mappingId", &mapping.mapping_id, findings);
    identifier(
        "/mappingAuthorityId",
        &mapping.mapping_authority_id,
        findings,
    );
    identifier("/requirementId", &mapping.requirement_id, findings);
    if let Some(jurisdiction) = &mapping.jurisdiction {
        identifier("/jurisdiction", jurisdiction, findings);
    }
    if mapping.alternatives.is_empty() || mapping.alternatives.len() > MAX_ALTERNATIVES {
        findings.push(error_at(
            document,
            "discovery.mapping.alternative-count",
            "/alternatives",
            "a mapping has 1 to 32 alternatives",
            "List at least one alternative, and at most 32.",
        ));
    }
    let mut lists: BTreeMap<&str, String> = BTreeMap::new();
    for (index, alternative) in mapping.alternatives.iter().enumerate() {
        let list_pointer = format!("/alternatives/{index}/evidenceTypeListId");
        let ids_pointer = format!("/alternatives/{index}/evidenceTypeIds");
        identifier(&list_pointer, &alternative.evidence_type_list_id, findings);
        if let Some(first) = lists.get(alternative.evidence_type_list_id.as_str()) {
            let mut diagnostic = error_at(
                document,
                "discovery.mapping.duplicate-evidence-type-list",
                &list_pointer,
                "an earlier alternative already takes evidence types from this list",
                "Merge the two alternatives into one.",
            );
            diagnostic.related.push(related(
                document,
                first,
                "the first alternative with this evidenceTypeListId",
            ));
            findings.push(diagnostic);
        } else {
            lists.insert(&alternative.evidence_type_list_id, list_pointer);
        }
        if alternative.evidence_type_ids.is_empty()
            || alternative.evidence_type_ids.len() > MAX_EVIDENCE_TYPES_PER_ALTERNATIVE
        {
            findings.push(error_at(
                document,
                "discovery.mapping.evidence-type-count",
                &ids_pointer,
                "an alternative lists 1 to 32 evidence types",
                "List at least one evidence type, and at most 32.",
            ));
        }
        for (position, evidence_type) in alternative.evidence_type_ids.iter().enumerate() {
            identifier(
                &format!("{ids_pointer}/{position}"),
                evidence_type,
                findings,
            );
        }
    }
    findings.diagnostics.len() == before
}

/// Check the `.yaml` and `.yml` files beside `origins.yaml`: each runtime
/// file as `discovery --runtime-config` reads it, and a refusal for every other kind.
fn check_root_files(
    root: &Path,
    environment: bool,
    declared: DeclaredPosture,
    findings: &mut Findings,
) {
    let Ok(entries) = fs::read_dir(root) else {
        findings.unreadable(root);
        return;
    };
    let mut paths = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            findings.unreadable(root);
            return;
        };
        let path = entry.path();
        if is_yaml(&path)
            && path.file_name() != Some(ORIGINS_FILE.as_ref())
            && path.file_name() != Some(registry_platform_yaml::CHECK_ACCEPTANCES_FILE.as_ref())
        {
            paths.push(path);
        }
    }
    paths.sort();
    for path in paths {
        let bytes = match contents(&path) {
            Contents::Bytes(bytes) => bytes,
            Contents::Missing | Contents::Unreadable => {
                findings.unreadable(&path);
                continue;
            }
            Contents::NotRegular => {
                findings.about(
                    Severity::Error,
                    "discovery.project.not-a-regular-file",
                    &path,
                    "the file is not a regular file",
                    "Replace the link or directory with a regular file, or move it out of the \
                     project directory.",
                );
                continue;
            }
        };
        let named_runtime = path.file_name() == Some("runtime.yaml".as_ref());
        let tree = Reader::new(path.display().to_string()).scan(&bytes);
        if !named_runtime
            && tree
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .is_some_and(registry_rstack_dev::is_development_companion)
        {
            continue;
        }

        let kind = match &tree {
            Ok(Some(root)) => root.get("kind").and_then(|entry| match &entry.value.value {
                NodeValue::String(text) => Some((text.text.clone(), entry.value.span.start)),
                _ => None,
            }),
            _ => None,
        };
        let (kind, at) = kind.map_or((None, None), |(kind, at)| (Some(kind), Some(at)));
        match (kind.as_deref(), named_runtime, tree) {
            (Some(RUNTIME_KIND), _, _) | (_, true, _) => {
                findings.files += 1;
                check_runtime_file(&path, environment, declared, false, findings);
            }
            (Some(_), false, _) => {
                findings.files += 1;
                findings.push(foreign_kind(&path, at));
            }
            (None, false, Err(report)) => {
                findings.files += 1;
                findings.extend(report.into_diagnostics());
            }
            (None, false, Ok(_)) => {
                findings.files += 1;
                findings.about(
                    Severity::Warning,
                    "discovery.project.unread-file",
                    &path,
                    "the file names no kind, so the check does not know what it is and did not \
                     read it",
                    "Move it out of the project directory, or give it the apiVersion and kind of \
                     a Discovery runtime file.",
                );
            }
        }
    }
}

fn foreign_kind(path: &Path, at: Option<Position>) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(
        "discovery.project.foreign-kind",
        "/kind",
        "the file is of a kind a Discovery project does not hold; a project holds origins.yaml, \
         the mappings directory, and DiscoveryRuntimeConfig files",
        "Move the file out of the project directory.",
    );
    diagnostic.source = Some(Source {
        file: path.display().to_string(),
        line: at.map(|at| at.line),
        column: at.map(|at| at.column),
    });
    diagnostic
}

/// Check the runtime file at `path` as `discovery --runtime-config` reads it, naming
/// the file as it was given.
fn check_runtime_file(
    path: &Path,
    environment: bool,
    declared: DeclaredPosture,
    inspect_package: bool,
    findings: &mut Findings,
) {
    let given = path.display().to_string();
    let Some(absolute) = absolute_lexical(path) else {
        findings.unreadable(path);
        return;
    };
    let checked = if inspect_package {
        registry_discovery::check_runtime_with_package(&absolute, environment, declared)
    } else {
        check_runtime(&absolute, environment, declared)
    };
    let absolute = absolute.display().to_string();
    findings.unavailable |= checked.unavailable;
    findings.extend(checked.diagnostics.into_iter().map(|mut diagnostic| {
        if let Some(source) = &mut diagnostic.source {
            if source.file == absolute {
                source.file.clone_from(&given);
            }
        }
        for related in &mut diagnostic.related {
            if related.file == absolute {
                related.file.clone_from(&given);
            }
        }
        diagnostic
    }));
}

/// Check one runtime file given on the command line.
#[must_use]
pub fn inspect_runtime_file(
    path: &Path,
    environment: bool,
    declared: DeclaredPosture,
) -> (Report, bool) {
    let mut findings = Findings {
        files: 1,
        ..Findings::default()
    };
    check_runtime_file(path, environment, declared, true, &mut findings);
    let unavailable = findings.unavailable;
    (findings.into_report(), unavailable)
}

/// `path` made absolute against the working directory, with `.` and `..`
/// resolved by name, as the runtime loader requires (CFG-ENV-5).
fn absolute_lexical(path: &Path) -> Option<PathBuf> {
    let absolute = std::path::absolute(path).ok()?;
    let mut normal = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    Some(normal)
}

fn is_yaml(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|value| value.to_str()),
        Some("yaml" | "yml")
    )
}

fn valid_catalog_url(value: &str) -> bool {
    value.chars().count() <= MAX_IDENTIFIER_CHARACTERS
        && registry_discovery_profile::is_valid_endpoint_url(value, true)
}

fn valid_identifier(value: &str) -> bool {
    value.chars().count() <= MAX_IDENTIFIER_CHARACTERS
        && registry_discovery::valid_uri_identifier(value)
}

#[cfg(test)]
mod tests {
    const PRODUCTION: DeclaredPosture = DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Default,
    };
    const DEVELOPMENT: DeclaredPosture = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    const SUBSTITUTION_NOT_ALLOWED: &str = "config.substitution-not-allowed";

    /// A temporary directory named by its resolved path: the runtime loader
    /// refuses a path through a symbolic link, and macOS reaches its
    /// temporary directory through one.
    fn temporary() -> TempDir {
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("the temporary directory resolves");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(base)
                .expect("temporary directory")
        }
        #[cfg(not(unix))]
        {
            TempDir::new_in(base).expect("temporary directory")
        }
    }

    fn project(origins: &str, mappings: &[(&str, &str)]) -> TempDir {
        let root = temporary();
        fs::write(root.path().join("origins.yaml"), origins).expect("origins");
        fs::create_dir(root.path().join("mappings")).expect("mappings directory");
        for (name, body) in mappings {
            fs::write(root.path().join("mappings").join(name), body).expect("mapping");
        }
        root
    }

    fn refusal(root: &Path) -> Vec<Diagnostic> {
        check_project(root, PRODUCTION)
            .expect_err("the project is refused")
            .report
            .into_diagnostics()
    }

    fn codes(diagnostics: &[Diagnostic]) -> Vec<&str> {
        diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect()
    }

    fn line_and_column(diagnostic: &Diagnostic) -> (Option<usize>, Option<usize>) {
        let source = diagnostic.source.as_ref().expect("a positioned diagnostic");
        (source.line, source.column)
    }

    const ORIGINS: &str = r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  evidence-one:
    catalogUrl: https://unreachable.example.invalid/catalog.jsonld
    profile: registry-discovery-v1
"#;

    const MAPPING: &str = r#"apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1
kind: DiscoveryEvidenceMapping
mappingId: urn:example:mapping:one
mappingAuthorityId: urn:example:authority
requirementId: urn:example:requirement
alternatives:
  - evidenceTypeListId: urn:example:list
    evidenceTypeIds: [urn:example:evidence]
"#;

    #[test]
    fn check_is_offline_and_accepts_an_unreachable_https_origin() {
        let root = project(ORIGINS, &[]);
        let checked = check_project(root.path(), PRODUCTION).expect("offline check");
        assert_eq!(checked.origins.len(), 1);
    }

    #[test]
    fn retired_project_api_versions_name_the_stable_replacements() {
        let old_origins = ORIGINS.replace("/origins/v1\n", "/origins/v1alpha1\n");
        let old_mapping = MAPPING.replace("/evidence-mapping/v1\n", "/evidence-mapping/v1alpha1\n");
        for (root, replacement) in [
            (
                project(&old_origins, &[]),
                "id.registrystack.org/formats/discovery/origins/v1",
            ),
            (
                project(ORIGINS, &[("one.yaml", &old_mapping)]),
                "id.registrystack.org/formats/discovery/evidence-mapping/v1",
            ),
        ] {
            let diagnostics = refusal(root.path());
            assert_eq!(codes(&diagnostics), ["config.retired-api-version"]);
            assert_eq!(diagnostics[0].path, "/apiVersion");
            assert_eq!(line_and_column(&diagnostics[0]), (Some(1), Some(13)));
            assert!(diagnostics[0].suggested_action.contains(replacement));
        }
    }

    #[test]
    fn retired_origin_profile_names_the_stable_profile() {
        let origins = ORIGINS.replace(
            "profile: registry-discovery-v1\n",
            "profile: registry-discovery-v1alpha1\n",
        );
        let root = project(&origins, &[]);
        let diagnostics = refusal(root.path());
        assert_eq!(codes(&diagnostics), ["config.unknown-variant"]);
        assert_eq!(diagnostics[0].path, "/origins/evidence-one/profile");
        assert!(diagnostics[0]
            .suggested_action
            .contains("registry-discovery-v1"));
    }

    #[test]
    fn an_origin_is_enabled_unless_it_says_enabled_false() {
        let root = project(ORIGINS, &[]);
        let checked = check_project(root.path(), PRODUCTION).expect("enabled by default");
        assert_eq!(checked.origins[0].id.as_str(), "evidence-one");
        assert!(checked.origins[0].enabled);

        let disabled = ORIGINS.replace(
            "    profile: registry-discovery-v1\n",
            "    profile: registry-discovery-v1\n    enabled: false\n",
        );
        let root = project(&disabled, &[]);
        let checked = check_project(root.path(), PRODUCTION).expect("explicitly disabled");
        assert!(!checked.origins[0].enabled);
    }

    #[test]
    fn an_origin_id_is_a_local_identifier() {
        for invalid in ["Evidence-One", "evidence.one", "1-evidence"] {
            let origins = ORIGINS.replace("  evidence-one:", &format!("  {invalid}:"));
            let root = project(&origins, &[]);
            let diagnostics = refusal(root.path());
            assert_eq!(diagnostics.len(), 1, "{invalid}");
            assert_eq!(
                diagnostics[0].path,
                format!("/origins/{invalid}"),
                "{invalid}"
            );
            assert!(
                diagnostics[0].message.contains("local identifier"),
                "{invalid}"
            );
        }
    }

    #[test]
    fn origins_are_an_id_keyed_map_and_the_list_form_and_an_inner_id_are_refused() {
        let list = ORIGINS.replace("  evidence-one:", "  - id: evidence-one");
        let root = project(&list, &[]);
        let diagnostics = refusal(root.path());
        // The fix for the inner id also makes the list a mapping, so the list
        // itself is not a second mistake.
        assert_eq!(codes(&diagnostics), ["config.removed-key"]);
        assert_eq!(diagnostics[0].path, "/origins/0/id");
        assert!(
            diagnostics[0]
                .suggested_action
                .starts_with("Write origins as a mapping from each id"),
            "{diagnostics:?}"
        );

        let inner = ORIGINS.replace(
            "    profile: registry-discovery-v1\n",
            "    profile: registry-discovery-v1\n    id: evidence-one\n",
        );
        let root = project(&inner, &[]);
        let diagnostics = refusal(root.path());
        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "config.removed-key"
                    && diagnostic.path == "/origins/evidence-one/id"
            }),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn origins_are_held_in_id_order() {
        let origins = format!(
            "{ORIGINS}  alpha:\n    catalogUrl: https://other.example.invalid/catalog.jsonld\n    profile: registry-discovery-v1\n"
        );
        let root = project(&origins, &[]);
        let checked = check_project(root.path(), PRODUCTION).expect("two origins");
        let ids: Vec<_> = checked.origins.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, ["alpha", "evidence-one"]);
    }

    fn shipped_project(source: &str) -> TempDir {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/discovery")
            .join(source);
        let root = temporary();
        fs::create_dir(root.path().join("mappings")).unwrap();
        for file in ["origins.yaml", "mappings/adult-status.yaml", "runtime.yaml"] {
            fs::copy(source.join(file), root.path().join(file)).unwrap();
        }
        root
    }

    #[test]
    fn shipped_authoring_fixture_passes_the_offline_check() {
        let root = shipped_project("fixtures/project");
        let checked =
            check_project(root.path(), PRODUCTION).expect("shipped project checks offline");
        assert_eq!(checked.origins.len(), 1);
        assert_eq!(checked.mappings.len(), 1);

        let inspected = inspect_project(root.path(), ProjectOptions::default());
        assert!(
            inspected.report.is_empty(),
            "{}",
            inspected.report.render_human()
        );
        assert_eq!(inspected.report.files_checked(), Some(3));
        assert!(inspected.project.is_some());
    }

    #[test]
    fn the_tutorial_project_checks_without_its_package_root_variable() {
        let root = shipped_project("tutorial/project");
        let options = ProjectOptions {
            declared: DEVELOPMENT,
            environment: false,
        };
        let inspected = inspect_project(root.path(), options);
        assert!(
            !inspected.report.has_errors(),
            "{}",
            inspected.report.render_human()
        );
        let diagnostics = inspected.report.into_diagnostics();
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].severity, Severity::Warning);
        assert_eq!(
            diagnostics[0].code,
            "discovery.posture.loopback-catalog-url"
        );
        assert_eq!(diagnostics[0].path, "/origins/tutorial-evidence/catalogUrl");
    }

    #[test]
    fn duplicate_mapping_keys_are_refused() {
        let second = MAPPING.replace("mapping:one", "mapping:two");
        let root = project(ORIGINS, &[("one.yaml", MAPPING), ("two.yaml", &second)]);
        let diagnostics = refusal(root.path());
        assert_eq!(
            codes(&diagnostics),
            ["discovery.project.duplicate-requirement"]
        );
        let diagnostic = &diagnostics[0];
        assert!(diagnostic
            .source
            .as_ref()
            .unwrap()
            .file
            .ends_with("two.yaml"));
        assert_eq!(line_and_column(diagnostic), (Some(5), Some(16)));
        assert_eq!(diagnostic.related.len(), 1);
        assert!(diagnostic.related[0].file.ends_with("one.yaml"));
        assert_eq!(diagnostic.related[0].line, Some(5));

        let root = project(ORIGINS, &[("one.yaml", MAPPING), ("two.yaml", MAPPING)]);
        assert_eq!(
            codes(&refusal(root.path())),
            [
                "discovery.project.duplicate-mapping-id",
                "discovery.project.duplicate-requirement"
            ]
        );
    }

    #[test]
    fn a_repeated_origin_key_is_refused_at_the_repeat() {
        let origins = format!(
            "{ORIGINS}  evidence-one:\n    catalogUrl: https://other.example.invalid/catalog.jsonld\n    profile: registry-discovery-v1\n"
        );
        let root = project(&origins, &[]);
        let diagnostics = refusal(root.path());
        assert_eq!(codes(&diagnostics), ["yaml.duplicate-key"]);
        assert_eq!(diagnostics[0].path, "/origins/evidence-one");
        assert_eq!(line_and_column(&diagnostics[0]), (Some(7), Some(3)));
    }

    #[test]
    fn a_catalog_url_approved_twice_points_at_the_first_origin() {
        let origins = format!(
            "{ORIGINS}  evidence-two:\n    catalogUrl: https://unreachable.example.invalid/catalog.jsonld\n    profile: registry-discovery-v1\n    enabled: false\n"
        );
        let root = project(&origins, &[]);
        let diagnostics = refusal(root.path());
        assert_eq!(
            codes(&diagnostics),
            ["discovery.origins.duplicate-catalog-url"]
        );
        assert_eq!(diagnostics[0].path, "/origins/evidence-two/catalogUrl");
        assert_eq!(line_and_column(&diagnostics[0]), (Some(8), Some(17)));
        assert_eq!(
            diagnostics[0].related[0].path,
            "/origins/evidence-one/catalogUrl"
        );
        assert_eq!(diagnostics[0].related[0].line, Some(5));
    }

    #[test]
    fn loopback_http_requires_the_explicit_development_switch() {
        for endpoint in [
            "http://localhost:8080/catalog.jsonld",
            "http://127.0.0.1:8080/catalog.jsonld",
            "http://[::1]:8080/catalog.jsonld",
        ] {
            let origins = ORIGINS.replace(
                "https://unreachable.example.invalid/catalog.jsonld",
                endpoint,
            );
            let root = project(&origins, &[]);
            let diagnostics = refusal(root.path());
            assert_eq!(
                codes(&diagnostics),
                ["discovery.posture.loopback-catalog-url"],
                "{endpoint}"
            );
            assert!(diagnostics[0]
                .suggested_action
                .contains("--posture development"));
            assert!(
                check_project(root.path(), DEVELOPMENT).is_ok(),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn a_refused_catalog_url_action_does_not_send_the_operator_to_rstack_dev() {
        let origins = ORIGINS.replace(
            "https://unreachable.example.invalid/catalog.jsonld",
            "http://127.0.0.2:8080/catalog.jsonld",
        );
        let root = project(&origins, &[]);
        let diagnostics = refusal(root.path());
        let refused = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "discovery.origins.catalog-url-not-allowed")
            .expect("the catalog URL is refused");
        assert!(
            !refused.suggested_action.contains("rstack dev"),
            "{}",
            refused.suggested_action
        );
        assert!(refused.suggested_action.contains("--posture development"));
    }

    #[test]
    fn catalog_urls_refuse_other_loopbacks_and_preparser_whitespace_or_controls() {
        for endpoint in [
            "http://127.0.0.2:8080/catalog.jsonld",
            "http://127.1:8080/catalog.jsonld",
            "http://LOCALHOST:8080/catalog.jsonld",
            "http://[::2]:8080/catalog.jsonld",
            " https://catalog.example.invalid/catalog.jsonld",
            "https://catalog.example.invalid/catalog.jsonld\n",
            "https://catalog.example.invalid/catalog .jsonld",
            "https://catalog.example.invalid/catalog\u{0007}.jsonld",
        ] {
            assert!(!valid_catalog_url(endpoint), "accepted {endpoint:?}");
        }
    }

    #[test]
    fn mapping_semantic_identifiers_accept_rdf_fragment_iris() {
        let mapping = MAPPING.replace("mapping:one", "mapping#fragment");
        let root = project(ORIGINS, &[("fragment.yaml", &mapping)]);
        let checked = check_project(root.path(), PRODUCTION).expect("fragment IRI mapping");
        assert_eq!(
            checked.mappings[0].mapping_id,
            "urn:example:mapping#fragment"
        );
    }

    #[test]
    fn a_mapping_over_the_document_cap_is_refused_as_too_large() {
        let mut mapping = MAPPING.to_owned();
        mapping.push_str(&format!("# {}\n", "x".repeat(MAXIMUM_DOCUMENT_BYTES)));
        let root = project(ORIGINS, &[("large.yaml", &mapping)]);
        assert_eq!(codes(&refusal(root.path())), ["yaml.too-large"]);
    }

    #[test]
    fn cfg_sec_2_authored_files_refuse_substitution_at_its_position() {
        let origins = ORIGINS.replace(
            "https://unreachable.example.invalid/catalog.jsonld",
            "${CATALOG_URL}",
        );
        let mapping = MAPPING.replace("urn:example:authority", "${AUTHORITY}");
        let root = project(&origins, &[("one.yaml", &mapping)]);
        let diagnostics = refusal(root.path());
        assert_eq!(
            codes(&diagnostics),
            [SUBSTITUTION_NOT_ALLOWED, SUBSTITUTION_NOT_ALLOWED]
        );
        assert_eq!(diagnostics[0].path, "/origins/evidence-one/catalogUrl");
        assert_eq!(line_and_column(&diagnostics[0]), (Some(5), Some(17)));
        assert_eq!(diagnostics[1].path, "/mappingAuthorityId");
        assert_eq!(line_and_column(&diagnostics[1]), (Some(4), Some(21)));
        for diagnostic in &diagnostics {
            assert!(!diagnostic.message.contains("CATALOG_URL"));
            assert!(!diagnostic.message.contains("AUTHORITY"));
        }
    }

    #[test]
    fn every_unknown_key_is_reported_with_its_position() {
        let origins = ORIGINS
            .replace("catalogUrl:", "catalogURL:")
            .replace("profile:", "disabled: true\n    profile:");
        let root = project(&origins, &[]);
        let diagnostics = refusal(root.path());
        let unknown: Vec<_> = diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.unknown-key")
            .map(|diagnostic| (diagnostic.path.as_str(), line_and_column(diagnostic)))
            .collect();
        assert_eq!(
            unknown,
            [
                ("/origins/evidence-one/catalogURL", (Some(5), Some(5))),
                ("/origins/evidence-one/disabled", (Some(6), Some(5))),
            ]
        );
        assert!(diagnostics[0].suggested_action.contains("catalogUrl"));
    }

    #[test]
    fn a_wrong_header_null_or_repeated_evidence_type_is_refused() {
        let wrong_header = MAPPING.replace("evidence-mapping/v1", "evidence-mapping/v2");
        let null_jurisdiction = MAPPING.replace(
            "requirementId: urn:example:requirement\n",
            "requirementId: urn:example:requirement\njurisdiction: null\n",
        );
        let repeated = MAPPING.replace(
            "[urn:example:evidence]",
            "[urn:example:evidence, urn:example:evidence]",
        );
        for (body, code, path) in [
            (
                wrong_header,
                "config.unsupported-api-version",
                "/apiVersion",
            ),
            (null_jurisdiction, "config.null-value", "/jurisdiction"),
            (
                repeated,
                "config.duplicate-item",
                "/alternatives/0/evidenceTypeIds/1",
            ),
        ] {
            let root = project(ORIGINS, &[("one.yaml", &body)]);
            let diagnostics = refusal(root.path());
            assert_eq!(codes(&diagnostics), [code], "{body}");
            assert_eq!(diagnostics[0].path, path);
            assert!(diagnostics[0].source.as_ref().unwrap().line.is_some());
        }
    }

    #[test]
    fn value_checks_run_only_on_a_cleanly_decoded_file() {
        let mapping = MAPPING
            .replace("urn:example:list", "not an identifier")
            .replace("alternatives:", "unknownMember: true\nalternatives:");
        let root = project(ORIGINS, &[("one.yaml", &mapping)]);
        assert_eq!(codes(&refusal(root.path())), ["config.unknown-key"]);

        let mapping = MAPPING.replace("urn:example:list", "not an identifier");
        let root = project(ORIGINS, &[("one.yaml", &mapping)]);
        let diagnostics = refusal(root.path());
        assert_eq!(
            codes(&diagnostics),
            ["discovery.mapping.invalid-identifier"]
        );
        assert_eq!(diagnostics[0].path, "/alternatives/0/evidenceTypeListId");
        assert_eq!(line_and_column(&diagnostics[0]), (Some(7), Some(25)));
    }

    #[test]
    fn missing_files_and_stray_entries_name_their_fix() {
        let root = temporary();
        let diagnostics = refusal(root.path());
        assert_eq!(
            codes(&diagnostics),
            [
                "discovery.project.missing-file",
                "discovery.project.missing-file"
            ]
        );

        let root = project(ORIGINS, &[("notes.txt", "text"), ("one.yaml", MAPPING)]);
        let diagnostics = refusal(root.path());
        assert_eq!(
            codes(&diagnostics),
            ["discovery.project.unexpected-mapping-entry"]
        );
        assert!(diagnostics[0]
            .source
            .as_ref()
            .unwrap()
            .file
            .ends_with("notes.txt"));

        let absent = root.path().join("absent");
        let checked = check_project(&absent, PRODUCTION).expect_err("no project");
        assert!(checked.unavailable);
    }

    #[test]
    fn cfg_check_2_the_project_check_reads_every_yaml_file_beside_the_origins() {
        let root = project(ORIGINS, &[("one.yaml", MAPPING)]);
        fs::write(
            root.path().join("runtime.yaml"),
            "apiVersion: id.registrystack.org/formats/discovery/runtime/v1\nkind: DiscoveryRuntimeConfig\nlistener:\n  bind: 127.0.0.1:8080\n  tlsTermination: loopback-plaintext\n  requestTimeoutMilliseconds: 10000\n",
        )
        .unwrap();
        fs::write(
            root.path().join("other.yaml"),
            "apiVersion: id.registrystack.org/formats/breg/registry/v1alpha1\nkind: BRegProject\n",
        )
        .unwrap();
        fs::write(root.path().join("notes.yml"), "title: notes\n").unwrap();
        fs::write(root.path().join("README.md"), "not yaml").unwrap();

        let inspected = inspect_project(root.path(), ProjectOptions::default());
        let diagnostics = inspected.report.diagnostics();
        assert_eq!(
            codes(diagnostics),
            [
                "discovery.project.unread-file",
                "discovery.project.foreign-kind",
                "config.missing-key",
                "config.missing-key",
            ]
        );
        assert_eq!(diagnostics[0].severity, Severity::Warning);
        assert_eq!(line_and_column(&diagnostics[1]), (Some(2), Some(7)));
        assert!(diagnostics[2].message.contains("`package`"));
        assert!(diagnostics[3].message.contains("`limits`"));
        let runtime = diagnostics[2].source.as_ref().unwrap();
        assert_eq!(
            runtime.file,
            root.path().join("runtime.yaml").display().to_string()
        );
        assert_eq!(inspected.report.files_checked(), Some(5));
        assert!(inspected.project.is_none());
        assert!(!inspected.unavailable);
    }

    #[test]
    fn the_runtime_file_named_on_the_command_line_keeps_its_given_path() {
        let root = temporary();
        let path = root.path().join("nested").join("..").join("runtime.yaml");
        fs::write(
            root.path().join("runtime.yaml"),
            "apiVersion: id.registrystack.org/formats/discovery/runtime/v1\nkind: DiscoveryRuntimeConfig\nlistener:\n  bind: 127.0.0.1:8080\n  surprise: true\n",
        )
        .unwrap();
        fs::create_dir(root.path().join("nested")).unwrap();
        let (report, unavailable) = inspect_runtime_file(&path, false, PRODUCTION);
        assert!(!unavailable);
        let unknown = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.unknown-key")
            .expect("the unknown key is reported");
        assert_eq!(
            unknown.source.as_ref().unwrap().file,
            path.display().to_string()
        );
        assert_eq!(line_and_column(unknown), (Some(5), Some(3)));
    }

    #[test]
    fn cfg_env_1_the_origins_and_mapping_files_name_their_format_and_kind() {
        assert_eq!(
            ORIGINS_API_VERSION,
            "id.registrystack.org/formats/discovery/origins/v1"
        );
        assert_eq!(
            MAPPING_API_VERSION,
            "id.registrystack.org/formats/discovery/evidence-mapping/v1"
        );
        let root = project(ORIGINS, &[("one.yaml", MAPPING)]);
        let checked = check_project(root.path(), PRODUCTION).expect("both files are read");
        assert_eq!(checked.origins.len(), 1);
        assert_eq!(checked.mappings.len(), 1);

        // Each file is refused under the other's kind, at the member that
        // names it.
        let swapped = project(
            &ORIGINS.replace("kind: DiscoveryOrigins", "kind: DiscoveryEvidenceMapping"),
            &[],
        );
        let diagnostics = refusal(swapped.path());
        assert_eq!(codes(&diagnostics), ["config.wrong-kind"]);
        assert_eq!(diagnostics[0].path, "/kind");
    }

    #[test]
    fn cfg_change_2_a_schema_version_header_names_the_envelope_to_write() {
        let old_origins = ORIGINS.replace(
            "apiVersion: id.registrystack.org/formats/discovery/origins/v1\nkind: DiscoveryOrigins\n",
            "schemaVersion: registry-discovery/origins/v1alpha1\n",
        );
        let old_mapping = MAPPING.replace(
            "apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1\nkind: DiscoveryEvidenceMapping\n",
            "schemaVersion: registry-discovery/evidence-mapping/v1alpha1\n",
        );
        for (root, api_version, kind) in [
            (
                project(&old_origins, &[]),
                "apiVersion: id.registrystack.org/formats/discovery/origins/v1",
                "kind: DiscoveryOrigins",
            ),
            (
                project(ORIGINS, &[("one.yaml", &old_mapping)]),
                "apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1",
                "kind: DiscoveryEvidenceMapping",
            ),
        ] {
            let diagnostics = refusal(root.path());
            assert_eq!(
                codes(&diagnostics),
                ["config.missing-envelope", "config.removed-key"]
            );
            let removed = &diagnostics[1];
            assert_eq!(removed.path, "/schemaVersion");
            assert_eq!(line_and_column(removed), (Some(1), Some(1)));
            assert!(
                removed.suggested_action.contains(api_version),
                "{removed:?}"
            );
            assert!(removed.suggested_action.contains(kind), "{removed:?}");
            // The header value an older file wrote is never repeated.
            assert!(!removed.message.contains("registry-discovery/"));
            assert!(!removed.suggested_action.contains("registry-discovery/"));
        }
    }

    #[test]
    fn the_profile_spelling_matches_its_constant() {
        assert_eq!(
            serde_json::to_value(OriginProfile::RegistryDiscoveryV1).unwrap(),
            registry_discovery_profile::PROFILE_ID
        );
    }
    #[test]
    fn a_development_plan_cannot_occupy_the_reserved_runtime_path() {
        let root = project(ORIGINS, &[("one.yaml", MAPPING)]);
        fs::write(
            root.path().join("runtime.yaml"),
            "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\nkind: RStackDev\n",
        )
        .unwrap();
        let checked = inspect_project(
            root.path(),
            ProjectOptions {
                declared: DEVELOPMENT,
                environment: false,
            },
        );
        assert!(checked.report.has_errors());
    }

    #[test]
    fn checks_distinguish_development_companions() {
        let root = project(ORIGINS, &[("one.yaml", MAPPING)]);
        for (version, kind, accepted) in [
            (
                "id.registrystack.org/formats/rstack/dev/v1alpha1",
                "RStackDev",
                true,
            ),
            (
                "id.registrystack.org/formats/rstack/journeys/v1alpha1",
                "RStackJourneys",
                true,
            ),
            (
                "id.registrystack.org/formats/rstack/dev/v2",
                "RStackDev",
                false,
            ),
            (
                "id.registrystack.org/formats/rstack/dev/v1alpha1",
                "Unknown",
                false,
            ),
        ] {
            fs::write(
                root.path().join("dev.yaml"),
                format!("apiVersion: {version}\nkind: {kind}\n"),
            )
            .unwrap();
            let inspected = inspect_project(
                root.path(),
                ProjectOptions {
                    declared: DEVELOPMENT,
                    environment: false,
                },
            );
            assert_eq!(!inspected.report.has_errors(), accepted, "{kind} {version}");
        }
    }

    #[test]
    fn dcat_origin_approves_contracts_and_confines_local_contract_files() {
        let dcat_origins = "\
apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  civil-dcat:
    catalogUrl: https://civil.example/catalog.jsonld
    profile: dcat-jsonld
    contracts:
      - url: https://civil.example/openapi.json
        contractFile: contracts/civil.openapi.json
";
        let root = project(dcat_origins, &[]);
        fs::create_dir(root.path().join("contracts")).unwrap();
        fs::write(root.path().join("contracts/civil.openapi.json"), b"{}").unwrap();
        let checked = check_project(root.path(), PRODUCTION).expect("valid dcat origin");
        assert_eq!(checked.origins[0].profile, OriginProfile::DcatJsonLd);
        assert_eq!(checked.origins[0].contracts.len(), 1);
        assert_eq!(
            checked.origins[0].contracts[0].contract_file.as_deref(),
            Some("contracts/civil.openapi.json")
        );

        // Escaping path, absolute path, and missing file are refused.
        for (bad_file, expected_code) in [
            ("../escape.json", "discovery.origins.invalid-contract-file"),
            ("/etc/hosts", "discovery.origins.invalid-contract-file"),
            (
                "contracts/missing.json",
                "discovery.origins.missing-contract-file",
            ),
        ] {
            let root = project(
                &dcat_origins.replace("contracts/civil.openapi.json", bad_file),
                &[],
            );
            let diagnostics = refusal(root.path());
            assert_eq!(codes(&diagnostics), [expected_code], "{bad_file}");
        }

        #[cfg(unix)]
        {
            let outside = temporary();
            let secret = outside.path().join("outside.json");
            fs::write(&secret, b"{}").unwrap();
            let root = project(dcat_origins, &[]);
            fs::create_dir(root.path().join("contracts")).unwrap();
            std::os::unix::fs::symlink(&secret, root.path().join("contracts/civil.openapi.json"))
                .unwrap();
            let diagnostics = refusal(root.path());
            assert_eq!(
                codes(&diagnostics),
                ["discovery.origins.invalid-contract-file"]
            );
        }

        // Empty contracts list and duplicate contract URLs are refused.
        let empty = "\
apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  civil-dcat:
    catalogUrl: https://civil.example/catalog.jsonld
    profile: dcat-jsonld
    contracts: []
";
        assert_eq!(
            codes(&refusal(project(empty, &[]).path())),
            ["discovery.origins.empty-contracts"]
        );

        let dup = "\
apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  civil-dcat:
    catalogUrl: https://civil.example/catalog.jsonld
    profile: dcat-jsonld
    contracts:
      - url: https://civil.example/openapi.json
      - url: https://civil.example/openapi.json
";
        assert_eq!(
            codes(&refusal(project(dup, &[]).path())),
            ["discovery.origins.duplicate-contract-url"]
        );

        // Contracts are refused on Evidence origins.
        let on_evidence = "\
apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  evidence-one:
    catalogUrl: https://evidence.example/catalog.jsonld
    profile: registry-discovery-v1
    contracts:
      - url: https://evidence.example/openapi.json
";
        assert_eq!(
            codes(&refusal(project(on_evidence, &[]).path())),
            ["discovery.origins.contracts-not-allowed"]
        );
    }

    #[test]
    fn dsp_origin_requires_dsp_config_valid_path_and_root_catalog_url() {
        let valid = "\
apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  partner-dsp:
    catalogUrl: https://connector.example
    profile: dsp-2025-1
    dsp:
      path: /protocol/v1
      serviceId: urn:example:dsp:service
";
        let checked = check_project(project(valid, &[]).path(), PRODUCTION).expect("valid dsp");
        assert_eq!(checked.origins[0].profile, OriginProfile::Dsp2025_1);
        assert_eq!(
            checked.origins[0].dsp.as_ref().unwrap().path,
            "/protocol/v1"
        );

        let missing_dsp = "\
apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  partner-dsp:
    catalogUrl: https://connector.example
    profile: dsp-2025-1
";
        assert_eq!(
            codes(&refusal(project(missing_dsp, &[]).path())),
            ["discovery.origins.missing-dsp-config"]
        );

        let with_path = valid.replace(
            "https://connector.example",
            "https://connector.example/protocol",
        );
        check_project(project(&with_path, &[]).path(), PRODUCTION)
            .expect("the connector root may include a path prefix");

        for bad_path in [
            "protocol",
            "/a//b",
            "/a/../b",
            "/%2e%2e/b",
            "/a\\b",
            "/a?x=1",
            "/a#b",
        ] {
            let bad = valid.replace("/protocol/v1", bad_path);
            assert_eq!(
                codes(&refusal(project(&bad, &[]).path())),
                ["discovery.origins.invalid-dsp-path"],
                "{bad_path}"
            );
        }

        let on_dcat = valid.replace("profile: dsp-2025-1", "profile: dcat-jsonld");
        assert_eq!(
            codes(&refusal(project(&on_dcat, &[]).path())),
            ["discovery.origins.dsp-not-allowed"]
        );
    }
}

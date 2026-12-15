// SPDX-License-Identifier: Apache-2.0
//! Registry Manifest's reading of its two authored formats, and the offline
//! checks `registry-manifest validate` and `registry-manifest
//! validate-profiles` run (CFG-CHECK-1).
//!
//! Metadata manifests and profile descriptors carry `apiVersion` and `kind`.
//! Both are read by the shared configuration reader: every
//! finding is a diagnostic with a stable code, a JSON pointer, a line and
//! column where the file has one, a message that never repeats a value from
//! the file, and the action that fixes it.

use std::fs;
use std::io::{self, Read as _};
use std::path::Path;

use clap::{Arg, ArgAction, Command};
use registry_platform_yaml::{
    ApiVersion, Diagnostic, EnvelopeRule, FormatSpec, Report, Severity, Source,
    MAXIMUM_DOCUMENT_BYTES,
};

mod metadata;
mod profile;
#[cfg(feature = "schema")]
pub mod schema;

pub use metadata::{
    check_metadata_file, manifest_digest, metadata_error_diagnostics, read_metadata,
    validation_pointer, MetadataCheck, ReadManifest,
};
pub use profile::{
    check_profiles, CardinalityExpectation, CheckSeverity, CodelistExpectation, ConceptExpectation,
    ConformanceCheck, FixtureExpectation, IdentifierExpectation, InputArtifact, ProfileApiVersion,
    ProfileDescriptor, ProfileFixture, ProfileIdentity, ProfilesCheck, UnsupportedMapping,
};

/// The `apiVersion` of the report `validate --format json` and
/// `validate-profiles --format json` write.
pub const CTL_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/manifest/ctl-report/v1alpha1";
/// The `kind` of that report.
pub const CTL_REPORT_KIND: &str = "ManifestCtlReport";
/// The artifact name a metadata manifest's diagnostics carry.
pub const METADATA_KIND: &str = "ManifestMetadata";
/// The artifact name a profile descriptor's diagnostics carry.
pub const PROFILE_KIND: &str = "ManifestProfile";
/// The `apiVersion` a metadata manifest declares.
pub const METADATA_API_VERSION: &str = "id.registrystack.org/formats/manifest/metadata/v1";
/// The `apiVersion` a profile descriptor declares.
pub const PROFILE_API_VERSION: &str = "id.registrystack.org/formats/manifest/profile/v1";
/// The file name of a profile descriptor inside its profile's directory.
pub const PROFILE_FILE_NAME: &str = "profile.yaml";

const ARTIFACT_FORMATS: [&str; 12] = [
    "catalog",
    "evidence-offerings",
    "evidence-offering",
    "policies",
    "policy",
    "dcat",
    "bregdcat-ap",
    "cpsv-ap",
    "shacl",
    "json-schema",
    "form-json-schema",
    "ogc-records",
];

/// Registry Manifest's canonical public command tree.
///
/// The private executable sets its displayed binary name to `registry-manifest`.
/// The unified launcher and generated catalog retain the public product name
/// `manifest`, so help and metadata do not expose a private entrypoint.
pub fn command() -> Command {
    Command::new("manifest")
        .about("Validate, render, and publish portable registry metadata")
        .version(registry_platform_buildinfo::DISPLAY_VERSION)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("xroad")
                .about("Prepare disabled REST services on an X-Road 8 Connector (experimental)")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(xroad_command("plan", "Preview registration from local DCAT and OpenAPI files offline"))
                .subcommand(xroad_command("diff", "Compare with an HTTPS admin API and print changes and their approval digest"))
                .subcommand(xroad_command("apply", "Recheck the approved diff and add missing disabled configuration without granting access")),
        )
        .subcommand(check_command(
            "validate",
            "Validate one Registry Manifest metadata document",
            Arg::new("metadata")
                .value_name("FILE")
                .help("Registry Manifest metadata document to validate")
                .required(true),
        ))
        .subcommand(check_command(
            "validate-profiles",
            "Validate profile descriptors and their declared fixtures",
            Arg::new("profiles")
                .value_name("DIRECTORY")
                .help("Directory containing Registry Manifest profiles")
                .default_value("profiles"),
        ))
        .subcommand(
            Command::new("validate-dcat")
                .about("Validate one standalone DCAT 3 JSON-LD catalog document offline")
                .arg(
                    Arg::new("catalog")
                        .value_name("FILE")
                        .help("DCAT 3 JSON-LD catalog document to validate")
                        .required(true),
                )
                .arg(
                    Arg::new("document-url")
                        .long("document-url")
                        .value_name("URL")
                        .help("Document URL used as the base IRI when expanding the DCAT catalog")
                        .required(true),
                )
                .arg(report_format()),
        )
        .subcommand(
            Command::new("select-openapi")
                .about("Project selected public operations into a self-contained OpenAPI JSON document")
                .long_about(
                    "Project selected public operations from a local OpenAPI 3.0 or 3.1 JSON \
                     document into a self-contained public OpenAPI JSON document on standard \
                     output; report --format does not apply.",
                )
                .arg(
                    Arg::new("openapi")
                        .value_name("FILE")
                        .help("Local OpenAPI 3.0 or 3.1 JSON document to project")
                        .required(true),
                )
                .arg(
                    Arg::new("operation")
                        .long("operation")
                        .value_name("OPERATION_ID")
                        .action(ArgAction::Append)
                        .help("Public operationId to include in the projected OpenAPI document. Repeat for each selected operation")
                        .required(true),
                )
                .arg(
                    Arg::new("server")
                        .long("server")
                        .value_name("URL")
                        .help("Override the projected OpenAPI servers list with one public endpoint URL"),
                ),
        )
        .subcommand(
            Command::new("render")
                .about("Render one artifact from a Registry Manifest document")
                .long_about(
                    "Render one artifact from a Registry Manifest document. The exact artifact \
                     JSON bytes are written to standard output; report --format does not apply.",
                )
                .arg(
                    Arg::new("metadata")
                        .value_name("FILE")
                        .help("Registry Manifest metadata document to render")
                        .required(true),
                )
                .arg(
                    Arg::new("artifact-format")
                        .long("artifact-format")
                        .value_name("ARTIFACT")
                        .help("Artifact to render to standard output")
                        .value_parser(ARTIFACT_FORMATS)
                        .required(true),
                )
                .arg(
                    Arg::new("profile")
                        .long("profile")
                        .value_name("ID")
                        .help("Declared DCAT application profile to render"),
                )
                .arg(
                    Arg::new("dataset")
                        .long("dataset")
                        .value_name("ID")
                        .help("Dataset whose policy or entity schema to render"),
                )
                .arg(
                    Arg::new("entity")
                        .long("entity")
                        .value_name("NAME")
                        .help("Entity whose JSON Schema to render"),
                )
                .arg(
                    Arg::new("form")
                        .long("form")
                        .value_name("ID")
                        .help("Form whose JSON Schema to render"),
                )
                .arg(
                    Arg::new("offering")
                        .long("offering")
                        .value_name("ID")
                        .help("Evidence offering document to render"),
                ),
        )
        .subcommand(
            Command::new("publish")
                .about("Publish a static Registry Manifest metadata bundle")
                .long_about(
                    "Publish a static Registry Manifest metadata bundle beneath --output. The \
                     command emits a separate human or JSON report and never writes artifact \
                     bytes to standard output.",
                )
                .arg(
                    Arg::new("metadata")
                        .value_name("FILE")
                        .help("Registry Manifest metadata document to publish")
                        .required(true),
                )
                .arg(
                    Arg::new("output")
                        .long("output")
                        .value_name("DIRECTORY")
                        .help("Directory that receives the metadata bundle")
                        .default_value("public/metadata"),
                )
                .arg(
                    Arg::new("site-root")
                        .long("site-root")
                        .value_name("DIRECTORY")
                        .help("Separate site root that receives .well-known discovery files"),
                )
                .arg(report_format()),
        )
}

fn xroad_command(name: &'static str, about: &'static str) -> Command {
    let option = |key: &'static str, value: &'static str, help: &'static str| {
        Arg::new(key)
            .long(key)
            .value_name(value)
            .help(help)
            .required(true)
    };
    let mut command = Command::new(name)
        .about(about)
        .arg(
            Arg::new("catalog")
                .value_name("FILE")
                .required(true)
                .help("Local DCAT 3 JSON-LD catalog"),
        )
        .arg(option(
            "document-url",
            "URL",
            "Published HTTPS catalog URL for resolving relative IRIs",
        ))
        .arg(option(
            "service-id",
            "IRI",
            "Exact dcat:DataService IRI in the catalog",
        ))
        .arg(option(
            "openapi",
            "FILE",
            "Local OpenAPI JSON from the selected endpoint description",
        ))
        .arg(
            option(
                "operation",
                "OPERATION_ID",
                "Named literal operation to register. Repeat for each operation",
            )
            .action(ArgAction::Append),
        )
        .arg(option(
            "subsystem",
            "ID",
            "Existing X-Road instance:memberClass:memberCode:subsystem",
        ))
        .arg(option(
            "service-code",
            "CODE",
            "Unversioned REST service code on that subsystem",
        ));
    if name != "plan" {
        command = command
            .arg(option(
                "admin-url",
                "ORIGIN",
                "Trusted Connector administration HTTPS origin, including port, without /api/v1",
            ))
            .arg(option(
                "api-key-file",
                "FILE",
                "Local file containing only the X-Road admin API key",
            ))
            .arg(
                option(
                    "ca-file",
                    "FILE",
                    "Trust only this PEM CA bundle for the admin connection",
                )
                .required(false),
            );
    }
    if name == "apply" {
        command = command.arg(option(
            "approve",
            "DIGEST",
            "Exact approvalDigest from the reviewed live diff",
        ));
    }
    command
}

fn check_command(name: &'static str, about: &'static str, path: Arg) -> Command {
    Command::new(name)
        .about(about)
        .arg(path)
        .arg(report_format())
        .arg(
            Arg::new("deny-warnings")
                .long("deny-warnings")
                .help("Treat warnings as a domain refusal. Development posture listings do not count.")
                .action(ArgAction::SetTrue),
        )
}

fn report_format() -> Arg {
    Arg::new("format")
        .long("format")
        .value_name("FORMAT")
        .help("Report format")
        .value_parser(["human", "json"])
        .default_value("human")
}

/// A metadata manifest, as the shared reader reads it.
pub const METADATA_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: METADATA_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(METADATA_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// A profile descriptor, as the shared reader reads it.
pub const PROFILE_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: PROFILE_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(PROFILE_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// What one check found, before it becomes a [`Report`].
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

    fn into_report(self) -> (Report, bool) {
        let mut report = Report::new(self.diagnostics);
        report.set_files_checked(self.files);
        (report, self.unavailable)
    }

    /// A file or directory that could not be read at all: the check cannot
    /// finish, and exits 3.
    fn unreadable(&mut self, code: &str, file: &Path, message: &str, action: &str) {
        self.unavailable = true;
        self.push(about(Severity::Error, code, file, message, action));
    }
}

/// A diagnostic about a file or directory as a whole, with no line.
fn about(severity: Severity, code: &str, file: &Path, message: &str, action: &str) -> Diagnostic {
    let mut diagnostic = match severity {
        Severity::Error => Diagnostic::error(code, "", message, action),
        Severity::Warning => Diagnostic::warning(code, "", message, action),
    };
    diagnostic.source = Some(Source {
        file: file.display().to_string(),
        line: None,
        column: None,
    });
    diagnostic
}

enum Contents {
    Bytes(Vec<u8>),
    Missing,
    Unreadable,
}

/// The file's bytes, up to one byte past the reader's size cap so the
/// reader refuses an oversized file itself. A link is followed; a path
/// that is not a regular file once followed is unreadable.
fn contents(path: &Path) -> Contents {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Contents::Missing,
        Err(_) => return Contents::Unreadable,
    };
    if !metadata.is_file() {
        return Contents::Unreadable;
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

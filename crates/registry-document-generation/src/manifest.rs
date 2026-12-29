//! The bundle manifest: the closed, versioned contract that turns a
//! directory of Typst files, fonts, labels, schemas, and packages into
//! governed content.

use std::fmt;
use std::path::PathBuf;

use registry_platform_yaml::{
    local_id_collision_diagnostics, ApiVersion, AuthoredId, BoundedU32, Diagnostic, Document,
    EnvelopeRule, Expect, FormatSpec, Identified, LocalId, ProjectIdentity, Reader, RemovedKey,
    Report, RetiredApiVersion, Severity, UniqueIdList, UniqueList,
};
use serde::{Deserialize, Serialize};

use crate::problem::{DocumentGenerationProblem, ProblemKind};

pub const MANIFEST_API_VERSION: &str =
    "id.registrystack.org/formats/document-generation/project/v1alpha1";
/// The `apiVersion` bundles wrote before the format moved to
/// id.registrystack.org.
pub const RETIRED_MANIFEST_API_VERSION: &str = "render.registrystack.org/v1alpha1";
pub const MANIFEST_KIND: &str = "DocumentGenerationProject";
pub const MANIFEST_FILE: &str = "document-generation.yaml";
pub(crate) const PREVIOUS_MANIFEST_FILE: &str = "render.yaml";
const PREVIOUS_API_VERSION: &str = "id.registrystack.org/formats/render/project/v1alpha1";
pub(crate) const MIGRATE_PROJECT: &str =
    "Keep a copy of the original source. Use only document-generation.yaml with kind DocumentGenerationProject and \
     apiVersion id.registrystack.org/formats/document-generation/project/v1alpha1. Update the \
     label envelopes to DocumentGenerationLabels with apiVersion id.registrystack.org/formats/document-generation/labels/v1alpha1.";

/// The bundle manifest as the shared reader accepts it.
const MANIFEST_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: MANIFEST_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(MANIFEST_API_VERSION)],
        retired_api_versions: &[
            RetiredApiVersion {
                api_version: PREVIOUS_API_VERSION,
                replacement: MIGRATE_PROJECT,
            },
            RetiredApiVersion {
                api_version: RETIRED_MANIFEST_API_VERSION,
                replacement: "Use kind DocumentGenerationProject and apiVersion \
                              id.registrystack.org/formats/document-generation/project/v1alpha1, \
                              rename each document's entry to entryFile and schema to schemaFile, \
                              and give each label file the DocumentGenerationLabels envelope.",
            },
        ],
    },
    removed_keys: &[RemovedKey {
        pointer: "/hashes",
        replacement: "Remove hashes, and build a deployment package with \
                          `registry-document-generation package --bundle <source> --output <directory>`.",
    }],
};

/// A predecessor envelope is selected only for an already verified package.
/// Its manifest and every label table must come from the same generation.
const PREVIOUS_MANIFEST_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "RenderProject",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(PREVIOUS_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: MANIFEST_FORMAT.removed_keys,
};

/// Select the filename and both envelopes together. Only verified packages
/// may select the predecessor format.
pub(crate) struct BundleFormat {
    pub(crate) file: &'static str,
    pub(crate) project: &'static FormatSpec<'static>,
    pub(crate) labels: &'static FormatSpec<'static>,
}

pub(crate) const CURRENT: BundleFormat = BundleFormat {
    file: MANIFEST_FILE,
    project: &MANIFEST_FORMAT,
    labels: &crate::labels::LABELS_FORMAT,
};

pub(crate) const PREVIOUS: BundleFormat = BundleFormat {
    file: PREVIOUS_MANIFEST_FILE,
    project: &PREVIOUS_MANIFEST_FORMAT,
    labels: &crate::labels::PREVIOUS_LABELS_FORMAT,
};

/// The PDF standard a document is rendered under. Mirrors the Typst CLI's
/// spellings exactly so bundles and CLI examples agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PdfStandardSpec {
    #[serde(rename = "1.4")]
    V1_4,
    #[serde(rename = "1.5")]
    V1_5,
    #[serde(rename = "1.6")]
    V1_6,
    #[serde(rename = "1.7")]
    V1_7,
    #[serde(rename = "2.0")]
    V2_0,
    #[serde(rename = "a-1b")]
    A1b,
    #[serde(rename = "a-1a")]
    A1a,
    #[serde(rename = "a-2b")]
    A2b,
    #[serde(rename = "a-2u")]
    A2u,
    #[serde(rename = "a-2a")]
    A2a,
    #[serde(rename = "a-3b")]
    A3b,
    #[serde(rename = "a-3u")]
    A3u,
    #[serde(rename = "a-3a")]
    A3a,
    #[serde(rename = "a-4")]
    A4,
    #[serde(rename = "a-4f")]
    A4f,
    #[serde(rename = "a-4e")]
    A4e,
    #[serde(rename = "ua-1")]
    Ua1,
}

impl PdfStandardSpec {
    /// Map to the rendering crate's standard enum. The mapping is total and
    /// reviewed by the golden tests: a spec here must render identically on
    /// every platform.
    pub fn to_typst(self) -> typst_pdf::PdfStandard {
        use typst_pdf::PdfStandard as T;
        match self {
            Self::V1_4 => T::V_1_4,
            Self::V1_5 => T::V_1_5,
            Self::V1_6 => T::V_1_6,
            Self::V1_7 => T::V_1_7,
            Self::V2_0 => T::V_2_0,
            Self::A1b => T::A_1b,
            Self::A1a => T::A_1a,
            Self::A2b => T::A_2b,
            Self::A2u => T::A_2u,
            Self::A2a => T::A_2a,
            Self::A3b => T::A_3b,
            Self::A3u => T::A_3u,
            Self::A3a => T::A_3a,
            Self::A4 => T::A_4,
            Self::A4f => T::A_4f,
            Self::A4e => T::A_4e,
            Self::Ua1 => T::Ua_1,
        }
    }
}

impl fmt::Display for PdfStandardSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned));
        match s {
            Some(s) => f.write_str(&s),
            None => f.write_str("?"),
        }
    }
}

/// `document-generation.yaml`: the document types a bundle declares.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ManifestFile {
    pub(crate) api_version: String,
    pub(crate) kind: String,
    /// The authored project identity.
    pub(crate) project: ProjectIdentity,
    /// The document types, each with an id unique in the bundle.
    #[serde(default)]
    pub(crate) document_types: UniqueIdList<DocumentFile>,
}

/// One document type as `document-generation.yaml` writes it.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct DocumentFile {
    /// Stable document identifier used in requests and routes.
    pub(crate) id: LocalId,
    /// The document's own version; printed on paper by templates that wish to.
    pub(crate) version: BoundedU32<1, { u32::MAX }>,
    /// Entry point relative to the bundle root: a `.typ` file inside the
    /// bundle.
    pub(crate) entry_file: String,
    /// JSON Schema (draft 2020-12) for the request data, relative to the
    /// bundle root: a `.json` file inside the bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub(crate) schema_file: Option<String>,
    /// Label tables the template receives, by locale: each names
    /// `labels/<locale>.yaml`.
    #[serde(default)]
    pub(crate) labels: UniqueList<LocalId>,
    /// PDF standard for this document; plain PDF when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "PdfStandardSpec"))]
    pub(crate) pdf_standard: Option<PdfStandardSpec>,
    /// The seal this document type is issued under: a local identifier that
    /// the serving runtime's `signing.seals` binds to key material. Omit it
    /// and the document type cannot be sealed. The bundle never holds a key,
    /// a certificate, or a client list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub(crate) seal: Option<LocalId>,
}

impl Identified for DocumentFile {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

/// One document type in a bundle.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentSpec {
    /// Stable document identifier used in requests and routes.
    pub id: String,
    /// The document's own version; printed on paper by templates that wish to.
    pub version: u32,
    /// Entry point relative to the bundle root (a `.typ` file), as
    /// `entryFile` writes it.
    #[serde(rename = "entryFile")]
    pub entry: PathBuf,
    /// JSON Schema (draft 2020-12) for the request data, relative to root,
    /// as `schemaFile` writes it.
    #[serde(rename = "schemaFile", skip_serializing_if = "Option::is_none")]
    pub schema: Option<PathBuf>,
    /// Label tables (in `labels/`) the template receives, by locale.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// PDF standard for this document; `None` means plain PDF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf_standard: Option<PdfStandardSpec>,
    /// The local identifier of the seal this document type is issued under,
    /// as `seal` writes it; `None` means the document type cannot be sealed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
}

impl DocumentSpec {
    /// The locale names implied by the declared label tables.
    pub fn locales(&self) -> &[String] {
        &self.labels
    }
}

/// The full bundle manifest.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub api_version: String,
    pub kind: String,
    /// The authored project identity.
    pub project: ProjectIdentity,
    pub document_types: Vec<DocumentSpec>,
}

/// A manifest the reader accepted, with the document its findings are
/// placed in.
#[derive(Debug, Clone)]
pub(crate) struct ReadManifest {
    pub(crate) manifest: Manifest,
    pub(crate) document: Document,
}

/// Read `document-generation.yaml` through the shared reader, refusing every `${...}`
/// expression (CFG-SEC-2), and check each document's file paths. `file` is
/// the name every diagnostic carries.
pub(crate) fn read_manifest(file: &str, bytes: &[u8]) -> Result<ReadManifest, Report> {
    read_manifest_as(file, bytes, &MANIFEST_FORMAT)
}

pub(crate) fn read_manifest_as(
    file: &str,
    bytes: &[u8],
    format: &FormatSpec<'static>,
) -> Result<ReadManifest, Report> {
    let mut hook = registry_platform_config::AuthoredExpressions;
    let decoded = Reader::new(file)
        .with_hook(&mut hook)
        .decode::<ManifestFile>(bytes, &Expect::one(format))?;
    let document = decoded.document;
    let document_ids = decoded
        .value
        .document_types
        .iter()
        .enumerate()
        .map(|(index, spec)| {
            (
                spec.id.as_str().to_owned(),
                format!("/documentTypes/{index}/id"),
            )
        })
        .collect::<Vec<_>>();
    let authored_document_ids = document_ids
        .iter()
        .map(|(id, pointer)| AuthoredId::at_value(id, pointer))
        .collect::<Vec<_>>();
    let mut findings = local_id_collision_diagnostics(
        &document,
        "document-generation.bundle.document-id-collision",
        &authored_document_ids,
    );
    for (index, spec) in decoded.value.document_types.iter().enumerate() {
        if !is_bundle_path(&spec.entry_file, ".typ") {
            findings.push(error_at(
                &document,
                "document-generation.bundle.invalid-entry-file",
                &format!("/documentTypes/{index}/entryFile"),
                "the entry file must be a relative .typ path inside the bundle",
                "Name a .typ file under the bundle directory, without `..` or a leading `/`.",
            ));
        }
        if let Some(schema) = &spec.schema_file {
            // The schema gets the same containment rule as the entry: a
            // schema outside the bundle would sit outside package governance.
            if !is_bundle_path(schema, ".json") {
                findings.push(error_at(
                    &document,
                    "document-generation.bundle.invalid-schema-file",
                    &format!("/documentTypes/{index}/schemaFile"),
                    "the schema file must be a relative .json path inside the bundle",
                    "Name a .json file under the bundle directory, without `..` or a leading `/`.",
                ));
            }
        }
    }
    let findings = document.report_with(findings);
    if findings.has_errors() {
        return Err(findings);
    }
    let file = decoded.value;
    let manifest = Manifest {
        api_version: file.api_version,
        kind: file.kind,
        project: file.project,
        document_types: file
            .document_types
            .into_vec()
            .into_iter()
            .map(|spec| DocumentSpec {
                id: spec.id.into_string(),
                version: spec.version.get(),
                entry: PathBuf::from(spec.entry_file),
                schema: spec.schema_file.map(PathBuf::from),
                labels: spec
                    .labels
                    .into_vec()
                    .into_iter()
                    .map(LocalId::into_string)
                    .collect(),
                pdf_standard: spec.pdf_standard,
                seal: spec.seal.map(LocalId::into_string),
            })
            .collect(),
    };
    Ok(ReadManifest { manifest, document })
}

/// An error placed at the value of the member at `pointer`.
pub(crate) fn error_at(
    document: &Document,
    code: &str,
    pointer: &str,
    message: &str,
    action: &str,
) -> Diagnostic {
    document.diagnostic_at_value(Severity::Error, code, pointer, message, action)
}

/// A relative path with the given suffix that stays inside the bundle.
fn is_bundle_path(path: &str, suffix: &str) -> bool {
    !path.is_empty() && path.ends_with(suffix) && !path.contains("..") && !path.starts_with('/')
}

/// The problem Document Generation reports when the shared reader refused `file`: one
/// sentence of its own, then the reader's diagnostics unchanged.
pub(crate) fn refused(kind: ProblemKind, file: &str, report: Report) -> DocumentGenerationProblem {
    DocumentGenerationProblem::new(kind, format!("{file} was refused"))
        .with_diagnostics(report.into_diagnostics())
}

impl Manifest {
    pub(crate) fn format(&self) -> BundleFormat {
        if self.kind == PREVIOUS.project.kind {
            PREVIOUS
        } else {
            CURRENT
        }
    }

    /// Read manifest bytes through the shared reader and check them; the
    /// diagnostics name the file `document-generation.yaml`.
    pub fn parse(bytes: &[u8]) -> Result<Self, DocumentGenerationProblem> {
        read_manifest(MANIFEST_FILE, bytes)
            .map(|read| read.manifest)
            .map_err(|report| refused(ProblemKind::ManifestInvalid, MANIFEST_FILE, report))
    }

    pub fn document(&self, id: &str) -> Result<&DocumentSpec, DocumentGenerationProblem> {
        self.document_types
            .iter()
            .find(|d| d.id == id)
            .ok_or_else(|| {
                DocumentGenerationProblem::new(
                    ProblemKind::UnknownDocument,
                    format!("bundle has no document type {id:?}"),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str =
        "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\n";

    fn refused_codes(text: &str) -> Vec<(String, String)> {
        let problem = Manifest::parse(text.as_bytes()).expect_err("refused");
        assert_eq!(problem.kind, ProblemKind::ManifestInvalid);
        problem
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect()
    }

    #[test]
    fn rejects_unknown_fields_and_wrong_kind() {
        let bad = "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: Other\nproject:\n  id: document-generation\n  version: '1'\n";
        assert!(Manifest::parse(bad.as_bytes()).is_err());
        let unknown =
            format!("{HEAD}project:\n  id: document-generation\n  version: '1'\nextra: 1\n");
        assert_eq!(
            refused_codes(&unknown),
            [("config.unknown-key".to_owned(), "/extra".to_owned())]
        );
    }

    #[test]
    fn cfg_qty_4_versions_count_from_one() {
        let bundle = format!(
            "{HEAD}project:\n  id: document-generation\n  version: '0'\ndocumentTypes:\n  - id: d\n    version: 1\n    entryFile: templates/d.typ\n"
        );
        assert_eq!(
            Manifest::parse(bundle.as_bytes()).unwrap().project.version,
            "0"
        );
        let document = format!(
            "{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: d\n    version: 0\n    entryFile: templates/d.typ\n"
        );
        assert_eq!(
            refused_codes(&document),
            [(
                "config.out-of-range".to_owned(),
                "/documentTypes/0/version".to_owned()
            )]
        );
    }

    #[test]
    fn cfg_diag_5_two_unknown_keys_are_both_reported() {
        let text = format!(
            "{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: d\n    version: 1\n    entryFile: templates/d.typ\n    colour: red\n    size: 2\n"
        );
        assert_eq!(
            refused_codes(&text),
            [
                (
                    "config.unknown-key".to_owned(),
                    "/documentTypes/0/colour".to_owned()
                ),
                (
                    "config.unknown-key".to_owned(),
                    "/documentTypes/0/size".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn schema_path_is_validated_like_the_entry() {
        // A schema outside the bundle sits outside the package; the entry rule
        // (no `..`, no absolute, correct suffix) applies to it too.
        let doc = |schema: &str| {
            format!("{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: d\n    version: 1\n    entryFile: templates/d.typ\n    schemaFile: {schema}\n")
        };
        assert!(Manifest::parse(doc("schemas/d.schema.json").as_bytes()).is_ok());
        for bad in [
            "../outside.schema.json",
            "/etc/evil.schema.json",
            "schemas/d.yaml",
        ] {
            assert_eq!(
                refused_codes(&doc(bad)),
                [(
                    "document-generation.bundle.invalid-schema-file".to_owned(),
                    "/documentTypes/0/schemaFile".to_owned()
                )]
            );
        }
    }

    #[test]
    fn every_path_finding_is_reported_at_its_value() {
        let text = format!(
            "{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: a\n    version: 1\n    entryFile: ../a.typ\n  - id: b\n    version: 1\n    entryFile: templates/b.txt\n    schemaFile: /b.json\n"
        );
        let problem = Manifest::parse(text.as_bytes()).expect_err("refused");
        let found: Vec<_> = problem
            .diagnostics
            .iter()
            .map(|diagnostic| {
                let source = diagnostic.source.as_ref().unwrap();
                (
                    diagnostic.code.as_str(),
                    source.file.as_str(),
                    source.line,
                    source.column,
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                (
                    "document-generation.bundle.invalid-entry-file",
                    MANIFEST_FILE,
                    Some(9),
                    Some(16)
                ),
                (
                    "document-generation.bundle.invalid-entry-file",
                    MANIFEST_FILE,
                    Some(12),
                    Some(16)
                ),
                (
                    "document-generation.bundle.invalid-schema-file",
                    MANIFEST_FILE,
                    Some(13),
                    Some(17)
                ),
            ]
        );
        assert_eq!(
            problem.diagnostics[0].artifact.as_deref(),
            Some(MANIFEST_KIND)
        );
    }

    #[test]
    fn parses_minimal_manifest() {
        let good = format!("{HEAD}project:\n  id: document-generation\n  version: '3'\ndocumentTypes:\n  - id: receipt\n    version: 3\n    entryFile: templates/receipt.typ\n    labels: [ar, fr]\n");
        let m = Manifest::parse(good.as_bytes()).expect("parses");
        assert_eq!(m.document_types.len(), 1);
        assert_eq!(m.document_types[0].labels, vec!["ar", "fr"]);
        assert_eq!(
            m.document_types[0].pdf_standard.map(|s| s.to_string()),
            None
        );
    }

    #[test]
    fn a_document_type_may_name_the_seal_it_is_issued_under() {
        let with_seal = format!("{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: licence\n    version: 1\n    entryFile: templates/licence.typ\n    seal: ministry\n  - id: receipt\n    version: 1\n    entryFile: templates/receipt.typ\n");
        let m = Manifest::parse(with_seal.as_bytes()).expect("parses");
        assert_eq!(m.document_types[0].seal.as_deref(), Some("ministry"));
        assert_eq!(
            m.document_types[1].seal, None,
            "absent means it cannot be sealed"
        );
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["documentTypes"][0]["seal"], "ministry");
        assert!(json["documentTypes"][1].get("seal").is_none());
    }

    #[test]
    fn a_seal_id_follows_the_local_identifier_rules() {
        for bad in [
            "Ministry",
            "9seal",
            "has space",
            "a.b",
            "\"\"",
            "true",
            "null",
        ] {
            let text = format!("{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: licence\n    version: 1\n    entryFile: templates/licence.typ\n    seal: {bad}\n");
            let codes = refused_codes(&text);
            assert!(
                codes
                    .iter()
                    .any(|(_, path)| path == "/documentTypes/0/seal"),
                "{bad}: {codes:?}"
            );
        }
    }

    #[test]
    fn duplicate_document_ids_and_labels_are_refused_at_the_repeat() {
        let labels = format!(
            "{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: d\n    version: 1\n    entryFile: templates/d.typ\n    labels: [en, en]\n"
        );
        assert_eq!(
            refused_codes(&labels),
            [(
                "config.duplicate-item".to_owned(),
                "/documentTypes/0/labels/1".to_owned()
            )]
        );
        let ids = format!(
            "{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: d\n    version: 1\n    entryFile: templates/d.typ\n  - id: d\n    version: 1\n    entryFile: templates/d.typ\n"
        );
        assert_eq!(
            refused_codes(&ids),
            [(
                "config.duplicate-id".to_owned(),
                "/documentTypes/1/id".to_owned()
            )]
        );
    }

    #[test]
    fn cfg_id_8_separator_colliding_document_ids_point_to_both_values() {
        let text = format!(
            "{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: receipt-copy\n    version: 1\n    entryFile: templates/receipt.typ\n  - id: receipt_copy\n    version: 1\n    entryFile: templates/copy.typ\n"
        );
        let problem = Manifest::parse(text.as_bytes()).expect_err("refused");
        let diagnostic = &problem.diagnostics[0];
        let source = diagnostic.source.as_ref().expect("primary source position");
        assert_eq!(
            diagnostic.code,
            "document-generation.bundle.document-id-collision"
        );
        assert_eq!(diagnostic.path, "/documentTypes/1/id");
        assert_eq!(source.file, MANIFEST_FILE);
        assert_eq!((source.line, source.column), (Some(10), Some(9)));
        assert_eq!(diagnostic.related.len(), 1);
        assert_eq!(diagnostic.related[0].path, "/documentTypes/0/id");
        assert_eq!(diagnostic.related[0].file, MANIFEST_FILE);
        assert_eq!(
            (diagnostic.related[0].line, diagnostic.related[0].column),
            (Some(7), Some(9))
        );
    }

    #[test]
    fn manifest_semantic_reports_are_bounded_per_file() {
        let mut text =
            format!("{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n");
        for index in 0..101 {
            text.push_str(&format!(
                "  - id: document-{index}\n    version: 1\n    entryFile: ../outside.typ\n"
            ));
        }
        let report = read_manifest(MANIFEST_FILE, text.as_bytes()).unwrap_err();
        assert_eq!(report.files_checked(), Some(1));
        assert_eq!(report.diagnostics().len(), 101);
        assert_eq!(report.diagnostics()[0].path, "/documentTypes/0/entryFile");
        let marker = report.diagnostics().last().unwrap();
        assert_eq!(marker.code, "config.too-many-problems");
        assert_eq!(marker.severity, Severity::Error);
        assert_eq!(marker.message, "1 more problem in this file is not shown");
    }

    #[test]
    fn retired_manifest_keys_name_their_replacement() {
        let manifest = format!("{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: d\n    version: 1\n    entry: templates/d.typ\n    schema: schemas/d.json\nhashes:\n  templates/a.typ: aaaa\n");
        let problem = Manifest::parse(manifest.as_bytes()).expect_err("retired keys");
        let found: Vec<_> = problem
            .diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.code.as_str(),
                    diagnostic.path.as_str(),
                    diagnostic.suggested_action.as_str(),
                )
            })
            .collect();
        // The document also lacks the entryFile its entry was renamed to.
        assert_eq!(
            found,
            [
                ("config.missing-key", "/documentTypes/0", "Add `entryFile`."),
                (
                    "config.unknown-key",
                    "/documentTypes/0/entry",
                    "Remove `entry`; the accepted keys are `id`, `version`, `entryFile`, `schemaFile`, `labels`, `pdfStandard`, `seal`."
                ),
                (
                    "config.unknown-key",
                    "/documentTypes/0/schema",
                    "Remove `schema`; the accepted keys are listed at line 9."
                ),
                (
                    "config.removed-key",
                    "/hashes",
                    "Remove hashes, and build a deployment package with `registry-document-generation package --bundle <source> --output <directory>`."
                ),
            ]
        );
    }

    #[test]
    fn cfg_change_2_the_retired_api_version_names_the_new_one() {
        let manifest =
            "apiVersion: render.registrystack.org/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\n";
        let problem = Manifest::parse(manifest.as_bytes()).expect_err("retired");
        assert_eq!(problem.diagnostics[0].code, "config.retired-api-version");
        assert!(problem.diagnostics[0]
            .suggested_action
            .contains(MANIFEST_API_VERSION));
    }

    #[test]
    fn pdf_standard_roundtrip_kebab() {
        let good = format!("{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: cert\n    version: 1\n    entryFile: templates/cert.typ\n    pdfStandard: a-4\n");
        let m = Manifest::parse(good.as_bytes()).expect("parses");
        assert_eq!(m.document_types[0].pdf_standard, Some(PdfStandardSpec::A4));
        assert_eq!(PdfStandardSpec::A4.to_typst(), typst_pdf::PdfStandard::A_4);
        assert_eq!(
            PdfStandardSpec::V1_7.to_typst(),
            typst_pdf::PdfStandard::V_1_7
        );
    }

    #[test]
    fn cfg_sec_2_an_authored_manifest_carrying_an_environment_expression_is_refused() {
        let manifest = format!("{HEAD}project:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: receipt\n    version: 1\n    entryFile: templates/${{DOCUMENT}}.typ\n");
        assert_eq!(
            refused_codes(&manifest),
            [(
                "config.substitution-not-allowed".to_owned(),
                "/documentTypes/0/entryFile".to_owned()
            )]
        );
    }
}

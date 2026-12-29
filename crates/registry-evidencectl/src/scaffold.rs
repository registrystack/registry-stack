//! Minimal Evidence project authoring from OpenAPI, a local starter, or a SQLite extract.
//!
//! `init` creates the editable standalone example by default. Explicit sources
//! retain an API description for later authoring or create a synthetic starter.
//! These examples carry no deployment policy or production extract.

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{bail, Context as _, Result};
use clap::{ArgGroup, Args, ValueEnum};

use registry_platform_config::starter::{StarterProduct, AGENT_RULES_FILE};

use crate::{authored, keygen, suggest, tooling_editor, OutputFormat};
use serde_json::json;

const RETAINED_OPENAPI_FILE: &str = "source.openapi.yaml";
const MAX_STARTER_FILES: usize = 512;
const MAX_STARTER_BYTES: usize = 16 * 1024 * 1024;
const MAX_STARTER_FILE_BYTES: u64 = 1024 * 1024;
const STARTER_TOP_LEVEL_FILES: &[&str] = &[
    "README.md",
    "evidence.yaml",
    "local-target.yaml",
    "dev-authority.yaml",
];
const STARTER_DIRECTORIES: &[&str] = &[
    "adapter-packs",
    "functions",
    "fixtures",
    "mocks",
    "codelists",
    "queries",
];

#[derive(Clone, Debug, ValueEnum)]
pub enum AuthoringProfile {
    /// Development-only authoring with no deployment assurance claim.
    Local,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum AuthoringTransport {
    /// Author a fixed statement over a published SQLite extract.
    SqliteExtract,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("authoring_source")
        .requires("profile")
        .multiple(false)
        .args(["openapi", "transport", "template_dir"])
))]
pub struct NewArgs {
    /// New directory to create for the editable authoring project.
    pub directory: PathBuf,

    /// OpenAPI 3.0 or 3.1 document: a local path or an HTTPS URL.
    #[arg(long)]
    pub openapi: Option<String>,

    /// Source transport to author without an API description.
    #[arg(long, value_enum, conflicts_with = "openapi")]
    pub transport: Option<AuthoringTransport>,

    /// Reviewed local template directory to copy without requiring an API description.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["openapi", "transport"])]
    pub template_dir: Option<PathBuf>,

    /// Pass --profile local with --openapi, --transport or --template-dir.
    #[arg(long, value_enum, requires = "authoring_source")]
    pub profile: Option<AuthoringProfile>,
}

pub(crate) fn run_with_format(
    args: NewArgs,
    command: &'static str,
    format: OutputFormat,
) -> anyhow::Result<ExitCode> {
    create(args, Some(command), format)
}

/// Create the project; `report` names the command whose report is written,
/// and is `None` when another command creates the project on its behalf.
fn create(
    args: NewArgs,
    report: Option<&'static str>,
    format: OutputFormat,
) -> anyhow::Result<ExitCode> {
    let source = match (
        args.openapi.as_deref(),
        args.transport,
        args.template_dir.as_deref(),
    ) {
        (Some(openapi), None, None) => Some(AuthoringSource::OpenApi(openapi)),
        (None, Some(AuthoringTransport::SqliteExtract), None) => {
            Some(AuthoringSource::SqliteExtract)
        }
        (None, None, Some(starter)) => Some(AuthoringSource::Starter(starter)),
        (None, None, None) => None,
        _ => bail!("--openapi, --transport, and --template-dir cannot be used together"),
    };
    if source.is_none() && args.profile.is_some() {
        bail!("--profile requires --openapi, --transport or --template-dir");
    }
    if let (Some(source), None) = (source, &args.profile) {
        bail!(
            "{} authoring requires the explicit development profile `--profile local`",
            source.label()
        );
    }

    validate_new_destination(&args.directory)?;
    let parent = destination_parent(&args.directory)?;
    let (retained_openapi, mut starter_files) = match source {
        Some(AuthoringSource::OpenApi(openapi)) => {
            let source = suggest::fetch::spec_source(openapi)?;
            let (_, document) = suggest::load::open_retained(&source)?;
            (Some(document), Vec::new())
        }
        Some(AuthoringSource::SqliteExtract) => (None, Vec::new()),
        None => (None, standalone_files()),
        Some(AuthoringSource::Starter(starter)) => (None, collect_starter_files(starter)?),
    };
    if let (Some("init"), Some(AuthoringSource::Starter(starter))) = (report, &source) {
        let starter = plain_directory(starter, "starter directory")?;
        let mut bytes = starter_files.iter().map(|file| file.contents.len()).sum();
        for name in ["projections", "schemas"] {
            let relative = Path::new(name);
            match fs::symlink_metadata(starter.join(relative)) {
                Ok(metadata) if metadata.is_dir() => {
                    collect_starter_directory(
                        &starter,
                        relative,
                        0,
                        &mut starter_files,
                        &mut bytes,
                    )?;
                }
                Ok(_) => bail!("starter assets must be ordinary directories"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        match fs::symlink_metadata(starter.join("dev.yaml")) {
            Ok(_) => {
                push_starter_file(
                    &starter,
                    Path::new("dev.yaml"),
                    &mut starter_files,
                    &mut bytes,
                )?;
                let journey = starter_journey_path(
                    &starter,
                    &starter_files.last().expect("plan was just added").contents,
                )?;
                if !starter_files.iter().any(|file| file.relative == journey) {
                    append_starter_file(&starter, &journey, &mut starter_files, &mut bytes)?;
                }
                push_starter_file(
                    &starter,
                    Path::new("service.yaml"),
                    &mut starter_files,
                    &mut bytes,
                )?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let supplied_normalized_starter = validate_normalized_starter(&starter_files)?;
    // A starter that ships no source (its README asks for one to be imported
    // or authored first) cannot yet prove itself with `fixtures run`, so the
    // printed next step must defer to the starter's own README instead.
    let starter_ships_a_source = true;

    let staging = tempfile::Builder::new()
        .prefix(".evidencectl-new-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .with_context(|| format!("staging the project in {}", parent.display()))?;
    let staged_root = staging.path();

    if let Some(source) = source {
        write_new_file(
            &staged_root.join(".gitignore"),
            b".generated/secrets/\n.evidence/\n",
            0o644,
        )?;
        // A project a reader can edit needs a page naming what was written and what
        // comes next, and the two authoring paths leave different things standing:
        // the starter is a working example, the retained description is an empty
        // frame around one operation not yet selected.
        if !starter_files
            .iter()
            .any(|file| file.relative == Path::new("README.md"))
        {
            write_new_file(&staged_root.join("README.md"), source.readme(), 0o644)?;
        }
    }
    if let Some(document) = retained_openapi.as_ref() {
        write_new_file(
            &staged_root.join(RETAINED_OPENAPI_FILE),
            document.as_bytes(),
            0o644,
        )?;
    }
    for directory in ["functions", "fixtures"] {
        fs::create_dir(staged_root.join(directory))
            .with_context(|| format!("creating the empty {directory} directory"))?;
    }
    for file in starter_files {
        let path = staged_root.join(&file.relative);
        fs::create_dir_all(path.parent().expect("starter file has a parent"))?;
        write_new_file(&path, &file.contents, 0o644)?;
        // The access reader requires exact modes even under a restrictive umask.
        if source.is_none() && file.relative.parent() == Some(Path::new("access/clients")) {
            for (entry, mode) in [
                (staged_root.join("access"), 0o755),
                (staged_root.join("access/clients"), 0o755),
                (path, 0o644),
            ] {
                fs::set_permissions(&entry, fs::Permissions::from_mode(mode))
                    .with_context(|| format!("setting permissions on {}", entry.display()))?;
            }
        }
    }
    if let (Some(source), false) = (source, supplied_normalized_starter) {
        write_normalized_starter(staged_root, source)?;
    }

    if report.is_some()
        && !fs::exists(staged_root.join(AGENT_RULES_FILE))
            .context("inspecting the starter files")?
    {
        write_new_file(
            &staged_root.join(AGENT_RULES_FILE),
            STARTER.agent_rules().as_bytes(),
            0o644,
        )?;
    }

    keygen::generate_scaffold_key_material(
        &staged_root.join(registry_evidence_authoring::layout::SECRETS_DIRECTORY),
    )
    .context("generating unbound local authoring key material")?;

    // Schema mappings belong to a project from its first minute, so that the
    // editor knows the normalized forms before an adopter changes them.
    // Staging is the only place this can run without a conflict check that
    // could refuse: nothing else has ever written here.
    tooling_editor::setup_project_editor(staged_root)
        .context("configuring project-local editor schema mappings")?;

    fs::set_permissions(staged_root, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting permissions on {}", staged_root.display()))?;
    publish(staging, &args.directory)?;

    let Some(command) = report else {
        return Ok(ExitCode::SUCCESS);
    };
    let existing_service = STARTER.join_parent_service(&args.directory);
    if format == OutputFormat::Json {
        let mut created = serde_json::json!({
            "project": args.directory,
            "profile": "local",
            "proofBoundary": "project scaffold only; no authoring or deployment validation was performed"
        });
        if let Some(note) = existing_service {
            created["existingService"] = serde_json::json!(note);
        }
        crate::report::print(&crate::report::success(command, "created", created))?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(note) = existing_service {
        println!("{note}.");
    }
    let Some(source) = source else {
        println!(
            "Created the editable standalone Evidence example in {}",
            args.directory.display()
        );
        println!("Run `rstack dev start` from that directory.");
        return Ok(ExitCode::SUCCESS);
    };
    println!(
        "Created an editable {} authoring project in {}",
        source.label(),
        args.directory.display()
    );
    println!(
        "  README: {} (what each file holds, and what comes next)",
        args.directory.join("README.md").display()
    );
    if matches!(source, AuthoringSource::OpenApi(_)) {
        println!(
            "  OpenAPI: {} (retained exactly for question authoring)",
            args.directory.join(RETAINED_OPENAPI_FILE).display()
        );
    }
    println!(
        "  project: {}",
        args.directory.join("evidence.yaml").display()
    );
    println!(
        "  derivation assets: {}",
        args.directory.join("functions").display()
    );
    println!(
        "  adapter packs: {}",
        args.directory.join("adapter-packs").display()
    );
    println!(
        "  target: {}",
        args.directory.join("local-target.yaml").display()
    );
    println!(
        "  authority: {}",
        args.directory.join("dev-authority.yaml").display()
    );
    println!("  fixtures: {}", args.directory.join("fixtures").display());
    println!(
        "  keys: {} (owner-only, disposable, and unbound)",
        args.directory
            .join(registry_evidence_authoring::layout::SECRETS_DIRECTORY)
            .display()
    );
    if command == "init" && args.directory.join("dev.yaml").is_file() {
        println!("  Next: rstack dev start {}", args.directory.display());
    }
    let cli = if std::env::var_os("RSTACK_GENERATION_DIR").is_some() {
        "rstack evidence"
    } else {
        "evidencectl"
    };
    match source {
        AuthoringSource::OpenApi(_) => println!(
            "Next: run `{cli} source suggest {}` to draft one editable source.",
            args.directory.display()
        ),
        AuthoringSource::SqliteExtract => println!(
            "Next: run `{cli} check {}` and `{cli} test {}` to prove the synthetic starter, then edit its source, statement, schemas, derivation, and fixtures together.",
            args.directory.display(),
            args.directory.display()
        ),
        AuthoringSource::Starter(_) if starter_ships_a_source => println!(
            "Next: run `{cli} check {}` and `{cli} test {}` to prove the copied starter before live credentials.",
            args.directory.display(),
            args.directory.display()
        ),
        AuthoringSource::Starter(_) => println!(
            "Next: follow {}/README.md; this starter ships no source, so import or author one before `{cli} check {}` and `{cli} test {}`.",
            args.directory.display(),
            args.directory.display(),
            args.directory.display()
        ),
    }
    match source {
        AuthoringSource::OpenApi(_) => println!(
            "A normalized synthetic starter and local target were generated beside the retained OpenAPI document. Review or replace the starter Source and AssertionDefinition."
        ),
        AuthoringSource::SqliteExtract => println!(
            "A normalized synthetic Source, AssertionDefinition, and local target were generated. No production extract or deployment bundle was generated."
        ),
        AuthoringSource::Starter(starter) => println!(
            "Starter files were copied from {} and combined with the normalized project and local target. No production extract or deployment bundle was imported.",
            starter.display()
        ),
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Copy)]
enum AuthoringSource<'a> {
    OpenApi(&'a str),
    SqliteExtract,
    Starter(&'a Path),
}

impl AuthoringSource<'_> {
    fn label(self) -> &'static str {
        match self {
            Self::OpenApi(_) => "OpenAPI",
            Self::SqliteExtract => "SQLite-extract",
            Self::Starter(_) => "starter",
        }
    }

    fn readme(self) -> &'static [u8] {
        match self {
            Self::OpenApi(_) => include_bytes!("../templates/openapi/README.md"),
            Self::SqliteExtract => include_bytes!("../templates/sqlite-extract/README.md"),
            Self::Starter(_) => include_bytes!("../templates/starter/README.md"),
        }
    }
}

pub(crate) const STARTER: StarterProduct = StarterProduct {
    tool: "evidencectl",
    name: "Registry Evidence",
    manifest: "evidence.yaml",
    page: "reference/evidence-configuration.md",
    check: "evidencectl check .",
    entry: "evidence: {projects: {PROJECT: {path: DIRECTORY}}}",
};

fn validate_new_destination(path: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => bail!(
            "refusing to replace existing project path {}; choose a new directory",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("inspecting project path {}", path.display()))
        }
    }
}

struct StarterFile {
    relative: PathBuf,
    contents: Vec<u8>,
}

// Only reviewed inputs belong in the binary. Never walk a developer's copy
// of the example, which may contain local credentials or generated output.
fn standalone_files() -> Vec<StarterFile> {
    macro_rules! files {
        ($($path:literal),+ $(,)?) => {
            vec![$(StarterFile {
                relative: PathBuf::from($path),
                contents: include_bytes!(concat!(
                    "../../../products/evidence/examples/standalone/", $path
                )).to_vec(),
            }),+]
        };
    }

    include!("../templates/standalone-files.in")
}

fn collect_starter_files(root: &Path) -> Result<Vec<StarterFile>> {
    let root = plain_directory(root, "starter directory")?;
    let mut files = Vec::new();
    let mut bytes = 0usize;
    for file in STARTER_TOP_LEVEL_FILES {
        let path = root.join(file);
        if path.exists() {
            push_starter_file(&root, Path::new(file), &mut files, &mut bytes)?;
        }
    }
    for directory in STARTER_DIRECTORIES {
        let path = root.join(directory);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                collect_starter_directory(&root, Path::new(directory), 0, &mut files, &mut bytes)?;
            }
            Ok(_) => bail!("starter entries must be plain files or directories"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspecting starter directory {}", path.display()));
            }
        }
    }
    if files.is_empty() {
        bail!("starter directory contains no ordinary Evidence starter files");
    }
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(files)
}

/// Distinguish a complete normalized starter from a source-first starter.
/// A complete starter is preserved byte for byte, but must prove that its
/// project, target, and complete authority agree before any destination is
/// created. A README-and-assets starter receives the synthetic normalized
/// project below.
fn validate_normalized_starter(files: &[StarterFile]) -> Result<bool> {
    let find = |name: &str| {
        files
            .iter()
            .find(|file| file.relative == Path::new(name))
            .map(|file| file.contents.as_slice())
    };
    let Some(project_bytes) = find("evidence.yaml") else {
        if find("local-target.yaml").is_some() || find("dev-authority.yaml").is_some() {
            bail!("a normalized starter must supply evidence.yaml, local-target.yaml, and dev-authority.yaml together");
        }
        return Ok(false);
    };
    let target_bytes = find("local-target.yaml")
        .context("a normalized starter with evidence.yaml must also supply local-target.yaml")?;
    let authority_bytes = find("dev-authority.yaml")
        .context("a normalized starter with evidence.yaml must also supply dev-authority.yaml")?;
    let project =
        registry_evidence_authoring::project::read_project("evidence.yaml", project_bytes)?.value;
    let target =
        registry_evidence_authoring::target::read_target("local-target.yaml", target_bytes)?.value;
    if target.project != project.project.id || target.authority != "dev-authority.yaml" {
        bail!("the starter local-target.yaml must name its EvidenceProject and dev-authority.yaml");
    }
    let authority = registry_evidence_authoring::target::read_authority(
        "dev-authority.yaml",
        authority_bytes,
        &project,
    )?
    .value;
    if authority.target != target.id || authority.project != project.project.id {
        bail!("the starter dev-authority.yaml must name its EvidenceTarget and EvidenceProject");
    }
    Ok(true)
}

fn collect_starter_directory(
    root: &Path,
    relative: &Path,
    depth: usize,
    files: &mut Vec<StarterFile>,
    bytes: &mut usize,
) -> Result<()> {
    if depth > 16 {
        bail!("starter file nesting is too deep");
    }
    for entry in fs::read_dir(root.join(relative))
        .with_context(|| format!("reading starter directory {}", relative.display()))?
    {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("starter file names must be UTF-8"))?;
        if name.starts_with('.') {
            bail!("starter files must not be hidden control files");
        }
        let child = relative.join(name);
        let metadata = fs::symlink_metadata(root.join(&child))
            .with_context(|| format!("inspecting starter file {}", child.display()))?;
        if metadata.file_type().is_symlink() {
            bail!("starter files must not be symbolic links");
        }
        if metadata.is_dir() {
            collect_starter_directory(root, &child, depth + 1, files, bytes)?;
        } else if metadata.is_file() {
            push_starter_file(root, &child, files, bytes)?;
        } else {
            bail!("starter entries must be plain files or directories");
        }
    }
    Ok(())
}

fn push_starter_file(
    root: &Path,
    relative: &Path,
    files: &mut Vec<StarterFile>,
    bytes: &mut usize,
) -> Result<()> {
    if !starter_relative_path(relative) {
        bail!("starter files must stay in ordinary Evidence authoring directories");
    }
    append_starter_file(root, relative, files, bytes)
}

fn starter_journey_path(root: &Path, bytes: &[u8]) -> Result<PathBuf> {
    use registry_platform_yaml::{NodeValue, Reader};
    use std::path::Component;

    let plan = Reader::new("dev.yaml")
        .scan(bytes)
        .map_err(|_| anyhow::anyhow!("the starter development plan is unreadable"))?;
    let journey = plan
        .as_ref()
        .filter(|plan| registry_rstack_dev::is_development_companion(plan))
        .and_then(|plan| plan.get("journeyFile"))
        .and_then(|entry| match &entry.value.value {
            NodeValue::String(value) => Some(value.text.as_str()),
            _ => None,
        })
        .context("the starter development plan must name journeyFile")?;
    let relative = Path::new(journey);
    anyhow::ensure!(
        !journey.is_empty()
            && !journey.contains('\\')
            && relative
                .components()
                .all(|component| matches!(component, Component::Normal(part)
            if part.to_str().is_some_and(|part| !part.starts_with('.')))),
        "journeyFile must name a relative path inside the starter"
    );
    anyhow::ensure!(
        relative != Path::new("dev.yaml") && relative != Path::new("service.yaml"),
        "journeyFile cannot name the development plan or service file"
    );

    let mut ancestor = root.to_path_buf();
    if let Some(parent) = relative.parent() {
        for part in parent {
            ancestor.push(part);
            anyhow::ensure!(
                fs::symlink_metadata(&ancestor)?.is_dir(),
                "development journeys must be under ordinary starter directories"
            );
        }
    }
    Ok(relative.to_owned())
}

fn append_starter_file(
    root: &Path,
    relative: &Path,
    files: &mut Vec<StarterFile>,
    bytes: &mut usize,
) -> Result<()> {
    if files.len() >= MAX_STARTER_FILES {
        bail!("starter directory contains too many files");
    }
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("inspecting starter file {}", relative.display()))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_STARTER_FILE_BYTES
    {
        bail!("starter files must be bounded plain files");
    }
    let contents =
        fs::read(&path).with_context(|| format!("reading starter file {}", relative.display()))?;
    if contents.len() as u64 > MAX_STARTER_FILE_BYTES {
        bail!("starter file exceeds its byte limit");
    }
    *bytes = bytes
        .checked_add(contents.len())
        .ok_or_else(|| anyhow::anyhow!("starter file byte count overflowed"))?;
    if *bytes > MAX_STARTER_BYTES {
        bail!("starter directory exceeds its byte limit");
    }
    files.push(StarterFile {
        relative: relative.to_path_buf(),
        contents,
    });
    Ok(())
}

fn starter_relative_path(relative: &Path) -> bool {
    if relative == Path::new("dev.yaml") || relative == Path::new("service.yaml") {
        return true;
    }
    let text = relative.to_string_lossy();
    if text.is_empty() || text.contains('\\') {
        return false;
    }
    let mut components = relative.components();
    let Some(std::path::Component::Normal(first)) = components.next() else {
        return false;
    };
    let Some(first) = first.to_str() else {
        return false;
    };
    if STARTER_TOP_LEVEL_FILES.contains(&first) {
        return components.next().is_none();
    }
    (STARTER_DIRECTORIES.contains(&first) || matches!(first, "projections" | "schemas"))
        && components.all(|component| match component {
            std::path::Component::Normal(part) => part
                .to_str()
                .is_some_and(|part| !part.is_empty() && part != "." && part != ".."),
            _ => false,
        })
}

fn destination_parent(path: &Path) -> anyhow::Result<&Path> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)
        .with_context(|| format!("inspecting project parent {}", parent.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!(
            "project parent {} must be an existing plain directory",
            parent.display()
        );
    }
    Ok(parent)
}

fn plain_directory(path: &Path, description: &str) -> Result<PathBuf> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspecting {description}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("{description} must be an existing plain directory");
    }
    fs::canonicalize(path).with_context(|| format!("resolving {description}"))
}

fn write_new_file(path: &Path, contents: &[u8], mode: u32) -> anyhow::Result<()> {
    use std::{fs::OpenOptions, io::Write as _, os::unix::fs::OpenOptionsExt as _};

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("writing {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("persisting {}", path.display()))
}

fn write_normalized_starter(root: &Path, source: AuthoringSource<'_>) -> anyhow::Result<()> {
    let sqlite = matches!(source, AuthoringSource::SqliteExtract);
    let source_document = json!({
        "pack":{"id":"starter-source","version":"1"},
        "route":"lookup",
        "connection":"starter-source",
        "inputs":{"recordReference":{"selector":{"role":"subject","profile":"record-reference","field":"record-reference"}}},
        "acquisitionPosture":"record-transformed"
    });
    let project = json!({
        "apiVersion": registry_evidence_authoring::project::PROJECT_API_VERSION,
        "kind": registry_evidence_authoring::project::PROJECT_KIND,
        "project":{"id":"local-evidence","version":"1"},
        "lookups":{"record-reference":{"maximumAggregateBytes":64,"fields":{"record-reference":{"type":"string","minimumBytes":1,"maximumBytes":64}}}},
        "derivations":{"derive-record-status":{"interface":"assertion-derive/v1","source":"functions/derive-record-status.rhai"}},
        "sources":{"record-status":source_document},
        "assertionDefinitions":{"record-status":{
            "question":"Does the selected synthetic record satisfy the reviewed condition?",
            "semantics":{"requirement":"urn:example:requirement:record-status:v1","kind":"criterion","evidenceType":"urn:example:evidence-type:record-status:v1","referenceFrameworks":["urn:example:framework:record-status:v1"]},
            "purpose":"record-status-check",
            "grantCeiling":{"authorities":["organizational"],"actorKinds":["service"],"valueOrigins":["request"],"audiences":["urn:example:audience:local-evidence"]},
            "subjects":[{"role":"subject","selectors":["record-reference"]}],
            "acquisition":{"source":"record-status"},
            "derive":{"derivation":"derive-record-status"},
            "outputs":{"satisfied":{"concept":"urn:example:concept:record-status:v1","type":"boolean"}},
            "validitySeconds":300,
            "subjectBinding":"audience-scoped",
            "representations":["signed-jws"]
            ,"fixtures":"fixtures/record-status.yaml"
        }}
    });
    let project_yaml = authored::to_indented_yaml(&project)?;
    registry_evidence_authoring::project::read_project("evidence.yaml", project_yaml.as_bytes())
        .context("validating the generated normalized EvidenceProject")?;
    write_new_file(&root.join("evidence.yaml"), project_yaml.as_bytes(), 0o644)?;

    let extract = if sqlite {
        "fn extract(exchange) {\n    let rows = exchange.body.rows;\n    if rows.len() == 0 { return #{lookup: \"no-match\"}; }\n    if rows.len() > 1 { return #{lookup: \"ambiguous\"}; }\n    #{lookup: \"matched\", facts: #{\"record-count\": rows[0].qualifying_record_count}}\n}\n"
    } else {
        "fn extract(exchange) {\n    #{lookup: \"matched\", facts: #{matched: exchange.body.matched}}\n}\n"
    };
    let derive = if sqlite {
        include_str!("../templates/sqlite-extract/functions/derive-record-status.rhai")
    } else {
        "fn derive(facts, selectors, context) {\n    [#{output: \"satisfied\", value: facts[\"matched\"]}]\n}\n"
    };
    write_new_file(
        &root.join("adapter-packs/starter-source/scripts/extract.rhai"),
        extract.as_bytes(),
        0o644,
    )?;
    write_new_file(
        &root.join("functions/derive-record-status.rhai"),
        derive.as_bytes(),
        0o644,
    )?;
    let fixture = if sqlite {
        include_str!("../templates/sqlite-extract/fixtures/record-status.yaml")
    } else {
        r#"apiVersion: id.registrystack.org/formats/evidence/fixture/v1alpha1
kind: EvidenceFixture
syntheticOnly: true
coequalAcceptanceDefinition: true
common:
  observedAt: '2026-01-01T00:00:00Z'
  selectors:
    subject:
      profile: record-reference
      values:
        record-reference: REC-0001
cases:
  - id: positive
    source:
      intercepts:
        - type: endpoint
          endpoint: starter-source
      exchanges:
        - request:
            endpoint: starter-source
            method: GET
            path: /records/REC-0001
          response:
            status: 200
            body:
              matched: true
    expectedValue: true
    expectedLookup: match
    derivationRuns: true
    signedSuccess: true
  - id: negative
    source:
      intercepts:
        - type: endpoint
          endpoint: starter-source
      exchanges:
        - request:
            endpoint: starter-source
            method: GET
            path: /records/REC-0001
          response:
            status: 200
            body:
              matched: false
    expectedValue: false
    expectedLookup: match
    derivationRuns: true
    signedSuccess: true
privacyExpectation:
  evidenceContains: [urn:example:concept:record-status:v1]
  evidenceExcludes: [record-reference, REC-0001]
  diagnosticsExclude: [REC-0001]
"#
    };
    let fixture_path = root.join("fixtures/record-status.yaml");
    if !fixture_path.exists() {
        write_new_file(&fixture_path, fixture.as_bytes(), 0o644)?;
    }
    let inputs = serde_json::to_vec_pretty(&json!({
        "type":"object","additionalProperties":false,"required":["recordReference"],
        "properties":{"recordReference":{"type":"string","minLength":1,"maxLength":64}}
    }))?;
    let facts = serde_json::to_vec_pretty(&if sqlite {
        json!({"type":"object","additionalProperties":false,"required":["record-count"],"properties":{"record-count":{"type":"integer","minimum":0,"maximum":1_000_000}}})
    } else {
        json!({"type":"object","additionalProperties":false,"required":["matched"],"properties":{"matched":{"type":"boolean"}}})
    })?;
    let response = serde_json::to_vec_pretty(&if sqlite {
        json!({"type":"object","additionalProperties":false,"required":["rows","extract"],"properties":{
            "rows":{"type":"array","minItems":0,"maxItems":2,"items":{"type":"object","additionalProperties":false,"required":["qualifying_record_count"],"properties":{"qualifying_record_count":{"type":"integer","minimum":0,"maximum":1_000_000}}}},
            "extract":{"type":"object","additionalProperties":false,"required":["publishedAt","publisher","extractId"],"properties":{
                "publishedAt":{"type":"string","format":"date-time"},"publisher":{"type":"string","minLength":1,"maxLength":512},"extractId":{"type":"string","minLength":1,"maxLength":512}
            }}
        }})
    } else {
        json!({"type":"object","additionalProperties":false,"required":["matched"],"properties":{"matched":{"type":"boolean"}}})
    })?;
    for (path, bytes) in [
        ("schemas/inputs.json", inputs.as_slice()),
        ("schemas/facts.json", facts.as_slice()),
        ("schemas/response.json", response.as_slice()),
    ] {
        write_new_file(
            &root.join("adapter-packs/starter-source").join(path),
            bytes,
            0o644,
        )?;
    }
    let query = sqlite.then(|| {
        include_bytes!("../templates/sqlite-extract/queries/record-status.sql").as_slice()
    });
    if let Some(query) = query {
        write_new_file(
            &root.join("adapter-packs/starter-source/queries/record-status.sql"),
            query,
            0o644,
        )?;
    }
    let reference = |path: &str, bytes: &[u8]| json!({"path":path,"digest":registry_platform_config::sha256_uri(bytes)});
    let endpoint = if let Some(query) = query {
        json!({
            "id":"starter-source","component":"sqlite-extract","authentication":{"type":"none"},
            "attemptTimeoutMilliseconds":2000,"maximumResponseBytes":8192,
            "sqliteExtract":{"extractProfile":"record-status","statement":reference("queries/record-status.sql",query),
                "columns":[{"name":"qualifying_record_count","type":"integer"}],"parameters":[{"name":"record_reference","required":true}],
                "maximumExtractAgeSeconds":604800,"maximumRows":2,"maximumCellBytes":64,"maximumStatementSteps":100000,"concurrency":8}
        })
    } else {
        json!({"id":"starter-source","component":"http","authentication":{"type":"none"},"attemptTimeoutMilliseconds":2000,"maximumResponseBytes":4096})
    };
    let mut steps = vec![
        json!({"setProperty":{"name":"record-reference","value":{"jsonpath":"$.recordReference"}}}),
    ];
    if sqlite {
        steps.push(json!({"to":{"uri":"sqlite-extract:starter-source","parameters":{"queryParameters":{"record_reference":{"exchangeProperty":"record-reference"}}}}}));
    } else {
        steps.push(json!({"setHeader":{"name":"Accept","value":{"constant":"application/json"}}}));
        steps.push(json!({"to":{"uri":"http:starter-source","parameters":{"httpMethod":"GET","path":"/records/{{record-reference}}","pathParameters":{"record-reference":{"exchangeProperty":"record-reference"}}}}}));
    }
    steps.push(json!({"validateSchema":reference("schemas/response.json",&response)}));
    steps.push(json!({"setBody":{"rhai":{"file":"scripts/extract.rhai","entrypoint":"extract"}}}));
    let languages = if sqlite {
        json!(["exchangeProperty", "jsonpath", "rhai"])
    } else {
        json!(["constant", "exchangeProperty", "jsonpath", "rhai"])
    };
    let eips = if sqlite {
        json!(["setBody", "setProperty", "to"])
    } else {
        json!(["setBody", "setHeader", "setProperty", "to"])
    };
    let pack = json!({
        "apiVersion":"id.registrystack.org/formats/adapter/pack/v1alpha1","kind":"AdapterPack","id":"starter-source","version":"1","testedVersions":[],
        "endpoints":[endpoint],"scripts":[reference("scripts/extract.rhai",extract.as_bytes())],
        "sourceRoutes":[{"id":"lookup","evidence":{"inputsSchema":reference("schemas/inputs.json",&inputs),"factsSchema":reference("schemas/facts.json",&facts),"acquisitionPosture":"record-transformed"},"steps":steps}],
        "capabilities":{"components":[if sqlite {"sqlite-extract"} else {"http"}],"languages":languages,"eips":eips}
    });
    write_new_file(
        &root.join("adapter-packs/starter-source/pack.yaml"),
        authored::to_indented_yaml(&pack)?.as_bytes(),
        0o644,
    )?;

    let mut target = json!({
        "apiVersion": registry_evidence_authoring::target::TARGET_API_VERSION,
        "kind": registry_evidence_authoring::target::TARGET_KIND,
        "id":"local", "project":"local-evidence", "package":{"root":".generated/package"},
        "authority":"dev-authority.yaml",
        "service":{"providerId":"urn:example:provider:local-evidence","issuer":"urn:example:issuer:local-evidence","publicOrigin":"http://127.0.0.1:8080","trustDomain":"urn:example:trust:local-evidence"},
        "listener":{"bind":"127.0.0.1:8080","trustProxyIdentityHeaders":false},
        "authentication":{"oidc":{"issuers":{"primary":{"issuer":"http://127.0.0.1:8081","audience":"urn:example:audience:local-evidence","accessTokenType":"at+jwt","algorithms":["ES256"],"jwksSource":{"type":"uri","uri":"http://127.0.0.1:8081/oauth2/jwks"},"allowedClients":"unrestricted","maximumTokenLifetimeSeconds":300}},"principalClaim":"sub","requesterTagsClaim":"evidence_tags","evidenceAudienceClaim":"evidence_audience","requiredScopes":["evidence:request"]}},
        "connections":{"starter-source":{"endpoints":if sqlite {json!({})} else {json!({"starter-source":{"origin":"http://127.0.0.1:4010","authentication":{"type":"none"}}})}}},
        "secretProviders":{"file":{"root":".generated/secrets"}},
        "signer":{"type":"local-jwk","algorithm":"ES256","privateKeyRef":"secret:file/signing-p256-private-jwk","publicJwkFile":".generated/secrets/signing-p256-public.jwk.json"},
        "subjectBinding":{"secretRef":"secret:file/subject-binding-hmac-key","keyVersion":1},
        "audit":{"path":".generated/audit/evidence.jsonl","retentionDays":90,"hashKeyRef":"secret:file/audit-hmac-key","hashKeyVersion":1},
        "rateLimits":{"requestsPerPrincipalPerMinute":60,"burstPerPrincipal":16,"failedSelectorAttemptsPerPrincipalAuthorityPerMinute":10},
        "outboundTls":{"systemRoots":true,"trustProfiles":{}}
    });
    if sqlite {
        // A target must bind every extract profile its Sources use. The path
        // is a placeholder (relative to the target) for the published extract
        // file; no file is generated.
        target["extracts"] = json!({"record-status":{"path":"extracts/record-status.sqlite"}});
    }
    let target_yaml = authored::to_indented_yaml(&target)?;
    registry_evidence_authoring::target::read_target("local-target.yaml", target_yaml.as_bytes())
        .context("validating the generated local EvidenceTarget")?;
    write_new_file(
        &root.join("local-target.yaml"),
        target_yaml.as_bytes(),
        0o644,
    )?;

    let authority = json!({
        "apiVersion":registry_evidence_authoring::target::AUTHORITY_API_VERSION,
        "kind":registry_evidence_authoring::target::AUTHORITY_KIND,
        "target":"local", "project":"local-evidence",
        "accessProfiles":{"local-service":{"authority":"organizational","actorKind":"service","requesterTags":["local-service"],"grants":[{"definition":"record-status","purpose":"record-status-check","audienceFrom":"authenticated-requester","representations":["signed-jws"],"subjectBinding":"audience-scoped","subjects":[{"role":"subject","lookup":"record-reference","valueOrigin":"request"}]}]}}
    });
    let authority_yaml = authored::to_indented_yaml(&authority)?;
    let project = registry_evidence_authoring::project::read_project(
        "evidence.yaml",
        project_yaml.as_bytes(),
    )?
    .value;
    registry_evidence_authoring::target::read_authority(
        "dev-authority.yaml",
        authority_yaml.as_bytes(),
        &project,
    )
    .context("validating the generated local target authority")?;
    write_new_file(
        &root.join("dev-authority.yaml"),
        authority_yaml.as_bytes(),
        0o644,
    )
}

fn publish(staging: tempfile::TempDir, destination: &Path) -> anyhow::Result<()> {
    let staged = staging.keep();
    if let Err(error) = rename_noreplace(&staged, destination) {
        let _ = fs::remove_dir_all(&staged);
        return Err(error).with_context(|| {
            format!(
                "publishing the project without replacing {}",
                destination.display()
            )
        });
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn rename_noreplace(source: &Path, destination: &Path) -> std::io::Result<()> {
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        source,
        rustix::fs::CWD,
        destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(std::io::Error::from)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn rename_noreplace(_source: &Path, _destination: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic no-replace project publication is unsupported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_starter_documents_use_only_normalized_envelopes() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("functions")).unwrap();
        fs::create_dir(root.path().join("fixtures")).unwrap();
        fs::create_dir(root.path().join("codelists")).unwrap();
        fs::create_dir(root.path().join("queries")).unwrap();
        write_normalized_starter(root.path(), AuthoringSource::SqliteExtract).unwrap();

        let project = fs::read_to_string(root.path().join("evidence.yaml")).unwrap();
        let target = fs::read_to_string(root.path().join("local-target.yaml")).unwrap();
        let authority = fs::read_to_string(root.path().join("dev-authority.yaml")).unwrap();
        assert!(project.contains("kind: EvidenceProject"));
        assert!(target.contains("kind: EvidenceTarget"));
        assert!(authority.contains("kind: EvidenceTargetAuthority"));
        assert!(!project.contains("EvidenceQuestion"));
        assert!(!project.contains("source-extract/v1"));
        assert!(project.contains("pack:\n      id: starter-source"));
        assert!(root
            .path()
            .join("adapter-packs/starter-source/pack.yaml")
            .is_file());
        assert!(root
            .path()
            .join("adapter-packs/starter-source/queries/record-status.sql")
            .is_file());
        let pack =
            fs::read_to_string(root.path().join("adapter-packs/starter-source/pack.yaml")).unwrap();
        assert!(pack.starts_with("apiVersion: "), "{pack}");
        assert!(pack.contains("endpoints:\n  - "), "{pack}");
        assert!(!pack.contains("endpoints: ["), "{pack}");
        assert!(pack.contains("id: starter-source"), "{pack}");
        assert!(!pack.trim_start().starts_with('{'), "{pack}");
        let fixture = fs::read_to_string(root.path().join("fixtures/record-status.yaml")).unwrap();
        for flow_mapping in ["values: {", "acquisition: {", "facts: {", "expected: {"] {
            assert!(
                !fixture.contains(flow_mapping),
                "{flow_mapping}:\n{fixture}"
            );
        }
        assert!(
            fixture.contains("values:\n        record-reference: REC-0001"),
            "{fixture}"
        );
        assert!(
            fixture.contains("acquisition:\n      intercepts: []\n      exchanges: []"),
            "{fixture}"
        );
        assert!(
            fixture.contains("facts:\n        record-count: 1"),
            "{fixture}"
        );
        let expected = registry_platform_yaml::Reader::new("sqlite fixture template")
            .scan(include_bytes!(
                "../templates/sqlite-extract/fixtures/record-status.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value();
        let actual = registry_platform_yaml::Reader::new("generated sqlite fixture")
            .scan(fixture.as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        assert_eq!(actual, expected);
        assert_eq!(actual["cases"][0]["expected"]["facts"]["record-count"], 1);
        assert_eq!(actual["cases"][1]["expected"]["value"], false);
        let project_document =
            registry_evidence_authoring::project::read_project("evidence.yaml", project.as_bytes())
                .unwrap()
                .value;
        crate::normalized::read_pack_routes(root.path(), &project_document)
            .expect("the scaffold emits a complete typed adapter pack closure");
        assert!(
            target.contains("extracts:\n  record-status:\n    path: "),
            "the target must bind the extract profile its Source uses:\n{target}"
        );
        assert!(target.contains("starter-source:\n    endpoints: {}"));
    }

    #[test]
    fn generated_openapi_offline_fixture_uses_block_mappings() {
        let root = tempfile::tempdir().unwrap();
        for directory in ["functions", "fixtures", "codelists", "queries"] {
            fs::create_dir(root.path().join(directory)).unwrap();
        }
        write_normalized_starter(root.path(), AuthoringSource::OpenApi("source.openapi.json"))
            .unwrap();

        let fixture = fs::read_to_string(root.path().join("fixtures/record-status.yaml")).unwrap();
        for flow_mapping in [
            "values: {",
            "intercepts: [{",
            "request: {",
            "response: {",
            "body: {",
        ] {
            assert!(
                !fixture.contains(flow_mapping),
                "{flow_mapping}:\n{fixture}"
            );
        }
        assert!(
            fixture.contains("request:\n            endpoint: starter-source"),
            "{fixture}"
        );
        let parsed = registry_platform_yaml::Reader::new("generated OpenAPI fixture")
            .scan(fixture.as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        assert_eq!(
            parsed["cases"][0]["source"]["exchanges"][0]["response"]["body"]["matched"],
            true
        );
        assert_eq!(parsed["cases"][1]["expectedValue"], false);
    }

    #[test]
    fn copied_starter_includes_its_pinned_pack_closure() {
        let starter = tempfile::tempdir().unwrap();
        for path in [
            "README.md",
            "evidence.yaml",
            "local-target.yaml",
            "dev-authority.yaml",
            "adapter-packs/register/pack.yaml",
            "adapter-packs/register/schemas/inputs.json",
        ] {
            write_new_file(&starter.path().join(path), b"fixture\n", 0o644).unwrap();
        }
        let files = collect_starter_files(starter.path()).unwrap();
        let paths = files
            .iter()
            .map(|file| file.relative.as_path())
            .collect::<Vec<_>>();
        assert!(paths.contains(&Path::new("adapter-packs/register/pack.yaml")));
        assert!(paths.contains(&Path::new("adapter-packs/register/schemas/inputs.json")));
    }

    #[test]
    fn create_authoring_source_errors_name_template_dir_and_require_local_profile() {
        let base = || NewArgs {
            directory: PathBuf::from("project"),
            openapi: None,
            transport: None,
            template_dir: Some(PathBuf::from("templates/local")),
            profile: Some(AuthoringProfile::Local),
        };
        for (case, args, expected, forbidden) in [
            (
                "missing source",
                NewArgs {
                    template_dir: None,
                    ..base()
                },
                "--template-dir",
                Some("--starter"),
            ),
            (
                "openapi conflict",
                NewArgs {
                    openapi: Some("source.openapi.yaml".to_owned()),
                    ..base()
                },
                "--template-dir",
                Some("--starter"),
            ),
            (
                "transport conflict",
                NewArgs {
                    transport: Some(AuthoringTransport::SqliteExtract),
                    ..base()
                },
                "--template-dir",
                Some("--starter"),
            ),
            (
                "missing profile",
                NewArgs {
                    profile: None,
                    ..base()
                },
                "--profile local",
                None,
            ),
        ] {
            let text = create(args, None, OutputFormat::Human)
                .expect_err(case)
                .to_string();
            assert!(text.contains(expected), "{case}: {text}");
            if let Some(forbidden) = forbidden {
                assert!(!text.contains(forbidden), "{case}: {text}");
            }
        }
    }

    #[test]
    fn init_template_dir_parser_enforces_flag_value_conflicts_and_profile() {
        use clap::{error::ErrorKind, Parser as _};

        let parse = |tail: &[&str]| {
            crate::Cli::try_parse_from(
                ["evidencectl", "init", "project"]
                    .into_iter()
                    .chain(tail.iter().copied()),
            )
        };

        let parsed = parse(&["--template-dir", "templates/local", "--profile", "local"])
            .expect("init --template-dir must parse");
        let crate::Command::Init(args) = parsed.command else {
            panic!("expected Init command");
        };
        assert_eq!(args.directory, PathBuf::from("project"));
        assert_eq!(args.template_dir, Some(PathBuf::from("templates/local")));
        assert!(args.openapi.is_none());
        assert!(args.transport.is_none());
        assert!(matches!(args.profile, Some(AuthoringProfile::Local)));

        let cases: &[(&str, &[&str], ErrorKind)] = &[
            (
                "retired-starter",
                &["--starter", "templates/local", "--profile", "local"],
                ErrorKind::UnknownArgument,
            ),
            (
                "missing-profile",
                &["--template-dir", "templates/local"],
                ErrorKind::MissingRequiredArgument,
            ),
            (
                "conflict-transport",
                &[
                    "--template-dir",
                    "templates/local",
                    "--transport",
                    "sqlite-extract",
                    "--profile",
                    "local",
                ],
                ErrorKind::ArgumentConflict,
            ),
            (
                "repeated-template-dir",
                &[
                    "--template-dir",
                    "templates/a",
                    "--template-dir",
                    "templates/b",
                    "--profile",
                    "local",
                ],
                ErrorKind::ArgumentConflict,
            ),
            (
                "missing-value",
                &["--template-dir", "--profile", "local"],
                ErrorKind::InvalidValue,
            ),
        ];
        for &(case, tail, expected) in cases {
            let error = parse(tail).expect_err("invalid init --template-dir invocation must fail");
            assert_eq!(error.kind(), expected, "{case}: unexpected error kind");
        }
    }
}

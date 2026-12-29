// SPDX-License-Identifier: Apache-2.0

//! `adapterctl check`: the offline authoring check over one adapter
//! project, the profile and pack it pins, its fixture suites, and with
//! `--runtime-config` the operator runtime configuration too, whose `${NAME}`
//! expressions `--environment` fills from the process environment.
//!
//! The command reads every file, verifies the digest pins of the pack's
//! script and query-file inventory and the project's script and schema
//! inventory (CFG-EMBED-1), verifies the versions
//! and digests the project pins for its profile and pack against the
//! artifacts as read (CFG-ID-4), precompiles the pack's Rhai entrypoints,
//! checks each fixture entry's expected facade response against the schema
//! its expected status selects (the operation's derived result schema for a
//! 2xx status, the profile's derived problem envelope for any other), and
//! composes the pure
//! checks of `registry-adapter-core` (never re-implements them). It is
//! offline: no network, no database, no execution of a checked route or
//! script.
//!
//! The command reads the authored artifacts through one reader,
//! `registry-platform-yaml`, refusing environment expressions where they
//! are written (CFG-SEC-2), and the runtime configuration through the
//! shared loader, `registry-platform-config`, the way the served runtime
//! reads it; the generated schemas are held to these by this crate's
//! tests, never by a second validation beside the authoring check.

use clap::Args;
use registry_adapter_core::{
    check_fixture_expected_response, check_project_pins, check_workspace_with_mappings,
    derive_operation_result_schema, derive_problem_envelope_schema, finding, script_references,
    CheckCode, ScriptSite, Workspace, ADAPTER_FIXTURE_API_VERSION, ADAPTER_FIXTURE_KIND,
    ADAPTER_JOB_API_VERSION, ADAPTER_JOB_KIND, ADAPTER_PACK_API_VERSION, ADAPTER_PACK_KIND,
    ADAPTER_PROFILE_API_VERSION, ADAPTER_PROFILE_KIND, ADAPTER_PROJECT_API_VERSION,
    ADAPTER_PROJECT_KIND, ADAPTER_RUNTIME_API_VERSION, ADAPTER_RUNTIME_KIND,
};
use registry_platform_config::{
    sha256_uri, AuthoredExpressions, RuntimeConfigLoader, RuntimeEnvelope, DEFAULT_STAND_IN,
};
use registry_platform_script::rhai::{
    compile_entrypoint, entrypoint_parameters, RhaiBaseEngine, RhaiCompileError, RhaiLimits,
    RhaiProfile,
};
use registry_platform_yaml::{
    ApiVersion, Decoded, Diagnostic, Digest, EnvelopeRule, Expect, FormatSpec, Reader, Report,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// The engine contract a pack's Rhai entrypoints must compile under: the
/// platform authoring shape, the limits every maintained runtime profile
/// publishes (CFG-EMBED-1's compile half).
const SCRIPT_PROFILE: RhaiProfile = RhaiProfile {
    limits: RhaiLimits {
        operations: 100_000,
        call_levels: 32,
        expression_depth: 64,
        modules: 0,
        string_bytes: 16_384,
        array_items: 256,
        map_entries: 256,
    },
    base: RhaiBaseEngine::Deterministic,
    disabled_symbols: &["import", "export", "eval", "print", "debug"],
    allow_anonymous_fn: false,
    maximum_source_bytes: 65_536,
};

pub(crate) const MAXIMUM_PROJECT_SCHEMA_BYTES: usize = 256 * 1024;

/// The authored project format, derived per CFG-ENV-2 and CFG-ENV-3 from the
/// core naming constants.
pub(crate) const PROJECT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: ADAPTER_PROJECT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ADAPTER_PROJECT_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: registry_adapter_core::ADAPTER_PROJECT_REMOVED_KEYS,
};

/// The authored profile format.
pub(crate) const PROFILE_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: ADAPTER_PROFILE_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ADAPTER_PROFILE_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// The authored ingestion job format.
pub(crate) const JOB_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: ADAPTER_JOB_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ADAPTER_JOB_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// The authored pack format.
pub(crate) const PACK_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: ADAPTER_PACK_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ADAPTER_PACK_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// The fixture suite format.
pub(crate) const FIXTURE_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: ADAPTER_FIXTURE_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ADAPTER_FIXTURE_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Declared posture: development or production. Unset means production.
    #[arg(long = "posture", value_name = "POSTURE")]
    pub posture: Option<String>,

    /// Declare the production posture.
    #[arg(long)]
    pub production: bool,

    /// Authored adapter project: its directory (holding `project.yaml`) or
    /// the `project.yaml` file itself. The profile, pack, and fixtures are
    /// read beside the project either way.
    #[arg(value_name = "PROJECT")]
    pub project: PathBuf,

    /// Exit 1 when a warning is reported.
    /// Development posture listings do not count.
    #[arg(long)]
    pub deny_warnings: bool,

    /// Runtime configuration file supplied by the operator and checked with the project.
    #[arg(long = "runtime-config", value_name = "FILE")]
    pub runtime: Option<PathBuf>,

    /// Read the environment when checking the runtime configuration:
    /// `${NAME}` expressions are filled from the process environment and
    /// every value is checked. Without it, each expression is checked by
    /// syntax and position only.
    #[arg(long, requires = "runtime")]
    pub environment: bool,

    /// Payment configuration the deployment is served with, the file
    /// `adapter serve --payments-config` reads. It is checked the same way,
    /// and a payment host needs the runtime's `database` block.
    #[arg(long, value_name = "FILE", requires = "runtime")]
    pub payments_config: Option<PathBuf>,

    /// Profile file read instead of the `profile.yaml` beside the project.
    #[arg(long, value_name = "FILE")]
    pub profile: Option<PathBuf>,

    /// Pack file read instead of the `pack.yaml` beside the project.
    #[arg(long, value_name = "FILE")]
    pub pack: Option<PathBuf>,

    /// Fixture file read instead of the `fixtures/` directory beside the
    /// project; repeatable, and each given file replaces the whole set.
    #[arg(long, value_name = "FILE")]
    pub fixtures: Vec<PathBuf>,
}

/// Why the check could not run to a verdict.
pub(crate) enum CheckFailure {
    /// A required file could not be read: the environment is broken, not the
    /// authoring.
    Io { path: String, source: io::Error },
}

/// The pack or profile a command reads: the file the flag names, else the
/// file beside the project. A project does not say where its pack lives, so
/// a missing default refuses with the file and the flag to pass.
pub(crate) fn artifact_path(
    given: Option<&Path>,
    directory: &Path,
    file: &str,
    flag: &str,
) -> Result<PathBuf, CheckFailure> {
    if let Some(path) = given {
        return Ok(path.to_path_buf());
    }
    let beside = directory.join(file);
    if beside.exists() {
        return Ok(beside);
    }
    Err(CheckFailure::Io {
        path: beside.display().to_string(),
        source: io::Error::new(
            io::ErrorKind::NotFound,
            format!("no {file} beside the project; pass {flag} FILE"),
        ),
    })
}

impl CheckFailure {
    /// The failure as one finding, for a command that reports it among
    /// other findings.
    pub(crate) fn into_diagnostic(self) -> Diagnostic {
        match self {
            CheckFailure::Io { path, source } => Diagnostic::error(
                "adapterctl.io-failure",
                path,
                format!("the file could not be read: {source}"),
                "Correct the path or permissions, then retry.",
            ),
        }
    }
}

/// One run's verdict: the findings collected over every file read, how many
/// files were read, how many fixture suites were contract-checked, and the
/// project path as given.
pub(crate) struct CheckRun {
    pub diagnostics: Vec<Diagnostic>,
    pub files_checked: usize,
    pub fixtures_checked: usize,
    pub explicit_production_settings: Vec<registry_cli_report::ExplicitSettingLine>,
    pub project: String,
    /// A note on a `database` block the deployment declares but does not use.
    pub database_note: Option<&'static str>,
}

/// Check one project. Reads every file even after a refusal so one pass
/// names everything to fix; a document that does not read stops the run
/// only when the file itself is unavailable.
pub(crate) fn run(
    args: &CheckArgs,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<CheckRun, CheckFailure> {
    let mut report = Report::new(Vec::new());
    let mut files = 0usize;

    // The project may be given as its directory or as its `project.yaml`;
    // every other artifact is read beside the project either way.
    let (project_path, directory) = resolve_project(&args.project);
    let project = read::<registry_adapter_core::AdapterProject>(
        &project_path,
        &PROJECT_FORMAT,
        &mut report,
        &mut files,
    )?;
    let built_in_govstack = project
        .as_ref()
        .is_some_and(|(decoded, _)| uses_built_in_govstack(&decoded.value));
    let profile = if built_in_govstack {
        None
    } else {
        let profile_path = artifact_path(
            args.profile.as_deref(),
            &directory,
            "profile.yaml",
            "--profile",
        )?;
        read::<registry_adapter_core::AdapterProfile>(
            &profile_path,
            &PROFILE_FORMAT,
            &mut report,
            &mut files,
        )?
    };
    let pack_path = artifact_path(args.pack.as_deref(), &directory, "pack.yaml", "--pack")?;
    let pack = read::<registry_adapter_core::AdapterPack>(
        &pack_path,
        &PACK_FORMAT,
        &mut report,
        &mut files,
    )?;

    let fixture_paths = if args.fixtures.is_empty() {
        discovered_fixtures(&directory)?
    } else {
        // A path given by hand must exist: a silently skipped file would
        // read as a clean pass over fixtures that were never seen. A
        // missing file is a refusal; its finding joins the report and the
        // file is not read. Any other unreadable file stays an
        // environment failure.
        let mut given = Vec::new();
        for path in &args.fixtures {
            match std::fs::metadata(path) {
                Ok(_) => given.push(path.clone()),
                Err(source) if source.kind() == io::ErrorKind::NotFound => {
                    report.push(Diagnostic::error(
                        "adapterctl.fixture-path-missing",
                        path.display().to_string(),
                        "the fixture file does not exist",
                        "Name an existing fixture file, or drop --fixtures to read the fixtures/ directory beside the project.",
                    ));
                }
                Err(source) => {
                    return Err(CheckFailure::Io {
                        path: path.display().to_string(),
                        source,
                    })
                }
            }
        }
        given
    };
    let mut fixtures = Vec::new();
    for path in &fixture_paths {
        if let Some((decoded, _)) = read::<registry_adapter_core::AdapterFixture>(
            path,
            &FIXTURE_FORMAT,
            &mut report,
            &mut files,
        )? {
            fixtures.push(decoded.value);
        }
    }

    let loaded = match &args.runtime {
        Some(path) => check_runtime_file(
            path,
            absolute_runtime_path(path),
            registry_adapter::engine::load::runtime_loader(declared),
            args.environment,
            &mut report,
            &mut files,
            declared,
        )?,
        None => None,
    };
    let explicit_production_settings = |report: &Report| {
        loaded
            .as_ref()
            .zip(args.runtime.as_ref())
            .map(|(loaded, file)| {
                let file = file.to_string_lossy();
                loaded
                    .posture
                    .explicit_settings()
                    .iter()
                    .filter(|setting| {
                        !setting.pointer.as_deref().is_some_and(|pointer| {
                            report.diagnostics().iter().any(|diagnostic| {
                                diagnostic.severity == registry_platform_yaml::Severity::Error
                                    && (diagnostic.path == pointer
                                        || diagnostic
                                            .path
                                            .strip_prefix(pointer)
                                            .is_some_and(|suffix| suffix.starts_with('/')))
                            })
                        })
                    })
                    .map(|setting| {
                        registry_cli_report::ExplicitSettingLine::from_found(setting, Some(&file))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let runtime = loaded.as_ref().map(|loaded| &loaded.config);
    let hosts_payments = match &args.payments_config {
        Some(path) => {
            check_payments_config(path, declared, &mut report);
            files += 1;
            true
        }
        None => false,
    };

    // A document the reader refuses stops the composition: the pure checks
    // need parsed values. The run still reports everything the reader found.
    if report.has_errors() {
        let explicit_production_settings = explicit_production_settings(&report);
        return Ok(CheckRun {
            diagnostics: report.into_diagnostics(),
            files_checked: files,
            fixtures_checked: fixtures.len(),
            explicit_production_settings,
            project: project_string(&args.project),
            database_note: None,
        });
    }

    let (project_decoded, _) = project.expect("the project decoded");
    let (pack_decoded, pack_bytes) = pack.expect("the pack decoded");
    let project = project_decoded.value;
    let (profile, profile_bytes) = match profile {
        Some((decoded, bytes)) => (decoded.value, bytes),
        None => (
            registry_adapter::govstack::built_in_profile(&project),
            Vec::new(),
        ),
    };
    let pack = pack_decoded.value;

    let pinned = verify_digest_pins(&pack, &pack_path, &mut report, &mut files)?;
    verify_project_artifacts(&project, &project_path, &mut report, &mut files)?;
    verify_mapping_drift(&project, &project_path, &mut report);
    verify_pack_mapping_drift(&pack, &pack_path, &mut report);
    verify_entrypoints(&pack, &pack_path, &pinned, &mut report);
    verify_query_files(&pack, &pack_path, &pinned, &mut report);
    verify_graphql_operations(&pack, &pack_path, &pinned, &mut report);
    verify_project_pins(
        &project,
        &profile,
        &profile_bytes,
        &pack,
        &pack_bytes,
        &mut report,
    );

    // Compose the core's pure checks over the parsed workspace.
    let workspace = Workspace {
        profile: &profile,
        pack: &pack,
        project: &project,
        runtime,
        fixtures: &fixtures,
    };
    compose(&workspace, &project_path, &mut report);
    if !report.has_errors() {
        verify_govstack_native_replay(&project, &pack, &project_path, &mut report);
        verify_govstack_inputs(&project, &pack, &project_path, &mut report);
    }
    check_fixture_bodies(&profile, &project, &fixtures, &mut report);
    check_consultation_fixture_bodies(&project, &directory, &fixtures, &mut report);
    let database_note = runtime.and_then(|runtime| {
        let needs = project_state_needs(&profile, &project, hosts_payments);
        match registry_adapter_core::database_use(runtime.database.as_ref(), needs) {
            Err(required) => {
                report.push(required.diagnostic());
                None
            }
            Ok(registry_adapter_core::DatabaseUse::DeclaredUnused) => {
                Some(registry_adapter_core::DATABASE_UNUSED_NOTE)
            }
            Ok(_) => None,
        }
    });
    let explicit_production_settings = explicit_production_settings(&report);
    Ok(CheckRun {
        diagnostics: report.into_diagnostics(),
        files_checked: files,
        fixtures_checked: fixtures.len(),
        project: project_string(&args.project),
        explicit_production_settings,
        database_note,
    })
}

/// What a deployment of `project` keeps in PostgreSQL. `check` and
/// `provision` count every write the project binds; `adapter serve` counts
/// the writes it actually serves, which can only be fewer, so a project
/// these tools call read-only is never served as stateful.
pub(crate) fn project_state_needs(
    profile: &registry_adapter_core::AdapterProfile,
    project: &registry_adapter_core::AdapterProject,
    hosts_payments: bool,
) -> registry_adapter_core::StateNeeds {
    registry_adapter_core::StateNeeds {
        serves_write: registry_adapter_core::serves_write(
            profile,
            project
                .bindings
                .iter()
                .map(|binding| binding.operation.as_str()),
        ),
        hosts_payments,
    }
}

/// What the deployment `adapterctl provision` was told about keeps in
/// PostgreSQL: the project it serves (`PROJECT`, read with its
/// `profile.yaml` beside it or the built-in profile) and the payment
/// configuration it hosts (`--payments-config`, read and validated as
/// `adapter serve` reads it). `None` when neither was given, so the caller
/// provisions what the runtime file declares.
///
/// # Errors
///
/// Every finding about an unreadable or refused project, profile or
/// payment configuration.
pub(crate) fn deployment_state_needs(
    project: Option<&Path>,
    payments_config: Option<&Path>,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<Option<registry_adapter_core::StateNeeds>, Vec<Diagnostic>> {
    if project.is_none() && payments_config.is_none() {
        return Ok(None);
    }
    let mut report = Report::new(Vec::new());
    let mut files = 0usize;
    if let Some(path) = payments_config {
        check_payments_config(path, declared, &mut report);
    }
    let serves_write = match project {
        Some(project) => read_project_writes(project, &mut report, &mut files)
            .map_err(|failure| vec![failure.into_diagnostic()])?,
        None => Some(false),
    };
    if report.has_errors() {
        return Err(report.into_diagnostics());
    }
    Ok(
        serves_write.map(|serves_write| registry_adapter_core::StateNeeds {
            serves_write,
            hosts_payments: payments_config.is_some(),
        }),
    )
}

/// Whether `project` binds a write, read with the profile beside it or the
/// built-in profile it selects. `None` when a document did not decode; the
/// reader's findings are in `report`.
fn read_project_writes(
    project: &Path,
    report: &mut Report,
    files: &mut usize,
) -> Result<Option<bool>, CheckFailure> {
    let (project_path, directory) = resolve_project(project);
    let Some((project, _)) = read::<registry_adapter_core::AdapterProject>(
        &project_path,
        &PROJECT_FORMAT,
        report,
        files,
    )?
    else {
        return Ok(None);
    };
    let project = project.value;
    let profile = if uses_built_in_govstack(&project) {
        registry_adapter::govstack::built_in_profile(&project)
    } else {
        let profile_path = directory.join("profile.yaml");
        if !profile_path.exists() {
            return Err(CheckFailure::Io {
                path: profile_path.display().to_string(),
                source: io::Error::new(
                    io::ErrorKind::NotFound,
                    "no profile.yaml beside the project; give the project directory that holds the profile it serves",
                ),
            });
        }
        let Some((profile, _)) = read::<registry_adapter_core::AdapterProfile>(
            &profile_path,
            &PROFILE_FORMAT,
            report,
            files,
        )?
        else {
            return Ok(None);
        };
        profile.value
    };
    Ok(Some(
        project_state_needs(&profile, &project, false).serves_write,
    ))
}

/// Read the payment configuration exactly as `adapter serve` does and add
/// what it refuses to `report`.
fn check_payments_config(
    path: &Path,
    declared: registry_platform_config::DeclaredPosture,
    report: &mut Report,
) {
    let file = registry_adapter::payments::http::load_config(path, declared);
    if let Some(loaded) = &file.loaded {
        if let Err(error) = loaded
            .config
            .validate_for_check(loaded.development.as_ref())
        {
            report.push(file.error_at(
                registry_adapter::payments::config::KIND,
                error.code(),
                "/connections",
                "The payment connections were refused.",
                "Run adapterctl payments check on the file for the full findings; then retry.",
            ));
        }
    }
    for diagnostic in file.diagnostics {
        report.push(diagnostic);
    }
}

/// Verify every project-owned transformation script and public schema against
/// its digest pin. Schemas also pass the same bounded, closed, local-reference
/// checker the runtime compiler uses, so `check` cannot accept a public shape
/// startup would later refuse.
pub(crate) fn verify_project_artifacts(
    project: &registry_adapter_core::AdapterProject,
    project_path: &Path,
    report: &mut Report,
    files: &mut usize,
) -> Result<(), CheckFailure> {
    visit_project_artifacts(
        project,
        project_path,
        report,
        files,
        |artifact, bytes, report| {
            let file = artifact.file;
            let pointer = artifact.pointer();
            if sha256_uri(bytes) != artifact.digest.as_str() {
                report.push(project_artifact_finding(
                    project_path,
                    &pointer,
                    "the project artifact does not hash to its digest pin",
                    "Run adapterctl project lock after reviewing the artifact change, or restore the pinned bytes.",
                    file,
                ));
            } else if artifact.section == "schemas" {
                let valid = serde_json::from_slice(bytes)
                    .ok()
                    .and_then(|value| {
                        registry_adapter::engine::public_schema::check_public_schema(value).ok()
                    })
                    .is_some();
                if !valid {
                    report.push(project_artifact_finding(
                        project_path,
                        &pointer,
                        "the project schema is not a supported closed public JSON Schema",
                        "Use a bounded closed object schema with a versioned HTTPS $id and local references only.",
                        file,
                    ));
                }
            }
        },
    )
}

/// The same inventory positions, file boundaries and byte limits govern
/// authoring checks and lock rewrites. A nested model keeps its script's
/// list index, even when only some scripts have mappings.
pub(crate) struct ProjectArtifact<'a> {
    pub section: &'static str,
    pub index: usize,
    file: &'a str,
    digest: &'a Digest,
    limit: usize,
}

impl ProjectArtifact<'_> {
    fn pointer(&self) -> String {
        if self.section == "mapping" {
            format!("/artifacts/scripts/{}/mapping", self.index)
        } else {
            format!("/artifacts/{}/{}", self.section, self.index)
        }
    }
}

fn project_inventory(
    project: &registry_adapter_core::AdapterProject,
) -> impl Iterator<Item = ProjectArtifact<'_>> {
    let scripts = project
        .artifacts
        .scripts
        .iter()
        .enumerate()
        .map(|(index, s)| ProjectArtifact {
            section: "scripts",
            index,
            file: &s.file,
            digest: &s.digest,
            limit: SCRIPT_PROFILE.maximum_source_bytes,
        });
    let models = project
        .artifacts
        .scripts
        .iter()
        .enumerate()
        .filter_map(|(index, s)| {
            let model = s.mapping.as_ref()?;
            Some(ProjectArtifact {
                section: "mapping",
                index,
                file: &model.file,
                digest: &model.digest,
                limit: registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES,
            })
        });
    let schemas = project
        .artifacts
        .schemas
        .iter()
        .enumerate()
        .map(|(index, s)| ProjectArtifact {
            section: "schemas",
            index,
            file: &s.file,
            digest: &s.digest,
            limit: MAXIMUM_PROJECT_SCHEMA_BYTES,
        });
    scripts.chain(models).chain(schemas)
}

fn selected_mapping<'a>(
    project: &'a registry_adapter_core::AdapterProject,
    binding: &registry_adapter_core::Binding,
) -> Option<&'a registry_adapter_core::MappingPin> {
    let transform = project.binding_transforms.get(&binding.id)?;
    project
        .artifacts
        .scripts
        .get(transform.script.as_str())?
        .mapping
        .as_ref()
}

/// Resolve the reviewed model inside the project. Its script and each
/// selected schema must also stay inside the model directory. A shared
/// schema must satisfy every binding that selects it.
fn model_scopes(
    project: &registry_adapter_core::AdapterProject,
) -> BTreeMap<&str, BTreeSet<&Path>> {
    let mut scopes: BTreeMap<&str, BTreeSet<&Path>> = BTreeMap::new();
    fn directory(file: &str) -> &Path {
        Path::new(file).parent().unwrap_or_else(|| Path::new(""))
    }
    for script in project.artifacts.scripts.iter() {
        if let Some(model) = &script.mapping {
            scopes.entry(&model.file).or_default().insert(Path::new(""));
            scopes
                .entry(&script.file)
                .or_default()
                .insert(directory(&model.file));
        }
    }
    for binding in project.bindings.iter() {
        let Some(pin) = selected_mapping(project, binding) else {
            continue;
        };
        if let Some(schema) =
            binding_schema(project, binding).and_then(|id| project.artifacts.schemas.get(id))
        {
            scopes
                .entry(&schema.file)
                .or_default()
                .insert(directory(&pin.file));
        }
    }
    scopes
}

pub(crate) fn visit_project_artifacts(
    project: &registry_adapter_core::AdapterProject,
    project_path: &Path,
    report: &mut Report,
    files: &mut usize,
    mut visit: impl FnMut(&ProjectArtifact<'_>, &[u8], &mut Report),
) -> Result<(), CheckFailure> {
    // Check the whole inventory before resolving a script or schema relative
    // to a model. Lock does not compose a workspace, so it also needs the
    // core path diagnostic here. An invalid location says nothing about pins.
    if project_inventory(project)
        .any(|artifact| !registry_adapter_core::is_clean_mapping_path(artifact.file))
    {
        for diagnostic in registry_adapter_core::check_project_transform_artifacts(project) {
            if diagnostic.code == CheckCode::ProjectArtifactPath.code() {
                report.push(diagnostic);
            }
        }
        return Ok(());
    }
    let mut counted = BTreeSet::new();
    let scopes = model_scopes(project);
    let directory = project_path.parent().unwrap_or_else(|| Path::new(""));
    for artifact in project_inventory(project) {
        let file = artifact.file;
        let finding = |message: &str, action: &str| {
            project_artifact_finding(project_path, &artifact.pointer(), message, action, file)
        };
        let located = scopes
            .get(file)
            .into_iter()
            .flatten()
            .try_fold(directory.join(file), |_, scope| {
                registry_adapter::engine::artifacts::reviewed_path(directory, file, scope)
            });
        let path = match located {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                report.push(finding(
                    "the pinned project artifact is missing",
                    "Restore the file beside the project document, or remove the inventory entry.",
                ));
                continue;
            }
            Err(_) => {
                report.push(finding(
                    "the reviewed artifact is unavailable or resolves outside its directory",
                    "Keep the model inside the project and its script and schema inside the model directory.",
                ));
                continue;
            }
        };
        let bytes = match read_bounded_file(&path, artifact.limit) {
            Ok(BoundedRead::Bytes(bytes)) => bytes,
            Ok(BoundedRead::TooLarge) => {
                report.push(finding(
                    "the pinned project artifact is over its authoring bound",
                    "Reduce the reviewed artifact to the supported bound, then run adapterctl project lock.",
                ));
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                report.push(finding(
                    "the pinned project artifact is missing",
                    "Restore the file beside the project document, or remove the inventory entry.",
                ));
                continue;
            }
            Err(source) => {
                return Err(CheckFailure::Io {
                    path: path.display().to_string(),
                    source,
                })
            }
        };
        if counted.insert(path) {
            *files += 1;
        }
        visit(&artifact, &bytes, report);
    }
    Ok(())
}

fn binding_schema<'a>(
    project: &'a registry_adapter_core::AdapterProject,
    binding: &registry_adapter_core::Binding,
) -> Option<&'a str> {
    registry_adapter::govstack::consultation::ConsultationCapability::from_binding_operation(
        binding.operation.as_str(),
    )
    .and_then(|_| {
        project
            .consultation
            .as_ref()
            .and_then(|consultation| consultation.collections.get(binding.record_type.as_str()))
            .map(|collection| collection.data_schema.as_str())
    })
    .or_else(|| {
        (binding.operation.as_str() == "writable-read").then_some(())?;
        let collection = project
            .write
            .as_ref()?
            .collections
            .get(binding.record_type.as_str())?;
        collection
            .update
            .as_ref()
            .filter(|update| update.companion_read.as_ref() == Some(&binding.id))?;
        collection.read_data_schema.as_deref().or_else(|| {
            project
                .consultation
                .as_ref()
                .and_then(|consultation| consultation.collections.get(binding.record_type.as_str()))
                .map(|collection| collection.data_schema.as_str())
        })
    })
}

/// Warn for each inventoried script that carries a generated header but no
/// longer matches the mapping model it names. A handwritten script produces
/// nothing.
fn verify_mapping_drift(
    project: &registry_adapter_core::AdapterProject,
    project_path: &Path,
    report: &mut Report,
) {
    let directory = project_path.parent().unwrap_or_else(|| Path::new(""));
    for (index, entry) in project.artifacts.scripts.iter().enumerate() {
        // The checked binding verifies the captured model and script bytes.
        // Only older scripts rely on an advisory path from their header.
        if entry.mapping.is_some() || !registry_adapter_core::is_clean_mapping_path(&entry.file) {
            continue;
        }
        let pointer = format!("/artifacts/scripts/{index}");
        if let Some(warning) =
            crate::mapping::script_drift(&directory.join(&entry.file), directory, &pointer)
        {
            report.push(warning);
        }
    }
}

/// Verify the selected transforms before checking table usage. A model
/// simply listed in the inventory must not hide a genuinely unused table.
pub(crate) fn compose(workspace: &Workspace<'_>, project_path: &Path, report: &mut Report) {
    let project = workspace.project;
    let bound = project.bindings.iter().any(|binding| {
        selected_mapping(project, binding).is_some() && binding_schema(project, binding).is_some()
    });
    let tables = if !bound {
        Some(BTreeSet::new())
    } else if report.has_errors() {
        None
    } else {
        verify_govstack_transforms(project, workspace.pack, project_path, report)
    };
    let findings = if let Some(tables) = tables {
        let references = tables.iter().map(String::as_str).collect::<Vec<_>>();
        check_workspace_with_mappings(workspace, &references)
    } else {
        registry_adapter_core::check_workspace_structure(workspace)
    };
    let paths_reported = report
        .diagnostics()
        .iter()
        .any(|d| d.code == CheckCode::ProjectArtifactPath.code());
    for finding in findings {
        if !paths_reported || finding.code != CheckCode::ProjectArtifactPath.code() {
            report.push(finding);
        }
    }
    if !bound && !report.has_errors() {
        let _ = verify_govstack_transforms(project, workspace.pack, project_path, report);
    }
}

/// Compile every selected fixed GovStack transformation from the exact pinned
/// project closure. Read projections and Write ingress use their owning engine
/// compilers, so `check`, `compile`, and runtime startup admit the same code.
/// Only a failed mapping makes table usage unknown. Other transforms cannot
/// reference these tables through a reviewed mapping.
fn verify_govstack_transforms(
    project: &registry_adapter_core::AdapterProject,
    pack: &registry_adapter_core::AdapterPack,
    project_path: &Path,
    report: &mut Report,
) -> Option<BTreeSet<String>> {
    let mut tables = BTreeSet::new();
    if project.consultation.is_none() && project.write.is_none() {
        return Some(tables);
    }
    let mut usage_known = true;
    let directory = project_path.parent().unwrap_or_else(|| Path::new(""));
    for binding in project.bindings.iter() {
        let output_schema = binding_schema(project, binding);
        let valid = if let Some(data_schema) = output_schema {
            registry_adapter::engine::project_transform::CompiledProjectTransform::compile_with_tables(
                project,
                binding.id.as_str(),
                data_schema,
                directory,
                &pack.code_maps,
            )
            .inspect(|compiled| {
                tables.extend(compiled.code_map_ids().into_iter().map(str::to_owned));
            })
            .is_ok()
        } else if matches!(binding.operation.as_str(), "create" | "update") {
            let selected = project
                .write
                .as_ref()
                .and_then(|write| write.collections.get(binding.record_type.as_str()))
                .is_some_and(|collection| match binding.operation.as_str() {
                    "create" => collection.create.is_some(),
                    "update" => collection.update.is_some(),
                    _ => false,
                });
            !selected
                || registry_adapter::engine::inbound_transform::CompiledProjectInputTransform::compile_from_directory(
                    project,
                    binding.id.as_str(),
                    directory,
                )
                .is_ok()
        } else {
            continue;
        };
        if valid {
            continue;
        }
        if output_schema.is_some() && selected_mapping(project, binding).is_some() {
            usage_known = false;
        }
        let mut diagnostic = finding(
            CheckCode::ProjectTransformUncompilable,
            &format!("/bindingTransforms/{}", binding.id.as_str()),
            "the fixed GovStack binding transformation cannot be compiled from its pinned project closure",
            "Restore the reviewed script and schema bytes, select their inventoried ids, and name an entrypoint with exactly one source parameter.",
        );
        diagnostic.source = Some(registry_platform_yaml::Source {
            file: project_path.display().to_string(),
            line: None,
            column: None,
        });
        report.push(diagnostic);
    }
    usage_known.then_some(tables)
}

/// Verify the exact source-native replay form selected by each fixed Write
/// binding. This is the same pure compiler runtime startup uses, after the
/// selected route template has been instantiated with the project values.
pub(crate) fn verify_govstack_native_replay(
    project: &registry_adapter_core::AdapterProject,
    pack: &registry_adapter_core::AdapterPack,
    project_path: &Path,
    report: &mut Report,
) {
    let Some(write) = project.write.as_ref() else {
        return;
    };
    for (index, binding) in project.bindings.iter().enumerate() {
        let selected = write
            .collections
            .get(binding.record_type.as_str())
            .is_some_and(|collection| match binding.operation.as_str() {
                "create" => collection.create.is_some(),
                "update" => collection.update.is_some(),
                _ => false,
            });
        if !selected {
            continue;
        }
        let Some(templated) = project.templated_routes.get(binding.route.as_str()) else {
            continue;
        };
        let Some(template) = pack.route_templates.get(templated.route_template.as_str()) else {
            continue;
        };
        let valid = registry_adapter::engine::load::instantiate(template, &templated.parameters)
            .and_then(|steps| {
                registry_adapter::engine::target::validate_source_native_replay_plan(
                    &steps,
                    pack,
                    registry_adapter::engine::target::SourceNativeReplayPlan::ExactKeyedSinglePost,
                )
            })
            .is_ok();
        if valid {
            continue;
        }
        let mut diagnostic = finding(
            CheckCode::ProjectWriteBindingInvalid,
            &format!("/bindings/{index}"),
            "the fixed Write binding is incompatible with exact keyed source-native replay",
            "Use one exact-keyed idempotent consumer around deterministic preparation and one source-idempotent POST.",
        );
        diagnostic.source = Some(registry_platform_yaml::Source {
            file: project_path.display().to_string(),
            line: None,
            column: None,
        });
        report.push(diagnostic);
    }
}

/// Refuse a fixed GovStack read unless the runtime can capture its complete
/// input and map every name to the selected source route's declared inputs and
/// comparison support. This includes supporting reads selected by Write.
pub(crate) fn verify_govstack_inputs(
    project: &registry_adapter_core::AdapterProject,
    pack: &registry_adapter_core::AdapterPack,
    project_path: &Path,
    report: &mut Report,
) {
    let directory = project_path.parent().unwrap_or_else(|| Path::new(""));
    for (index, binding) in project.bindings.iter().enumerate() {
        let ordinary = registry_adapter::govstack::consultation::ConsultationCapability::from_binding_operation(
            binding.operation.as_str(),
        );
        let writable_read = (binding.operation.as_str() == "writable-read")
            .then(|| {
                project
                    .write
                    .as_ref()?
                    .collections
                    .get(binding.record_type.as_str())?
                    .update
                    .as_ref()
                    .filter(|update| update.companion_read.as_ref() == Some(&binding.id))?;
                Some(registry_adapter::govstack::consultation::ConsultationCapability::Retrieve)
            })
            .flatten();
        let (capability, selected) = if let Some(capability) = ordinary {
            let Some(collection) = project.consultation.as_ref().and_then(|consultation| {
                consultation.collections.get(binding.record_type.as_str())
            }) else {
                continue;
            };
            let selected = match capability {
                registry_adapter::govstack::consultation::ConsultationCapability::Lookup => {
                    collection.lookup.as_ref().map(|lookup| {
                        (
                            &lookup.input_schema,
                            registry_adapter::engine::load::TargetInputShape::ReadOne,
                        )
                    })
                }
                registry_adapter::govstack::consultation::ConsultationCapability::Search => {
                    collection.search.as_ref().map(|search| {
                        (
                            &search.input_schema,
                            registry_adapter::engine::load::TargetInputShape::ReadPageEquality,
                        )
                    })
                }
                registry_adapter::govstack::consultation::ConsultationCapability::Retrieve
                | registry_adapter::govstack::consultation::ConsultationCapability::List => None,
            };
            (capability, selected)
        } else if let Some(capability) = writable_read {
            (capability, None)
        } else {
            continue;
        };
        let incompatible = |report: &mut Report| {
            let mut diagnostic = finding(
                CheckCode::ProjectConsultationInputIncompatible,
                &format!("/bindings/{index}"),
                "the fixed GovStack read capability is incompatible with the selected source route",
                "Bind a route template with declared readSupport; use exactly one source input for Retrieve, none for List, matching inputs for Lookup, or equality-capable inputs for Search.",
            );
            diagnostic.source = Some(registry_platform_yaml::Source {
                file: project_path.display().to_string(),
                line: None,
                column: None,
            });
            report.push(diagnostic);
        };
        let Some(templated) = project.templated_routes.get(binding.route.as_str()) else {
            if pack.routes.get(binding.route.as_str()).is_some() {
                incompatible(report);
            }
            continue;
        };
        let Some(template) = pack.route_templates.get(templated.route_template.as_str()) else {
            continue;
        };
        let Some(support) = template.read_support.as_ref() else {
            incompatible(report);
            continue;
        };
        if registry_adapter::govstack::consultation::source_input(capability, support).is_none() {
            incompatible(report);
            continue;
        }
        let Some((schema_id, shape)) = selected else {
            continue;
        };
        if registry_adapter::engine::load::compile_target_input_filters(
            project,
            schema_id.as_str(),
            support,
            shape,
            directory,
        )
        .is_ok()
        {
            continue;
        }
        let mut diagnostic = finding(
            CheckCode::ProjectConsultationInputIncompatible,
            &format!("/bindings/{index}"),
            "the Consultation input schema is incompatible with the selected source route",
            "Use a non-empty closed object whose properties are all required supported scalar types, and match every property to a source input (Search inputs require equality support).",
        );
        diagnostic.source = Some(registry_platform_yaml::Source {
            file: project_path.display().to_string(),
            line: None,
            column: None,
        });
        report.push(diagnostic);
    }
}

fn project_artifact_finding(
    project_path: &Path,
    pointer: &str,
    message: &str,
    action: &str,
    artifact_path: &str,
) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(
        "adapter.project.digest-pin-required",
        pointer,
        message,
        action,
    );
    diagnostic.source = Some(registry_platform_yaml::Source {
        file: format!("{} ({artifact_path})", project_path.display()),
        line: None,
        column: None,
    });
    diagnostic
}

fn project_string(path: &Path) -> String {
    path.display().to_string()
}

/// Resolve the project argument: a directory means `project.yaml` inside
/// it, anything else is the `project.yaml` path itself. The pair is
/// (project file, directory beside which every other artifact lives).
pub(crate) fn resolve_project(project: &Path) -> (PathBuf, PathBuf) {
    if project.is_dir() {
        let directory = project.to_path_buf();
        (directory.join("project.yaml"), directory)
    } else {
        let directory = project.parent().map(Path::to_path_buf).unwrap_or_default();
        (project.to_path_buf(), directory)
    }
}

/// Read and decode one document, folding a reader refusal into `report` and
/// counting the file as checked either way. `None` means the reader refused.
/// The bytes come back with the decode so the pin checks hash the file as
/// read, not a second read of it.
/// One read's outcome: the decoded document with the bytes it was read
/// from, or `None` when the reader refused the document.
type DecodedFile<T> = Option<(Decoded<T>, Vec<u8>)>;

pub(crate) fn read<T: serde::de::DeserializeOwned>(
    path: &Path,
    format: &FormatSpec<'static>,
    report: &mut Report,
    files: &mut usize,
) -> Result<DecodedFile<T>, CheckFailure> {
    let shown = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|source| CheckFailure::Io {
        path: shown.clone(),
        source,
    })?;
    *files += 1;
    // Authored files are reviewed and packaged as written: an environment
    // expression in one is refused where it is written, never filled
    // (CFG-SEC-2). Substitution belongs to the operator runtime, which this
    // command reads through the shared loader instead.
    let mut hook = AuthoredExpressions;
    let decoded = Reader::new(shown)
        .with_hook(&mut hook)
        .decode::<T>(&bytes, &Expect::one(format));
    match decoded {
        Ok(decoded) => {
            for warning in decoded.document.warnings().into_diagnostics() {
                report.push(warning);
            }
            Ok(Some((decoded, bytes)))
        }
        Err(refused) => {
            report.extend(refused);
            Ok(None)
        }
    }
}

/// Drop `.` components lexically, keeping symlinks and `..` components
/// visible to the runtime loader.
pub(crate) fn absolute_runtime_path(path: &Path) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        Ok(path.to_owned())
    } else {
        std::path::absolute(path)
    }
}

/// Every finding names the file as the loader read it. Report the caller's
/// spelling for runtime locations, leaving remedies and companion files alone.
pub(crate) fn restore_runtime_path(diagnostics: &mut [Diagnostic], absolute: &Path, path: &Path) {
    let named = absolute.to_string_lossy();
    let rewrite = |file: &mut String| {
        if Path::new(file) == Path::new(named.as_ref()) {
            *file = path.display().to_string();
        }
    };
    for diagnostic in diagnostics {
        if let Some(source) = &mut diagnostic.source {
            rewrite(&mut source.file);
        }
        for related in &mut diagnostic.related {
            rewrite(&mut related.file);
        }
    }
}

/// Read and decode the operator runtime configuration the way the runtime
/// reads it: through the shared loader, whose envelope, byte, and path rules
/// the served runtime also enforces (CFG-CHECK-1). With `substitute`,
/// `${NAME}` expressions are filled from the process environment and every
/// value is checked; without it, each expression is checked by syntax and
/// position only, and a value it would fill is replaced whole by a stand-in
/// so the members around it still decode. A file the loader cannot read is
/// an environment failure; one it refuses is reported.
pub(crate) fn read_runtime_in_posture(
    path: &Path,
    substitute: bool,
    report: &mut Report,
    files: &mut usize,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<Option<registry_adapter_core::AdapterRuntimeConfig>, CheckFailure> {
    load_runtime_for_check(path, substitute, report, files, declared)
        .map(|loaded| loaded.map(|loaded| loaded.config))
}

type LoadedRuntime =
    registry_platform_config::LoadedRuntimeConfig<registry_adapter_core::AdapterRuntimeConfig>;

pub(crate) fn load_runtime_for_check(
    path: &Path,
    substitute: bool,
    report: &mut Report,
    files: &mut usize,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<Option<LoadedRuntime>, CheckFailure> {
    // Verification and identity generation accept aliased directories.
    // Use their canonical form for the loader and report the caller's path.
    let loader = RuntimeConfigLoader::new(
        RuntimeEnvelope {
            api_version: ADAPTER_RUNTIME_API_VERSION,
            kind: ADAPTER_RUNTIME_KIND,
        },
        declared,
    )
    .removed_keys(registry_adapter_core::ADAPTER_FACADE_REMOVED_KEYS);
    check_runtime_file(
        path,
        std::fs::canonicalize(path),
        loader,
        substitute,
        report,
        files,
        declared,
    )
}

fn check_runtime_file(
    path: &Path,
    absolute: io::Result<PathBuf>,
    loader: RuntimeConfigLoader,
    substitute: bool,
    report: &mut Report,
    files: &mut usize,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<Option<LoadedRuntime>, CheckFailure> {
    let shown = path.display().to_string();
    let absolute = absolute.map_err(|source| CheckFailure::Io {
        path: shown.clone(),
        source,
    })?;
    let mut check = loader.check_offline::<registry_adapter_core::AdapterRuntimeConfig>(
        &absolute,
        substitute,
        |pointer| {
            if pointer == "/authentication/callContext/trustDomain"
                || (pointer.starts_with("/oidc/issuers/") && pointer.ends_with("/issuer"))
            {
                "https://deferred.invalid"
            } else if pointer == "/authentication/callContext/jwksSource/type" {
                "static"
            } else if pointer == "/audit/path" {
                // The audit path rules need the substituted text; a deferred
                // path stands in as one they accept.
                "/deferred/audit.jsonl"
            } else {
                DEFAULT_STAND_IN
            }
        },
    );
    *files += 1;
    if check.unavailable {
        // The loader's own finding names what refused the read; the command
        // reports it as the environment failure every other unreadable file
        // takes.
        let reason = check
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == registry_platform_config::UNAVAILABLE_CODE)
            .map(|diagnostic| diagnostic.message.clone())
            .unwrap_or_else(|| "the runtime configuration could not be read".to_owned());
        return Err(CheckFailure::Io {
            path: shown,
            source: io::Error::other(reason),
        });
    }
    let first = report.diagnostics().len();
    if let Some(loaded) = &check.loaded {
        let issuers = &loaded.config.oidc.set;
        let diagnostics = issuers
            .check_file("/oidc/issuers", &check, ADAPTER_RUNTIME_KIND)
            .into_iter()
            .chain(issuers.check_one_audience_file(
                "/oidc/issuers",
                "published effective contract",
                &check,
                ADAPTER_RUNTIME_KIND,
            ))
            .chain(loaded.config.check_call_context_provider(&check))
            .chain(loaded.config.check_listener(&check))
            .chain(loaded.config.check_database_references(&check));
        for diagnostic in diagnostics {
            report.push(diagnostic);
        }
    }
    for diagnostic in check.diagnostics.drain(..) {
        report.push(diagnostic);
    }
    restore_runtime_path(&mut report.diagnostics_mut()[first..], &absolute, path);
    if let Some(loaded) = &check.loaded {
        let mut endpoints = registry_platform_config::PostureReport::new(declared);
        registry_adapter_core::record_endpoint_posture(&loaded.config.endpoints, &mut endpoints);
        let positioned = endpoints
            .explicit_settings()
            .iter()
            .map(|setting| {
                let mut setting = setting.clone();
                if let Some(pointer) = &setting.pointer {
                    let source = check
                        .error_at(ADAPTER_RUNTIME_KIND, setting.setting.code, pointer, "", "")
                        .source;
                    if let Some(source) = source {
                        setting.position = source.line.zip(source.column).map(|(line, column)| {
                            registry_platform_yaml::Position { line, column }
                        });
                    }
                }
                setting
            })
            .collect::<Vec<_>>();
        if let Some(loaded) = &mut check.loaded {
            for setting in positioned {
                loaded.posture.record_explicit(setting);
            }
        }
    }
    Ok(check.loaded)
}

/// The fixture files of a project directory, in file-name order. A missing
/// `fixtures/` directory means no fixtures; a directory that cannot be
/// read is an environment failure, never a silently empty fixture set.
pub(crate) fn discovered_fixtures(directory: &Path) -> Result<Vec<PathBuf>, CheckFailure> {
    let fixtures = directory.join("fixtures");
    let entries = match std::fs::read_dir(&fixtures) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(CheckFailure::Io {
                path: fixtures.display().to_string(),
                source,
            })
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CheckFailure::Io {
            path: fixtures.display().to_string(),
            source,
        })?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "yaml")
        {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

/// Verify every script and query-file inventory entry against the bytes on
/// disk beside the pack document (CFG-EMBED-1). A missing or altered file
/// refuses with the pack's digest-pin code; the pack is incomplete as
/// authored, which is a refusal, not an environment failure. Returns the
/// bytes each read accepted, so the entrypoint compile reuses one read.
pub(crate) fn verify_digest_pins(
    pack: &registry_adapter_core::AdapterPack,
    pack_path: &Path,
    report: &mut Report,
    files: &mut usize,
) -> Result<BTreeMap<PathBuf, Vec<u8>>, CheckFailure> {
    let mut pinned = BTreeMap::new();
    let mut counted: BTreeSet<PathBuf> = BTreeSet::new();
    verify_inventory(
        &pack.scripts,
        "/scripts",
        pack_path,
        &mut counted,
        &mut pinned,
        report,
        files,
    )?;
    verify_inventory(
        &pack.query_files,
        "/queryFiles",
        pack_path,
        &mut counted,
        &mut pinned,
        report,
        files,
    )?;
    Ok(pinned)
}

/// Verify one inventory list. A file two entries name is still read once,
/// so the file count stays the count of files actually read.
#[allow(clippy::too_many_arguments)]
fn verify_inventory(
    entries: &registry_platform_yaml::UniqueList<registry_adapter_core::ScriptReference>,
    pointer: &str,
    pack_path: &Path,
    counted: &mut BTreeSet<PathBuf>,
    pinned: &mut BTreeMap<PathBuf, Vec<u8>>,
    report: &mut Report,
    files: &mut usize,
) -> Result<(), CheckFailure> {
    for (index, script) in entries.iter().enumerate() {
        let path = pack_path
            .parent()
            .map(|directory| directory.join(&script.path))
            .unwrap_or_else(|| PathBuf::from(&script.path));
        let pointer = format!("{pointer}/{index}");
        let bytes = match read_bounded_file(&path, SCRIPT_PROFILE.maximum_source_bytes) {
            Ok(BoundedRead::Bytes(bytes)) => bytes,
            Ok(BoundedRead::TooLarge) => {
                report.push(pin_finding(
                    pack_path,
                    &pointer,
                    "the pinned file is over the authoring bound",
                    "Reduce the governed file to the supported source bound, then update its sha256 digest pin.",
                    &script.path,
                ));
                continue;
            }
            Err(_) => {
                report.push(pin_finding(
                    pack_path,
                    &pointer,
                    "the pinned file is missing",
                    "Restore the file beside the pack document, or update its sha256 digest pin.",
                    &script.path,
                ));
                continue;
            }
        };
        if counted.insert(path.clone()) {
            *files += 1;
        }
        if sha256_uri(&bytes) != script.digest.as_str() {
            report.push(pin_finding(
                pack_path,
                &pointer,
                "the file does not hash to its digest pin",
                "Run adapterctl project lock to repin the inventory digest pins from the files beside the pack document, or restore the file as pinned.",
                &script.path,
            ));
        }
        pinned.insert(path, bytes);
    }
    Ok(())
}

pub(crate) enum BoundedRead {
    Bytes(Vec<u8>),
    TooLarge,
}

/// Read no more than the governed source ceiling plus one sentinel byte.
/// Metadata rejects an already oversized file before any content read.
pub(crate) fn read_bounded_file(path: &Path, limit: usize) -> io::Result<BoundedRead> {
    let file = File::open(path)?;
    let length = file.metadata()?.len();
    if length > limit as u64 {
        return Ok(BoundedRead::TooLarge);
    }
    let mut bytes = Vec::with_capacity(limit.min(length as usize));
    file.take(limit.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        Ok(BoundedRead::TooLarge)
    } else {
        Ok(BoundedRead::Bytes(bytes))
    }
}

/// Warn for each script the pack inventories that carries a generated header
/// but no longer matches the mapping model it names. The pack document owns
/// its scripts, so the model must lie inside the pack's directory. A
/// handwritten script produces nothing.
pub(crate) fn verify_pack_mapping_drift(
    pack: &registry_adapter_core::AdapterPack,
    pack_path: &Path,
    report: &mut Report,
) {
    let directory = pack_path.parent().unwrap_or_else(|| Path::new(""));
    for (index, entry) in pack.scripts.iter().enumerate() {
        let pointer = format!("/scripts/{index}");
        if let Some(warning) =
            crate::mapping::script_drift(&directory.join(&entry.path), directory, &pointer)
        {
            report.push(warning);
        }
    }
}

/// Compile every Rhai entrypoint the pack's routes and route templates
/// reference, over the bytes the digest pins accepted (CFG-EMBED-1). Core
/// owns the exhaustive walk ([`script_references`]); a site whose file the
/// pins refused is already reported there and compiles nowhere.
pub(crate) fn verify_entrypoints(
    pack: &registry_adapter_core::AdapterPack,
    pack_path: &Path,
    pinned: &BTreeMap<PathBuf, Vec<u8>>,
    report: &mut Report,
) {
    let directory = pack_path.parent();
    let resolve = |file: &str| match directory {
        Some(directory) => directory.join(file),
        None => PathBuf::from(file),
    };
    for site in script_references(pack) {
        let bytes = match pinned.get(&resolve(&site.file)) {
            Some(bytes) => bytes,
            None => continue,
        };
        let source = match std::str::from_utf8(bytes) {
            Ok(source) => source,
            Err(_) => {
                report.push(uncompilable_finding(
                    pack_path,
                    &site,
                    "the pinned script is not UTF-8 text",
                    None,
                ));
                continue;
            }
        };
        match compile_entrypoint(
            &SCRIPT_PROFILE,
            source,
            &site.entrypoint,
            &[site.role.arity()],
        ) {
            Ok(ast) => {
                // The exchange slots pass one read-only exchange map, and
                // the ABI names its parameter; the
                // aggregation slots are positional and name nothing.
                if site.role.arity() == 1
                    && entrypoint_parameters(&ast, &site.entrypoint) != ["exchange"]
                {
                    report.push(entrypoint_parameter_finding(pack_path, &site));
                }
            }
            Err(RhaiCompileError::SourceBound) => {
                report.push(uncompilable_finding(
                    pack_path,
                    &site,
                    "the script exceeds the compile source bound",
                    None,
                ));
            }
            Err(RhaiCompileError::Parse(position)) => {
                let position = (position.line(), position.position());
                report.push(uncompilable_finding(
                    pack_path,
                    &site,
                    "the script does not parse",
                    Some(position),
                ));
            }
            Err(RhaiCompileError::Entrypoint) => {
                report.push(uncompilable_finding(
                    pack_path,
                    &site,
                    "the script does not declare exactly one public function under the entrypoint name at the parameter count the slot calls it with",
                    None,
                ));
            }
        }
    }
}

/// Parse every query-file inventory entry the pack pins (CFG-ID-6). A
/// file no GraphQL parser accepts refuses at its inventory entry; the
/// parser's own message quotes the document, so the finding carries only
/// a fixed description and the file's location (CFG-SEC-3). A file the
/// digest pins refused is already reported there and parses nowhere.
pub(crate) fn verify_query_files(
    pack: &registry_adapter_core::AdapterPack,
    pack_path: &Path,
    pinned: &BTreeMap<PathBuf, Vec<u8>>,
    report: &mut Report,
) {
    let directory = pack_path.parent();
    let resolve = |file: &str| match directory {
        Some(directory) => directory.join(file),
        None => PathBuf::from(file),
    };
    for (index, file) in pack.query_files.iter().enumerate() {
        let parses = pinned
            .get(&resolve(&file.path))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|source| graphql_parser::parse_query::<&str>(source).ok())
            .is_some();
        if parses {
            continue;
        }
        let mut diagnostic = finding(
            CheckCode::PackGraphQlQueryInvalid,
            &format!("/queryFiles/{index}"),
            "the pinned query file does not parse as a GraphQL document",
            "Repair the query file beside the pack so it parses as a GraphQL document, or update its digest pin.",
        );
        diagnostic.source = Some(registry_platform_yaml::Source {
            file: format!("{} ({})", pack_path.display(), file.path),
            line: None,
            column: None,
        });
        report.push(diagnostic);
    }
}

/// Verify every graphql endpoint's named operation against the operations
/// its pinned query file declares (CFG-ID-6). Each file parses once; a
/// file that does not parse is already refused at its inventory entry.
/// The parsed operation name and kind used to compare each endpoint's
/// reviewed declaration with the pinned query file's actual operation.
type ParsedGraphQlOperation<'a> = (&'a str, Option<registry_adapter_core::GraphQlOperationKind>);

pub(crate) fn verify_graphql_operations(
    pack: &registry_adapter_core::AdapterPack,
    pack_path: &Path,
    pinned: &BTreeMap<PathBuf, Vec<u8>>,
    report: &mut Report,
) {
    let directory = pack_path.parent();
    let resolve = |file: &str| match directory {
        Some(directory) => directory.join(file),
        None => PathBuf::from(file),
    };
    let mut declared: BTreeMap<&str, Option<Vec<ParsedGraphQlOperation<'_>>>> = BTreeMap::new();
    for file in pack.query_files.iter().map(|file| file.path.as_str()) {
        if declared.contains_key(file) {
            continue;
        }
        let names = pinned
            .get(&resolve(file))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|source| graphql_parser::parse_query::<&str>(source).ok())
            .map(document_operations);
        declared.insert(file, names);
    }
    for (index, endpoint) in pack.endpoints.iter().enumerate() {
        if endpoint.component != registry_adapter_core::ComponentKind::GraphQl {
            continue;
        }
        let (Some(operation_name), Some(query_file)) =
            (&endpoint.operation_name, &endpoint.query_file)
        else {
            continue;
        };
        let Some(Some(operations)) = declared.get(query_file.as_str()) else {
            continue;
        };
        let Some((_, actual_kind)) = operations
            .iter()
            .find(|(name, _)| *name == operation_name.as_str())
        else {
            let mut diagnostic = finding(
                CheckCode::PackGraphQlOperationUnknown,
                &format!("/endpoints/{index}/operationName"),
                "the endpoint names an operation its query file does not declare",
                "Name an operation the endpoint's query file declares, or declare the operation in the file.",
            );
            diagnostic.source = Some(registry_platform_yaml::Source {
                file: pack_path.display().to_string(),
                line: None,
                column: None,
            });
            report.push(diagnostic);
            continue;
        };
        for (operation_index, operation) in endpoint.operations.iter().enumerate() {
            if operation.graphql.is_none() || operation.graphql == *actual_kind {
                continue;
            }
            let mut diagnostic = finding(
                CheckCode::PackGraphQlOperationKindMismatch,
                &format!("/endpoints/{index}/operations/{operation_index}/graphql"),
                "the declared GraphQL kind does not match the endpoint's pinned operation",
                "Declare query for a pinned query operation and mutation for a pinned mutation operation.",
            );
            diagnostic.source = Some(registry_platform_yaml::Source {
                file: pack_path.display().to_string(),
                line: None,
                column: None,
            });
            report.push(diagnostic);
        }
    }
}

/// The names of the named operations a parsed query document declares.
/// Anonymous selection sets and fragment definitions name no operation
/// and match nothing.
fn document_operations<'a>(
    document: graphql_parser::query::Document<'a, &'a str>,
) -> Vec<ParsedGraphQlOperation<'a>> {
    let mut operations = Vec::new();
    for definition in &document.definitions {
        match definition {
            graphql_parser::query::Definition::Operation(
                graphql_parser::query::OperationDefinition::Query(operation),
            ) => operations.extend(operation.name.map(|name| {
                (
                    name,
                    Some(registry_adapter_core::GraphQlOperationKind::Query),
                )
            })),
            graphql_parser::query::Definition::Operation(
                graphql_parser::query::OperationDefinition::Mutation(operation),
            ) => operations.extend(operation.name.map(|name| {
                (
                    name,
                    Some(registry_adapter_core::GraphQlOperationKind::Mutation),
                )
            })),
            graphql_parser::query::Definition::Operation(
                graphql_parser::query::OperationDefinition::Subscription(operation),
            ) => operations.extend(operation.name.map(|name| (name, None))),
            graphql_parser::query::Definition::Operation(
                graphql_parser::query::OperationDefinition::SelectionSet(_),
            )
            | graphql_parser::query::Definition::Fragment(_) => {}
        }
    }
    operations
}

/// The compile finding for one script site. The message names the rule,
/// never a file's contents (CFG-SEC-3).
fn uncompilable_finding(
    pack_path: &Path,
    site: &ScriptSite,
    message: &str,
    position: Option<(Option<usize>, Option<usize>)>,
) -> Diagnostic {
    let mut diagnostic = finding(
        CheckCode::PackScriptUncompilable,
        &site.path,
        message,
        "Repair the script beside the pack so it parses and declares exactly one public entrypoint function at the parameter count the slot calls it with.",
    );
    diagnostic.source = Some(registry_platform_yaml::Source {
        file: format!("{} ({})", pack_path.display(), site.file),
        line: position.and_then(|(line, _)| line),
        column: position.and_then(|(_, column)| column),
    });
    diagnostic
}

/// The signature finding for one compiled exchange-slot entrypoint. The
/// message names the rule, never the author's own spelling (CFG-SEC-3):
/// the parameter name the ABI requires is the contract, the one the
/// script used is not quoted.
fn entrypoint_parameter_finding(pack_path: &Path, site: &ScriptSite) -> Diagnostic {
    let mut diagnostic = finding(
        CheckCode::PackEntrypointParameter,
        &site.path,
        "the entrypoint's parameter is not the exchange the slot passes",
        "Name the entrypoint's one parameter exchange: the slot passes one read-only exchange map carrying the body, the headers, and the properties.",
    );
    diagnostic.source = Some(registry_platform_yaml::Source {
        file: format!("{} ({})", pack_path.display(), site.file),
        line: None,
        column: None,
    });
    diagnostic
}

/// The digest-pin finding for one inventory entry. The message names the
/// rule and the inventory path, never a file's contents (CFG-SEC-3); the
/// remedy is the caller's, because a missing file can only be restored
/// while a stale pin is what `project lock` exists to rewrite.
pub(crate) fn pin_finding(
    pack_path: &Path,
    pointer: &str,
    message: &str,
    action: &str,
    script_path: &str,
) -> Diagnostic {
    let mut diagnostic = finding(CheckCode::PackDigestPinRequired, pointer, message, action);
    diagnostic.source = Some(registry_platform_yaml::Source {
        file: format!("{} ({script_path})", pack_path.display()),
        line: None,
        column: None,
    });
    diagnostic
}

/// Verify the versions and digests the project pins for its profile and
/// pack against the artifacts as read (CFG-ID-4). Core owns the
/// comparison; this command owns the hashing of the bytes it already read.
pub(crate) fn verify_project_pins(
    project: &registry_adapter_core::AdapterProject,
    profile: &registry_adapter_core::AdapterProfile,
    profile_bytes: &[u8],
    pack: &registry_adapter_core::AdapterPack,
    pack_bytes: &[u8],
    report: &mut Report,
) {
    for diagnostic in check_project_pins(
        project,
        &profile.version,
        &digest_of(profile_bytes),
        &pack.version,
        &digest_of(pack_bytes),
    ) {
        report.push(diagnostic);
    }
}

/// The sha256 digest of one artifact's bytes, in the pinned uri form.
pub(crate) fn digest_of(bytes: &[u8]) -> Digest {
    Digest::new(sha256_uri(bytes)).expect("a computed sha256 uri is a valid digest")
}

pub(crate) fn uses_built_in_govstack(project: &registry_adapter_core::AdapterProject) -> bool {
    project.profile.is_none() && (project.consultation.is_some() || project.write.is_some())
}

/// Check every fixture entry's expected facade response body against the
/// schema its expected status selects: the operation's derived result
/// schema for a 2xx status, the profile's derived problem envelope for any
/// other. A problem expectation carries no body: its class and
/// code resolve in the core fixture checks. Core owns the derivation and
/// the check; a derivation fault is already reported by the workspace
/// check, so an entry whose schema cannot derive checks no body here.
pub(crate) fn check_fixture_bodies(
    profile: &registry_adapter_core::AdapterProfile,
    project: &registry_adapter_core::AdapterProject,
    fixtures: &[registry_adapter_core::AdapterFixture],
    report: &mut Report,
) {
    if project.consultation.is_some() || project.write.is_some() {
        return;
    }
    // The workspace check derives every envelope once (core's
    // check_envelope_derivation) and reports each derivation fault as a
    // named adapter.profile finding, so the entry check runs only over
    // schemas that derived, never over a stand-in that would invent
    // findings. An expected status of 2xx validates against the operation's
    // result schema, any other against the profile's problem envelope, and
    // the selection is the core check's.
    let problem = derive_problem_envelope_schema(profile);
    for fixture in fixtures {
        for (entry_index, entry) in fixture.entries.iter().enumerate() {
            let is_result = match &entry.expected {
                registry_adapter_core::ExpectedFacade::Response { status, .. } => {
                    (200..=299).contains(&status.get())
                }
                registry_adapter_core::ExpectedFacade::Problem { .. } => continue,
            };
            let result_schema = match derive_operation_result_schema(
                profile,
                project,
                entry.facade_request.operation.as_str(),
            ) {
                Ok(schema) => schema,
                Err(_) => continue,
            };
            if !is_result && problem.is_err() {
                continue;
            }
            // A 2xx expected status never consults the problem schema; the
            // never-true stand-in keeps one call site while the envelope has
            // not derived.
            let stand_in = Value::Bool(false);
            let problem_schema = problem.as_ref().unwrap_or(&stand_in);
            for diagnostic in check_fixture_expected_response(
                entry_index,
                &entry.expected,
                &result_schema,
                problem_schema,
            ) {
                report.push(diagnostic);
            }
        }
    }
}

/// Validate Consultation fixture results against the selected collection's
/// exact project-owned data schema and the fixed Record or RecordPage wrapper.
/// This replaces the legacy flat `recordTypes.fields` projection for the
/// built-in facade without weakening generic profile fixture checks.
pub(crate) fn check_consultation_fixture_bodies(
    project: &registry_adapter_core::AdapterProject,
    project_directory: &Path,
    fixtures: &[registry_adapter_core::AdapterFixture],
    report: &mut Report,
) {
    let Some(consultation) = project.consultation.as_ref() else {
        return;
    };
    let mut schemas = BTreeMap::new();
    for collection in consultation.collections.iter() {
        if schemas.contains_key(collection.data_schema.as_str()) {
            continue;
        }
        let Some(declared) = project
            .artifacts
            .schemas
            .get(collection.data_schema.as_str())
        else {
            continue;
        };
        if let Ok(compiled) =
            registry_adapter::engine::project_transform::compile_project_schema_from_directory(
                declared,
                project_directory,
            )
        {
            schemas.insert(collection.data_schema.as_str().to_owned(), compiled);
        }
    }
    for (fixture_index, fixture) in fixtures.iter().enumerate() {
        for (entry_index, entry) in fixture.entries.iter().enumerate() {
            let registry_adapter_core::ExpectedFacade::Response {
                status,
                body: Some(body),
                ..
            } = &entry.expected
            else {
                continue;
            };
            if !(200..=299).contains(&status.get()) {
                continue;
            }
            let Some(collection_id) = entry
                .facade_request
                .path
                .split('/')
                .nth(3)
                .filter(|id| !id.is_empty())
            else {
                continue;
            };
            let Some(collection) = consultation.collections.get(collection_id) else {
                continue;
            };
            let Some(schema) = schemas.get(collection.data_schema.as_str()) else {
                continue;
            };
            let pointer = format!("/fixtures/{fixture_index}/entries/{entry_index}/expected/body");
            let capability = registry_adapter::govstack::consultation::ConsultationCapability::from_binding_operation(
                entry.facade_request.operation.as_str(),
            );
            let invalid = match capability {
                Some(
                    registry_adapter::govstack::consultation::ConsultationCapability::Retrieve
                    | registry_adapter::govstack::consultation::ConsultationCapability::Lookup,
                ) => !valid_consultation_record(body.as_value(), schema),
                Some(
                    registry_adapter::govstack::consultation::ConsultationCapability::List
                    | registry_adapter::govstack::consultation::ConsultationCapability::Search,
                ) => !valid_consultation_page(body.as_value(), schema),
                None => false,
            };
            if invalid {
                report.push(Diagnostic::error(
                    "adapterctl.fixture-body",
                    pointer,
                    "the expected Consultation response does not satisfy its selected public data schema",
                    "Correct the fixed Record or RecordPage wrapper and its data value, or update and repin the collection schema.",
                ));
            }
        }
    }
}

fn valid_consultation_record(
    value: &Value,
    schema: &registry_adapter::engine::public_schema::CheckedPublicSchema,
) -> bool {
    let Some(record) = value.as_object() else {
        return false;
    };
    record.len() == 2
        && record
            .get("recordId")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.is_empty())
        && record
            .get("data")
            .is_some_and(|data| schema.validates(data))
}

fn valid_consultation_page(
    value: &Value,
    schema: &registry_adapter::engine::public_schema::CheckedPublicSchema,
) -> bool {
    let Some(page) = value.as_object() else {
        return false;
    };
    if page.len() != 2 {
        return false;
    }
    let Some(items) = page.get("items").and_then(Value::as_array) else {
        return false;
    };
    let page_info_valid = page
        .get("pageInfo")
        .and_then(Value::as_object)
        .is_some_and(|info| {
            info.len() == 1
                && info.get("nextCursor").is_some_and(|cursor| {
                    cursor.is_null() || cursor.as_str().is_some_and(|text| !text.is_empty())
                })
        });
    page_info_valid
        && items
            .iter()
            .all(|item| valid_consultation_record(item, schema))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn deferred_call_context_fields_keep_the_provider_error_at_the_reference() {
        let runtime = concat!(
            include_str!("../../../products/adapter/examples/facade-recovery/runtime.example.yaml"),
            "
authentication:
  callContext:
    trustDomain: ${SESSION_ORIGIN}
    jwksSource:
      type: ${SOURCE_TYPE}
      documentRef: secret:file/context-jwks
"
        );
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("runtime.yaml");
        std::fs::write(&file, runtime).unwrap();
        let declared = registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        };
        let mut report = Report::new(Vec::new());
        let mut files = 0;
        assert!(matches!(
            load_runtime_for_check(&file, false, &mut report, &mut files, declared),
            Ok(Some(_))
        ));
        let [diagnostic] = report.diagnostics() else {
            panic!("expected only the disabled provider diagnostic");
        };
        assert_eq!(diagnostic.code, "config.secret-provider-disabled");
        assert_eq!(
            diagnostic.path,
            "/authentication/callContext/jwksSource/documentRef"
        );
        let source = diagnostic.source.as_ref().unwrap();
        assert_eq!(source.line, Some(runtime.lines().count()));
        assert_eq!(source.column, Some(20));
        assert!(diagnostic
            .suggested_action
            .contains("secretProviders.file.root"));
        assert!(!diagnostic.render_human().contains("context-jwks"));
    }

    /// The exchange-slot signature finding names the ABI's rule and the
    /// pack's own file at the site's document position, and carries a
    /// suggested action; it quotes neither the author's parameter name nor
    /// any other script content (CFG-SEC-3).
    #[test]
    fn the_signature_finding_names_the_rule_value_free() {
        let site = ScriptSite {
            path: "/routes/fetch-case/steps/0".to_owned(),
            role: registry_adapter_core::ScriptRole::Expression,
            file: "scripts/map.rhai".to_owned(),
            entrypoint: "map".to_owned(),
        };
        let finding = entrypoint_parameter_finding(Path::new("/packs/case/pack.yaml"), &site);
        assert_eq!(finding.code.as_str(), "adapter.pack.entrypoint-parameter");
        assert_eq!(finding.path, "/routes/fetch-case/steps/0");
        assert_eq!(
            finding.message,
            "the entrypoint's parameter is not the exchange the slot passes"
        );
        assert!(!finding.suggested_action.is_empty(), "{finding:?}");
        let rendered = format!("{finding:?}");
        assert!(!rendered.contains("map(record"), "{rendered}");
        let source = finding.source.expect("the pack file location");
        assert_eq!(source.file, "/packs/case/pack.yaml (scripts/map.rhai)");
    }

    /// Reader agreement (CFG-YAML-1 in spirit): every authored artifact
    /// this crate's fixture corpus carries decodes through the platform
    /// reader as its own type, the way `check` reads it, and satisfies the
    /// generated schema of its kind. The command itself runs one reader;
    /// this test is where the generator is held to it. Decoding is per
    /// kind, not through a plain `Value`: a fixture's recorded body opens
    /// the reader's foreign-value region, where the explicit `null` a
    /// recorded exchange may carry is a body, and only the type's own
    /// decode accepts it.
    #[test]
    fn the_generated_schemas_accept_what_the_reader_decodes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal");
        let cases: [(&str, &FormatSpec<'static>, &str); 4] = [
            (
                "project.yaml",
                &PROJECT_FORMAT,
                "project.v1alpha1.schema.json",
            ),
            (
                "profile.yaml",
                &PROFILE_FORMAT,
                "profile.v1alpha1.schema.json",
            ),
            ("pack.yaml", &PACK_FORMAT, "pack.v1alpha1.schema.json"),
            (
                "fixtures/records.yaml",
                &FIXTURE_FORMAT,
                "fixture.v1alpha1.schema.json",
            ),
        ];
        let generated = crate::schemas::documents().expect("the schemas generate");
        for (file, format, schema_file) in cases {
            let bytes = std::fs::read(root.join(file)).expect("the corpus file exists");
            let reader = Reader::new(file.to_owned());
            let document = match file {
                "project.yaml" => reader
                    .decode::<registry_adapter_core::AdapterProject>(&bytes, &Expect::one(format))
                    .map(|decoded| decoded.document),
                "profile.yaml" => reader
                    .decode::<registry_adapter_core::AdapterProfile>(&bytes, &Expect::one(format))
                    .map(|decoded| decoded.document),
                "pack.yaml" => reader
                    .decode::<registry_adapter_core::AdapterPack>(&bytes, &Expect::one(format))
                    .map(|decoded| decoded.document),
                _ => reader
                    .decode::<registry_adapter_core::AdapterFixture>(&bytes, &Expect::one(format))
                    .map(|decoded| decoded.document),
            }
            .unwrap_or_else(|refused| panic!("{file}: {}", refused.render_human()));
            let schema: Value = serde_json::from_str(
                generated
                    .get(schema_file)
                    .expect("the generator produces every kind's schema"),
            )
            .expect("the generated schema is JSON");
            let validator = jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&schema)
                .expect("the generated schema compiles");
            let errors: Vec<String> = validator
                .validate(&document.to_json_value())
                .err()
                .map(|errors| errors.map(|error| error.to_string()).collect())
                .unwrap_or_default();
            assert!(errors.is_empty(), "{file}: {errors:?}");
        }
    }
}

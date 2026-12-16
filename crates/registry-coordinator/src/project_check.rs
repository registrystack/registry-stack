// SPDX-License-Identifier: Apache-2.0
//! Root-level authored companions. Owned state and secrets are never traversed.
use crate::{
    authoring,
    definition::{Definition, Step},
    runtime, scenarios,
};
use registry_platform_config::RuntimeFileCheck;
use registry_platform_yaml::{
    ApiVersion, Diagnostic, Document, EnvelopeRule, Expect, FormatSpec, NodeValue, Reader, Report,
    Severity, Source,
};
use std::{
    collections::BTreeSet,
    fs,
    io::Read as _,
    path::{Path, PathBuf},
};

const MAXIMUM_ENTRIES: usize = 1024;
// Match root companions by envelope. Their readers report body diagnostics.
const FORMATS: &[FormatSpec<'static>] = &[
    FormatSpec {
        removed_keys: &[],
        ..authoring::FORMAT
    },
    FormatSpec {
        kind: runtime::KIND,
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &[ApiVersion::current(runtime::API_VERSION)],
            retired_api_versions: runtime::RETIRED_API_VERSIONS,
        },
        removed_keys: &[],
    },
    FormatSpec {
        removed_keys: &[],
        ..scenarios::FORMAT
    },
];

pub(crate) fn check_runtime(
    path: &Path,
    definition: Option<&Definition>,
    environment: bool,
    declared: registry_platform_config::DeclaredPosture,
) -> (
    Report,
    u8,
    Option<Vec<registry_cli_report::ExplicitSettingLine>>,
) {
    let (checked, diagnostics) = runtime::RuntimeConfig::collect_file_diagnostics(
        path,
        environment,
        declared,
        |checked, config| workflow_binding_diagnostics(checked, config, definition),
    );
    let settings = (!checked.unavailable).then(|| {
        checked
            .loaded
            .as_ref()
            .into_iter()
            .flat_map(|loaded| loaded.posture.explicit_settings())
            .filter(|found| {
                !found.pointer.as_ref().is_some_and(|pointer| {
                    checked
                        .diagnostics
                        .iter()
                        .chain(&diagnostics)
                        .any(|diagnostic| {
                            diagnostic.severity == Severity::Error
                                && (&diagnostic.path == pointer
                                    || diagnostic
                                        .path
                                        .strip_prefix(pointer)
                                        .is_some_and(|suffix| suffix.starts_with('/')))
                        })
                })
            })
            .map(|found| registry_cli_report::ExplicitSettingLine::from_found(found, path.to_str()))
            .collect()
    });
    (
        Report::new(
            checked
                .report_with(runtime::KIND, diagnostics)
                .into_diagnostics(),
        ),
        if checked.unavailable { 3 } else { 1 },
        settings,
    )
}

fn workflow_binding_diagnostics(
    checked: &RuntimeFileCheck<runtime::RuntimeConfig>,
    config: &runtime::RuntimeConfig,
    definition: Option<&Definition>,
) -> Vec<Diagnostic> {
    let Some(definition) = definition else {
        return Vec::new();
    };
    let workflow = &definition.workflow;
    if workflow.acting_for.is_some()
        && !workflow.calendar_triggers.is_empty()
        && workflow.event_triggers.is_empty()
        && config.deployment.as_ref().is_some_and(|deployment| {
            deployment
                .workflows
                .iter()
                .any(|(id, entry)| id.as_str() == workflow.id && entry.starting_profiles.is_empty())
        })
    {
        return vec![checked.error_at(
            runtime::KIND,
            "coordinator.acting-for.unverified-source",
            &format!("/deployment/workflows/{}/startingProfiles", workflow.id),
            "A calendar-only workflow has no verified starter or Session context.",
            "Remove workflow.actingFor and party calls from the calendar-only workflow.",
        )];
    }
    // The presence of taskAuthority is known even if a credential or
    // endpoint in the connections map is deferred.
    for target in workflow.party_targets() {
        if matches!(config.connections.get(target),
            Some(runtime::ConnectionConfig::Breg(binding)) if binding.authorization.task_authority.is_some())
        {
            return vec![checked.error_at(
                runtime::KIND,
                "coordinator.acting-for.unsupported-operation",
                &format!("/connections/{target}/authorization/taskAuthority"),
                "A party call cannot use a task grant.",
                "Bind the party call to a BReg service connection without taskAuthority.",
            )];
        }
    }
    if checked.defers_within("/connections") {
        return Vec::new();
    }
    let Err(error) = config.validate_workflow(workflow) else {
        return Vec::new();
    };
    let field = error.field.as_deref().unwrap_or("");
    let pointer = field
        .strip_prefix("steps.")
        .and_then(|field| field.strip_suffix(".call"))
        .and_then(|step| workflow.steps.get(step))
        .and_then(|step| match step {
            Step::Call { call, .. } => Some(format!(
                "/connections/{}/authorization/taskAuthority",
                call.connection
            )),
            _ => None,
        })
        .unwrap_or_else(|| {
            if field.starts_with('/') {
                field.to_owned()
            } else {
                format!("/{}", field.replace('.', "/"))
            }
        });
    // A related runtime location the refusal names keeps its position here.
    let related: Vec<(String, String)> = error
        .diagnostics
        .iter()
        .flat_map(|diagnostic| diagnostic.related.iter())
        .map(|related| (related.path.clone(), related.message.clone()))
        .collect();
    let mut diagnostic = checked.error_at(
        runtime::KIND,
        "coordinator.runtime.workflow-binding",
        &pointer,
        error.message,
        error.suggested_action.unwrap_or_else(|| {
            "Use the same logical connection name in the project and runtime.".into()
        }),
    );
    for (path, message) in related {
        checked.add_related_key(&mut diagnostic, &path, message);
    }
    // A missing member has no span. Anchor it to its nearest existing runtime
    // container while retaining the missing path.
    if diagnostic
        .source
        .as_ref()
        .is_some_and(|source| source.line.is_none())
    {
        let mut container = pointer.as_str();
        while let Some((parent, _)) = container.rsplit_once('/') {
            let source = checked
                .error_at(
                    runtime::KIND,
                    "coordinator.runtime.workflow-binding",
                    parent,
                    "",
                    "",
                )
                .source;
            if source.as_ref().is_some_and(|source| source.line.is_some()) {
                diagnostic.source = source;
                break;
            }
            container = parent;
        }
    }
    vec![diagnostic]
}

/// `project` is the loaded definition with the workflow document its
/// scenario findings are placed in.
pub(crate) fn check_directory(
    root: &Path,
    project: Option<(&Definition, &Document)>,
    explicit_runtime: Option<&Path>,
    environment: bool,
    declared: registry_platform_config::DeclaredPosture,
) -> (Report, u8) {
    let definition = project.map(|(definition, _)| definition);
    let mut report = Report::default();
    if let Some((definition, document)) = project {
        if let Err(error) = definition.require_party_step() {
            report.extend(authoring::positioned(document, error).report());
        }
    }
    let mut exit = 1;
    // Project selection accepts relative paths. Discovered operator files are
    // passed to their owning loader using the resolved absolute project root.
    let root = match root.canonicalize() {
        Ok(root) => root,
        Err(_) => {
            report.push(unreadable(root));
            return (report, 3);
        }
    };
    let root = root.as_path();
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries
            .take(MAXIMUM_ENTRIES + 1)
            .collect::<std::io::Result<Vec<_>>>(),
        Err(error) => Err(error),
    };
    let mut entries = match entries {
        Ok(entries) if entries.len() <= MAXIMUM_ENTRIES => entries,
        Ok(_) => {
            report.push(file_error(
                root,
                "coordinator.project.too-many-files",
                "the project root exceeds 1024 entries",
                "Keep at most 1024 entries in the project root.",
            ));
            return (report, exit);
        }
        Err(_) => {
            report.push(unreadable(root));
            return (report, 3);
        }
    };
    entries.sort_by_key(fs::DirEntry::file_name);
    let explicit = explicit_runtime.and_then(|path| path.canonicalize().ok());
    let assets = definition
        .map(|definition| {
            definition
                .workflow
                .references
                .values()
                .filter_map(|reference| reference.target.strip_prefix("asset:"))
                .map(|asset| root.join(asset))
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        // Runtime custody belongs to deployment commands, never author checking.
        if name == ".coordinator"
            || name == "workflow.yaml"
            || name == registry_platform_yaml::CHECK_ACCEPTANCES_FILE
        {
            continue;
        }
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(_) => {
                report.push(unreadable(&path));
                exit = 3;
                continue;
            }
        };
        if name == scenarios::FIXTURES_DIR {
            if kind.is_dir() {
                check_fixtures_directory(&path, project, &mut report, &mut exit);
            } else {
                report.push(file_error(
                    &path,
                    "coordinator.project.not-a-directory",
                    "the project fixtures path must be a regular directory",
                    "Replace fixtures with a regular directory holding CoordinatorFixture YAML files.",
                ));
            }
            continue;
        }
        if kind.is_dir() {
            let mut budget = MAXIMUM_ENTRIES;
            if declared_asset_directory(&path, &assets, &mut budget) {
                continue;
            }
            let mut diagnostic = file_error(&path, "coordinator.project.unread-directory", "check reads only the project root and fixtures/; this child directory was not checked", "Move authored YAML companions into the project root (or fixtures/ for CoordinatorFixture files), or check the child as a separate project.");
            diagnostic.severity = Severity::Warning;
            report.push(diagnostic);
            continue;
        }
        if !matches!(
            path.extension().and_then(|value| value.to_str()),
            Some("yaml" | "yml")
        ) {
            continue;
        }
        if kind.is_file()
            && explicit
                .as_ref()
                .is_some_and(|explicit| path.canonicalize().ok().as_ref() == Some(explicit))
        {
            continue;
        }
        match inspect_root_yaml(&path, kind.is_file()) {
            Ok(true) => {
                let (findings, runtime_exit, _) =
                    check_runtime(&path, definition, environment, declared);
                report.extend(findings);
                exit = exit.max(runtime_exit);
            }
            Ok(false) => {}
            Err(findings) => {
                if findings
                    .diagnostics()
                    .iter()
                    .any(|diagnostic| diagnostic.code == registry_platform_config::UNAVAILABLE_CODE)
                {
                    exit = 3;
                }
                report.extend(findings);
            }
        }
    }
    (report, exit)
}

/// Inspect one root YAML file. Returns whether it is the runtime file and
/// needs typed runtime checks. Runner companions are checked by rstack dev.
pub(crate) fn inspect_root_yaml(path: &Path, regular_file: bool) -> Result<bool, Report> {
    if !regular_file {
        return Err(Report::new(vec![file_error(
            path,
            "coordinator.project.not-a-regular-file",
            "the authored YAML path is not a regular file",
            "Replace the link or special file with a regular authored file.",
        )]));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| {
            file.take(registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|_| Report::new(vec![unreadable(path)]))?;
    let reader = || Reader::new(path.display().to_string());
    let root = reader().scan(&bytes).ok().flatten();
    let name = path.file_name();
    if name != Some("runtime.yaml".as_ref())
        && root
            .as_ref()
            .is_some_and(registry_rstack_dev::is_development_companion)
    {
        return Ok(false);
    }
    let document = reader()
        .read(&bytes, &Expect::new(FORMATS))
        .map_err(|mut report| {
            let text = |key| match &root.as_ref()?.get(key)?.value.value {
                NodeValue::String(value) => Some(value.text.as_str()),
                _ => None,
            };
            if text("kind") == Some("CoordinatorScenarios")
                && text("apiVersion")
                    == Some("id.registrystack.org/formats/coordinator/scenarios/v1alpha1")
            {
                for diagnostic in report.diagnostics_mut() {
                    if diagnostic.code == "config.wrong-kind" {
                        diagnostic.code = "coordinator.project.misplaced-kind".into();
                        diagnostic.message = "the project contains a retired offline scenarios file".into();
                        diagnostic.suggested_action =
                            "Split its cases into CoordinatorFixture files directly under fixtures/ and remove the retired file.".into();
                    }
                }
            }
            report
        })?;
    let expected = match document.envelope().kind.as_str() {
        runtime::KIND => "runtime.yaml",
        scenarios::KIND => "fixtures/",
        _ => "workflow.yaml",
    };
    if name != Some(expected.as_ref()) {
        return Err(Report::new(vec![document.diagnostic_at_value(
            Severity::Error,
            "coordinator.project.misplaced-kind",
            "/kind",
            &format!("this document belongs in {expected}"),
            &format!("Move this document into {expected}."),
        )]));
    }
    Ok(expected == "runtime.yaml")
}

fn check_fixtures_directory(
    fixtures_dir: &Path,
    project: Option<(&Definition, &Document)>,
    report: &mut Report,
    exit: &mut u8,
) {
    let entries = match fs::read_dir(fixtures_dir) {
        Ok(entries) => entries
            .take(MAXIMUM_ENTRIES + 1)
            .collect::<std::io::Result<Vec<_>>>(),
        Err(error) => Err(error),
    };
    let mut entries = match entries {
        Ok(entries) if entries.len() <= MAXIMUM_ENTRIES => entries,
        Ok(_) => {
            report.push(file_error(
                fixtures_dir,
                "coordinator.project.too-many-files",
                "the fixtures directory exceeds 1024 entries",
                "Keep at most 64 fixture files under fixtures/.",
            ));
            return;
        }
        Err(_) => {
            report.push(unreadable(fixtures_dir));
            *exit = 3;
            return;
        }
    };
    entries.sort_by_key(fs::DirEntry::file_name);
    let mut yaml_files = Vec::new();
    let mut had_yaml_entry_error = false;
    for entry in entries {
        let path = entry.path();
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(_) => {
                report.push(unreadable(&path));
                *exit = 3;
                had_yaml_entry_error = true;
                continue;
            }
        };
        if kind.is_dir() {
            report.push(file_error(
                &path,
                "coordinator.project.unread-directory",
                "fixtures/ contains a child directory; fixture files must sit directly under fixtures/",
                "Move CoordinatorFixture YAML files directly into fixtures/ and remove nested directories.",
            ));
            continue;
        }
        if !matches!(
            path.extension().and_then(|value| value.to_str()),
            Some("yaml" | "yml")
        ) {
            continue;
        }
        if !kind.is_file() {
            report.push(file_error(
                &path,
                "coordinator.project.not-a-regular-file",
                "the fixture YAML path is not a regular file",
                "Replace the link or special file with a regular fixture file.",
            ));
            had_yaml_entry_error = true;
            continue;
        }
        yaml_files.push(path);
    }
    if yaml_files.is_empty() && !had_yaml_entry_error {
        report.push(file_error(
            fixtures_dir,
            "coordinator.scenario.missing",
            "the fixtures directory has no fixture files",
            "Add at least one CoordinatorFixture YAML file under fixtures/ (coordinatorctl init writes a starter), or remove the empty fixtures/ directory.",
        ));
        return;
    }
    if yaml_files.len() > scenarios::MAX_FIXTURES_PER_PROJECT {
        report.push(file_error(
            fixtures_dir,
            "coordinator.scenarios.invalid-length",
            "expected at most 64 fixture files",
            "Keep at most 64 fixture files under fixtures/.",
        ));
        return;
    }
    let mut loaded = Vec::new();
    for path in yaml_files {
        let mut bytes = Vec::new();
        if fs::File::open(&path)
            .and_then(|file| {
                file.take(registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .is_err()
        {
            report.push(unreadable(&path));
            *exit = 3;
            continue;
        }
        match scenarios::decode_fixture_bytes(&bytes, &path.display().to_string()) {
            Ok((scenario, document)) => {
                loaded.push(scenarios::LoadedFixture { scenario, document })
            }
            Err(error) => report.extend(error.report()),
        }
    }
    report.extend(Report::new(scenarios::fixture_id_diagnostics(&loaded)));
    if let Some((definition, workflow)) = project {
        let (_, findings) = scenarios::run_fixtures(definition, workflow, &loaded);
        report.extend(Report::new(findings));
    }
}

/// Inspect names only along declared asset paths. The compiler already read
/// these assets; unknown directories and authored companions stay unchecked.
fn declared_asset_directory(path: &Path, assets: &BTreeSet<PathBuf>, budget: &mut usize) -> bool {
    if !assets.iter().any(|asset| asset.starts_with(path)) {
        return false;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    for entry in entries {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        let Ok(entry) = entry else {
            return false;
        };
        let Ok(kind) = entry.file_type() else {
            return false;
        };
        let child = entry.path();
        if kind.is_dir() {
            if !declared_asset_directory(&child, assets, budget) {
                return false;
            }
        } else if !kind.is_file() || !assets.contains(&child) {
            return false;
        }
    }
    true
}

pub(crate) fn file_error(
    path: &Path,
    code: &'static str,
    message: &str,
    action: &str,
) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(code, "", message, action);
    diagnostic.source = Some(Source {
        file: path.display().to_string(),
        line: None,
        column: None,
    });
    diagnostic
}

pub(crate) fn unreadable(path: &Path) -> Diagnostic {
    file_error(
        path,
        registry_platform_config::UNAVAILABLE_CODE,
        "the project entry could not be read",
        "Restore a readable project root and regular authored files.",
    )
}

#[cfg(test)]
mod development_companion_tests {
    use super::*;

    #[test]
    fn development_plans_cannot_occupy_reserved_project_paths() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("runtime.yaml"),
            "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\nkind: RStackDev\n",
        )
        .unwrap();
        let posture = registry_platform_config::declared_from(None, None).unwrap();
        let (report, _) = check_directory(root.path(), None, None, false, posture);
        assert!(report.has_errors(), "runtime.yaml");
    }

    #[test]
    fn checks_distinguish_development_companions() {
        let root = tempfile::tempdir().unwrap();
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
            let posture = registry_platform_config::declared_from(None, None).unwrap();
            let (report, _) = check_directory(root.path(), None, None, false, posture);
            assert_eq!(!report.has_errors(), accepted, "{kind} {version}");
        }
    }
}

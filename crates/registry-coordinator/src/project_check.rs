// SPDX-License-Identifier: Apache-2.0
//! Root-level authored companions. Owned state and secrets are never traversed.
use crate::{
    authoring::{self, planner::installation_check},
    definition::Definition,
    deployment, runtime, scenarios,
};
use registry_platform_config::RuntimeFileCheck;
use registry_platform_yaml::{
    ApiVersion, Diagnostic, Document, EnvelopeRule, Expect, FormatSpec, NodeValue, Reader, Report,
    Severity, Source,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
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

pub(crate) struct RuntimeCheck {
    pub findings: Report,
    pub exit_code: u8,
    pub settings: Option<Vec<registry_cli_report::ExplicitSettingLine>>,
    pub binding_digest: Option<String>,
}

pub(crate) fn check_runtime(
    path: &Path,
    definition: Option<&Definition>,
    environment: bool,
    declared: registry_platform_config::DeclaredPosture,
    identify_bindings: bool,
) -> RuntimeCheck {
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
    let mut findings = Report::new(
        checked
            .report_with(runtime::KIND, diagnostics)
            .into_diagnostics(),
    );
    // Use the same decoded runtime as the check. Never pin synthetic
    // stand-ins for environment expressions as if they were configured.
    let mut binding_digest = None;
    if identify_bindings && !findings.has_errors() && !checked.defers_within("") {
        if let (Some(loaded), Some(definition)) = (&checked.loaded, definition) {
            match loaded.config.binding_digest_for(&definition.workflow) {
                Ok(digest) => binding_digest = Some(digest),
                Err(error) => findings.extend(error.report()),
            }
        }
    }
    RuntimeCheck {
        findings,
        exit_code: if checked.unavailable { 3 } else { 1 },
        settings,
        binding_digest,
    }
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
            return vec![checked.error_at_key(
                runtime::KIND,
                "coordinator.acting-for.unsupported-operation",
                &format!("/connections/{target}/authorization/taskAuthority"),
                "A party call cannot use a task grant.",
                "Bind the party call to a BReg service connection without taskAuthority.",
            )];
        }
    }
    let mut diagnostics = deployed_workflow_diagnostics(checked, config, definition);
    if checked.defers_within("/connections") {
        return diagnostics;
    }
    let Err(error) = config.validate_workflow(workflow) else {
        return diagnostics;
    };
    let field = error.field.as_deref().unwrap_or("");
    let pointer = if field.starts_with('/') {
        field.to_owned()
    } else {
        format!("/{}", field.replace('.', "/"))
    };
    // A related runtime location the refusal names keeps its position here.
    let related: Vec<(String, String)> = error
        .diagnostics
        .iter()
        .flat_map(|diagnostic| diagnostic.related.iter())
        .map(|related| (related.path.clone(), related.message.clone()))
        .collect();
    let mut diagnostic = checked.error_at_key(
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
    diagnostics.push(diagnostic);
    diagnostics
}

/// The rules startup holds this workflow's deployment entry and the event
/// keys to, once it has read the packages.
fn deployed_workflow_diagnostics(
    checked: &RuntimeFileCheck<runtime::RuntimeConfig>,
    config: &runtime::RuntimeConfig,
    definition: &Definition,
) -> Vec<Diagnostic> {
    let Some(deployment) = &config.deployment else {
        return Vec::new();
    };
    let mut refused = Vec::new();
    for (id, entry) in &deployment.workflows {
        if id.as_str() == definition.workflow.id {
            refused.push(deployment::check_work_access(definition, entry));
            refused.push(deployment::check_trigger_keys(config, id, Some(definition)));
        }
    }
    let keyed = config.event_sources.values();
    for workflow in keyed.flat_map(|source| source.triggers.keys()) {
        if !deployment.workflows.contains_key(workflow) {
            refused.push(deployment::check_trigger_keys(config, workflow, None));
        }
    }
    refused
        .into_iter()
        .filter_map(Result::err)
        .filter_map(|error| {
            let pointer = error.field.as_deref().unwrap_or("").to_owned();
            // A late decision policy compares its values with the profile lists.
            let entry = pointer.strip_suffix("/lateDecisionPolicies");
            if entry.is_some_and(|entry| checked.defers_within(entry)) {
                return None;
            }
            let action = error
                .suggested_action
                .unwrap_or_else(|| "Correct the named runtime member.".into());
            Some(checked.error_at(runtime::KIND, &error.code, &pointer, error.message, action))
        })
        .collect()
}

/// Project only the declared identifiers and observed route. Keep every
/// checked example or omit the entire optional summary, including when a
/// future test report grows extra fields that must stay private.
pub(crate) fn procedure_cases(mut cases: Vec<Value>) -> Option<Value> {
    const MAXIMUM_CASES_BYTES: usize = 64 * 1024;
    if cases.is_empty() {
        return None;
    }
    for case in &mut cases {
        if case["status"] != "passed" {
            return None;
        }
        case.as_object_mut()?.retain(|key, _| {
            matches!(
                key.as_str(),
                "name" | "path" | "state" | "outcome" | "sourceTrigger"
            )
        });
    }
    (serde_json::to_vec(&cases).ok()?.len() <= MAXIMUM_CASES_BYTES).then_some(Value::Array(cases))
}

#[derive(Default)]
pub(crate) struct ProjectDetails {
    pub cases: Vec<Value>,
    offices: BTreeMap<String, String>,
}

impl ProjectDetails {
    /// The workflow names its deadline office. A receiving office, however,
    /// is known only after checking the project's installed companions.
    pub(crate) fn attach_explain_offices(&self, report: &mut Value, workflow: &Document) {
        let root = workflow.root();
        if let Some(deadline) = report.get_mut("deadlineFollowUp") {
            let label = deadline
                .get("office")
                .and_then(Value::as_str)
                .and_then(|id| {
                    root.pointer("/workflow/workLists")?
                        .get(id)?
                        .value
                        .pointer("/label")
                });
            if let Some(NodeValue::String(label)) = label.map(|node| &node.value) {
                deadline["officeLabel"] = Value::String(label.text.clone());
            }
        }

        let Some(placements) = root.pointer("/authoring/placements") else {
            return;
        };
        let office = |group: &Value| {
            if !matches!(
                group.get("kind")?.as_str()?,
                "ask-for-answer" | "ask-for-decision"
            ) {
                return None;
            }
            let placement = placements.get(group.get("id")?.as_str()?)?;
            let NodeValue::String(id) = &placement.value.get("office")?.value.value else {
                return None;
            };
            let label = self.offices.get(&id.text)?;
            Some(serde_json::json!({"id": id.text, "label": label}))
        };
        let annotate = |presentation: &mut Value| {
            if let Some(group) = presentation.pointer_mut("/procedure/group") {
                if let Some(verified) = office(group) {
                    group["office"] = verified;
                }
            }
        };
        if let Some(steps) = report
            .pointer_mut("/presentation/steps")
            .and_then(Value::as_object_mut)
        {
            steps.values_mut().for_each(annotate);
        }
        if let Some(steps) = report.get_mut("steps").and_then(Value::as_array_mut) {
            steps
                .iter_mut()
                .filter_map(|step| step.get_mut("presentation"))
                .for_each(annotate);
        }
    }
}

/// `project` is the loaded definition with the workflow document its
/// scenario findings are placed in.
pub(crate) fn check_directory(
    root: &Path,
    project: Option<(&Definition, &Document)>,
    explicit_runtime: Option<&Path>,
    environment: bool,
    declared: registry_platform_config::DeclaredPosture,
) -> (Report, u8, ProjectDetails) {
    let definition = project.map(|(definition, _)| definition);
    let mut report = Report::default();
    if let Some((definition, document)) = project {
        if let Err(error) = definition.require_party_step() {
            report.extend(authoring::positioned(document, error).report());
        }
    }
    let mut exit = 1;
    let mut details = ProjectDetails::default();
    // Project selection accepts relative paths. Discovered operator files are
    // passed to their owning loader using the resolved absolute project root.
    let root = match root.canonicalize() {
        Ok(root) => root,
        Err(_) => {
            report.push(unreadable(root));
            return (report, 3, details);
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
            return (report, exit, details);
        }
        Err(_) => {
            report.push(unreadable(root));
            return (report, 3, details);
        }
    };
    entries.sort_by_key(fs::DirEntry::file_name);
    let mut checked_installation = false;
    let has_packs = entries.iter().any(|entry| entry.file_name() == "packs");
    let authored = project.is_some_and(|(_, doc)| doc.root().pointer("/authoring").is_some());
    let has_dependencies = entries
        .iter()
        .any(|entry| entry.file_name() == "dependencies.yaml");
    // Match test and package. A portable procedure may omit both companions.
    if has_dependencies || (authored && has_packs) {
        match installation_check::verify(root, has_packs, authored, &mut report) {
            Ok(offices) => {
                checked_installation = true;
                details.offices = offices;
            }
            Err(error) => {
                exit = exit.max(error.exit_code);
                report.extend(error.report());
            }
        }
    }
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
            || name == "dependencies.yaml"
            || (checked_installation && name == "packs")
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
        if checked_installation && name == "draft" {
            if !kind.is_dir() {
                report.push(file_error(
                    &path,
                    "coordinator.project.not-a-directory",
                    "The draft path must be a regular directory.",
                    "Keep the working copy in a local draft directory without links.",
                ));
                continue;
            }
            // A generated project can have a separate working copy. Only the
            // authoring command reads it, even if a draft save was interrupted.
            if project.is_some_and(|(_, doc)| doc.root().pointer("/authoring").is_some())
                || installation_check::empty_draft(root)
            {
                continue;
            }
        }
        if name == scenarios::FIXTURES_DIR {
            if kind.is_dir() {
                check_fixtures_directory(
                    &path,
                    project,
                    &mut report,
                    &mut exit,
                    &mut details.cases,
                );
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
            if declared_asset_directory(root, &path, &assets, &mut budget) {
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
                let checked = check_runtime(&path, definition, environment, declared, false);
                report.extend(checked.findings);
                exit = exit.max(checked.exit_code);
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
    (report, exit, details)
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
    cases: &mut Vec<Value>,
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
        let (checked, findings) = scenarios::run_fixtures(definition, workflow, &loaded);
        *cases = checked;
        report.extend(Report::new(findings));
    }
}

/// The compiler read declared assets. Only a complete release next to an
/// active one may be retained here without being part of the current workflow.
fn declared_asset_directory(
    root: &Path,
    path: &Path,
    assets: &BTreeSet<PathBuf>,
    budget: &mut usize,
) -> bool {
    if !assets.iter().any(|asset| asset.starts_with(path)) {
        if *budget < 3 || !authoring::retained_release(root, path) {
            return false;
        }
        *budget -= 3;
        return true;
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
            if !declared_asset_directory(root, &child, assets, budget) {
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
        let (report, ..) = check_directory(root.path(), None, None, false, posture);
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
            let (report, ..) = check_directory(root.path(), None, None, false, posture);
            assert_eq!(!report.has_errors(), accepted, "{kind} {version}");
        }
    }
}

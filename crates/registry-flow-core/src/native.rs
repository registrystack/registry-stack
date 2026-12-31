// SPDX-License-Identifier: Apache-2.0
use crate::{
    check::check_provider,
    decision,
    fields::{local, qualified, RequestSchema},
    problem, recovery, xml, Diagnostic, Errors, FlowExample, FlowProject, FlowProvider, Index,
    Kind, Plan,
};
use registry_platform_canonical_json::{parse_json_strict_within, ParseLimits};
use registry_platform_config::{
    apply_check_acceptances, read_project_check_acceptances, sha256_uri, AuthoredExpressions,
};
use registry_platform_yaml::{
    local_id_collision_diagnostics, ApiVersion, AuthoredId, Decoded, EnvelopeRule, Expect,
    FormatSpec, Reader, RemovedKey, Report, Severity, CHECK_ACCEPTANCES_FILE,
    MAXIMUM_DOCUMENT_BYTES,
};
use serde::de::DeserializeOwned;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

macro_rules! format_spec {
    ($kind:literal,$name:literal) => {
        format_spec!($kind, $name, "/v1alpha1")
    };
    ($kind:literal,$name:literal,$version:literal) => {
        FormatSpec {
            kind: $kind,
            envelope: EnvelopeRule::ApiVersionKind {
                api_versions: &[ApiVersion::current(concat!(
                    "id.registrystack.org/formats/flow/",
                    $name,
                    $version
                ))],
                retired_api_versions: &[],
            },
            removed_keys: &[],
        }
    };
}
pub const PROJECT_FORMAT: FormatSpec = format_spec!("FlowProject", "project");
pub const EXAMPLE_FORMAT: FormatSpec = format_spec!("FlowExample", "example");
pub const MAPPING_FORMAT: FormatSpec = format_spec!("FlowMapping", "mapping");
pub const PROVIDER_FORMAT: FormatSpec = format_spec!("FlowProvider", "provider");
pub const PROJECT_V2_FORMAT: FormatSpec = format_spec!("FlowProject", "project", "/v1alpha2");
pub const EXAMPLE_V2_FORMAT: FormatSpec = format_spec!("FlowExample", "example", "/v1alpha2");
pub const MAPPING_V2_FORMAT: FormatSpec = format_spec!("FlowMapping", "mapping", "/v1alpha2");
pub const PROVIDER_V2_FORMAT: FormatSpec = format_spec!("FlowProvider", "provider", "/v1alpha2");
pub(super) const JSON_SCHEMA: FormatSpec = FormatSpec {
    kind: "JSONSchema",
    envelope: EnvelopeRule::Exempt {
        reason: "JSON Schema 2020-12",
    },
    removed_keys: &[],
};
const ROOT: &str = "flow.yaml";

#[derive(Clone, Debug)]
pub struct Project {
    pub plan: Plan,
    pub examples: Index<FlowExample>,
    pub(crate) timelines: Index<crate::composition::Timeline>,
    pub(crate) sources: Index<Vec<u8>>,
    // Disk location for build output checks only. Never part of the plan or digest.
    pub(crate) source_root: Option<PathBuf>,
}

impl Project {
    pub fn sources(&self) -> &Index<Vec<u8>> {
        &self.sources
    }
    /// Copy an inspected project only to a new or empty directory. No source
    /// path is taken directly from a project reference during writing.
    pub fn save_sources(&self, dir: &Path) -> std::io::Result<()> {
        if dir.exists() {
            if !fs::symlink_metadata(dir)?.is_dir() || fs::read_dir(dir)?.next().is_some() {
                return Err(std::io::ErrorKind::AlreadyExists.into());
            }
        } else {
            fs::create_dir(dir)?
        }
        for (name, data) in &self.sources {
            let target = dir.join(name);
            fs::create_dir_all(target.parent().unwrap())?;
            fs::File::create_new(target)?.write_all(data)?;
        }
        Ok(())
    }
}

fn file_error(file: &str) -> Diagnostic {
    problem("project.file","","The project contains an unreadable, missing, unreferenced or unsafe file.","Use regular files inside the project with their declared names and remove unrelated files.").at(file)
}

fn project_io(file: &str, error: std::io::Error) -> Errors {
    vec![problem(
        "io.read",
        "",
        &format!("Cannot read the project ({}).", error.kind()),
        "Check that the project directory exists and that you can read its files.",
    )
    .at(file)]
}

#[test]
fn missing_root_reports_the_io_kind_without_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let errors = read_files(&dir.path().join("private-source"), false).unwrap_err();
    assert_eq!(errors[0].code, "flow.io.read");
    assert!(errors[0]
        .message
        .contains(&std::io::ErrorKind::NotFound.to_string()));
    assert!(!errors[0].message.contains("private-source"));
}

fn unavailable(file: &str) -> Errors {
    vec![problem(
        "io.read",
        "",
        "A required project source could not be read.",
        "Restore the declared file with its original name or correct the reference.",
    )
    .at(file)]
}

pub(crate) fn read_files(root: &Path, package: bool) -> Result<Index<Vec<u8>>, Errors> {
    let error = || vec![file_error(ROOT)];
    if !fs::symlink_metadata(root)
        .map_err(|e| project_io(ROOT, e))?
        .is_dir()
    {
        return Err(error());
    }
    let mut files = Index::new();
    let mut remaining = 32 * MAXIMUM_DOCUMENT_BYTES;
    let mut todo = vec![root.to_path_buf()];
    let mut entries = 0;
    let mut non_regular = false;
    while let Some(dir) = todo.pop() {
        for e in fs::read_dir(dir).map_err(|e| project_io(ROOT, e))? {
            entries += 1;
            if entries > 512 {
                return Err(error());
            }
            let e = e.map_err(|e| project_io(ROOT, e))?;
            let path = e.path();
            let relative = path.strip_prefix(root).unwrap();
            let name = relative.to_str().ok_or_else(error)?;
            if relative.components().count() > 3 || name.len() > 256 || name.contains('\\') {
                return Err(error());
            }
            let ty = e.file_type().map_err(|e| project_io(name, e))?;
            if ty.is_dir() {
                todo.push(path);
                continue;
            }
            if !ty.is_file() {
                if package {
                    return Err(error());
                }
                // Never follow a link. Finish the inventory so a missing declared
                // source can be reported at its reference, regardless of entry order.
                non_regular = true;
                continue;
            }
            if package && registry_platform_config::package::is_envelope_file(name) {
                continue;
            }
            let mut data = Vec::new();
            let limit = if package && name == "plan.json" {
                8 * MAXIMUM_DOCUMENT_BYTES
            } else {
                MAXIMUM_DOCUMENT_BYTES
            };
            fs::File::open(&path)
                .and_then(|f| f.take(limit as u64 + 1).read_to_end(&mut data))
                .map_err(|e| project_io(name, e))?;
            if data.len() > limit {
                return Err(vec![Diagnostic::from(
                    registry_platform_yaml::Diagnostic::error(
                        "yaml.too-large",
                        "",
                        "This source exceeds the file size bound.",
                        "Keep each project source within 1 MiB.",
                    ),
                )
                .at(name)]);
            }
            remaining = remaining.checked_sub(data.len()).ok_or_else(error)?;
            files.insert(name.to_owned(), data);
        }
    }
    if non_regular {
        project_manifest(&files, true)?;
        return Err(error());
    }
    Ok(files)
}

pub fn load(path: impl AsRef<Path>) -> Result<Project, Errors> {
    let path = path.as_ref();
    let root = if path.file_name().is_some_and(|s| s == ROOT) {
        path.parent()
            .filter(|v| !v.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    } else {
        path
    };
    let mut project = read_files(root, false)
        .and_then(load_sources)
        .map_err(|mut errors| {
            for d in &mut errors {
                if let Some(source) = &mut d.finding.source {
                    source.file = root.join(&source.file).display().to_string()
                }
                for related in &mut d.finding.related {
                    related.file = root.join(&related.file).display().to_string();
                }
            }
            errors
        })?;
    project.source_root = Some(root.canonicalize().map_err(|e| project_io(ROOT, e))?);
    Ok(project)
}

fn report(r: Report) -> Errors {
    r.into_diagnostics()
        .into_iter()
        .map(Diagnostic::from)
        .collect()
}

pub(crate) fn decode<T: DeserializeOwned>(
    file: &str,
    bytes: &[u8],
    spec: &FormatSpec,
) -> Result<Decoded<T>, Errors> {
    let decoded = Reader::new(file)
        .with_hook(&mut AuthoredExpressions)
        .decode::<T>(bytes, &Expect::one(spec))
        .map_err(report)?;
    if file.ends_with(".json") {
        parse_json_strict_within(
            bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes),
            ParseLimits {
                memory: 16 * MAXIMUM_DOCUMENT_BYTES,
                depth: 128,
            },
        )
        .map_err(|_may_quote_project_json| {
            vec![problem(
                "project.json",
                "",
                "The document is not bounded strict JSON.",
                "Use a single JSON object with unique keys and exact numbers.",
            )
            .at(file)]
        })?;
    }
    Ok(decoded)
}
fn named(file: &str, folder: &str, suffix: &str) -> bool {
    file.strip_prefix(folder)
        .and_then(|s| s.strip_suffix(suffix))
        .is_some_and(local)
}

pub(crate) fn provider_contract(
    name: &str,
    bytes: &[u8],
    provider: &str,
    v2: bool,
) -> Result<FlowProvider, Errors> {
    let format = if v2 {
        &PROVIDER_V2_FORMAT
    } else {
        &PROVIDER_FORMAT
    };
    validate_provider(
        name,
        decode::<FlowProvider>(name, bytes, format)?.value,
        provider,
        v2,
    )
}

// Keep owner mappings and standalone exports on exactly the same policy.
// The platform reader has already rejected explicit nulls and invalid bounds.
pub(crate) fn recovery_issue(
    op: &crate::Operation,
    v2: bool,
) -> Option<(&'static str, &'static str)> {
    let recovery = &op.recovery;
    let settlement = "settlement";
    let interval = "reconciliationIntervalSeconds";
    if recovery.keeps_every_key
        && !(v2
            && matches!(
                op.activity,
                crate::Activity::CallExternal | crate::Activity::HttpRequest
            )
            && recovery.settlement == Some(crate::Settlement::ByKey))
    {
        return Some((
            "keepsEveryKey",
            "Write keepsEveryKey only for a change at a partner that settles by key. A registry product keeps its keys without it.",
        ));
    }
    let present = if recovery.settlement.is_some() {
        Some(settlement)
    } else if recovery.reconciliation_interval_seconds.is_some() {
        Some(interval)
    } else {
        None
    };
    if !v2 {
        if op.per_item {
            return Some((
                "perItem",
                "Use a v1alpha2 provider for owner-authorized per-item changes.",
            ));
        }
        if op.evidence.is_some() || op.proposal.is_some() || op.wait.is_some() || op.per_item {
            return Some((
                "activity",
                "Use the v1alpha2 provider format for this activity.",
            ));
        }
        if op.function.is_some() {
            return Some(("function", "Use a v1alpha2 provider for a named Function."));
        }
        if matches!(
            op.activity,
            crate::Activity::CallExternal | crate::Activity::HttpRequest
        ) || op.http.is_some()
        {
            return Some((
                "http",
                "Use a v1alpha2 provider for a named external operation.",
            ));
        }
        return Some((
            present?,
            "Remove settlement and reconciliationIntervalSeconds or use the v1alpha2 format.",
        ));
    }
    if op.activity == crate::Activity::RenderDocument {
        return Some((
            present?,
            "Leave out recovery. Flow recovers the document from its own table.",
        ));
    }
    if op.direct_http().is_some() || op.activity == crate::Activity::HttpRequest {
        // The mapping checks the effect, proof and recovery method together.
        return None;
    }
    let waits = match op.activity {
        crate::Activity::CallExternal if recovery.method != crate::Method::Read => false,
        crate::Activity::RequestPresentation
        | crate::Activity::OfferCredential
        | crate::Activity::RequestDecision
        | crate::Activity::AskAnOffice => true,
        crate::Activity::ProposalOperation => false,
        crate::Activity::CheckEvidence
        | crate::Activity::CheckCredentialStatus
        | crate::Activity::AwaitProposal => {
            return Some((
                present?,
                "Remove settlement and reconciliationIntervalSeconds from a read.",
            ))
        }
        crate::Activity::RunRegistryAction
        | crate::Activity::NotifyASystem
        | crate::Activity::RenderDocument
        | crate::Activity::StoreDocument
        | crate::Activity::GrantDocumentAccess
        | crate::Activity::SendMessage => false,
        crate::Activity::ReadRecord
        | crate::Activity::CallExternal
        | crate::Activity::HttpRequest => {
            return Some((
                present?,
                "Remove settlement and reconciliationIntervalSeconds from a read.",
            ))
        }
    };
    if recovery.settlement == Some(crate::Settlement::AfterCutoff) {
        return Some((
            settlement,
            "Use by-key settlement with business-key protection. No host can settle an operation after a cutoff.",
        ));
    }
    if recovery.settlement != Some(crate::Settlement::ByKey) {
        return Some((
            settlement,
            "Use by-key settlement only if the owner supports reconciliation by request key.",
        ));
    }
    if waits
        && recovery
            .reconciliation_interval_seconds
            .is_none_or(|t| t > recovery.window_seconds)
    {
        return Some((
            interval,
            "Set reconciliationIntervalSeconds to a positive interval no greater than windowSeconds.",
        ));
    }
    None
}

/// Fill in what the author left out. Only some activities of the v1alpha2
/// format have defaults.
pub(crate) fn recovery_contract(
    op: &mut crate::Operation,
    name: &str,
    v2: bool,
) -> Option<recovery::Issue> {
    if v2 && recovery::has_defaults(op) {
        recovery::fill(op);
        return None;
    }
    op.recovery.left_out.then(|| recovery::Issue {
        at: "/recovery".into(),
        message: format!("\"{name}\" does not say how a lost answer is recovered."),
        fix: "Write recovery. Only a step of format v1alpha2 that makes, stores or opens a document, sends a message, asks an office or runs a register action may leave it out."
            .into(),
    })
}

fn validate_provider(
    name: &str,
    mut export: FlowProvider,
    provider: &str,
    v2: bool,
) -> Result<FlowProvider, Errors> {
    if export.provider != provider || export.version.is_empty() {
        return Err(vec![file_error(name)]);
    }
    for (operation, variants) in &mut export.operations {
        for op in variants.iter_mut() {
            let found = recovery_contract(op, operation, v2).or_else(|| {
                v2.then(|| {
                    recovery::settlement_issue(op, operation)
                        .or_else(|| recovery::delivery_issue(op, operation))
                })
                .flatten()
            });
            if let Some(found) = found {
                return Err(vec![problem(
                    "operation.delivery",
                    operation,
                    &found.message,
                    &found.fix,
                )
                .at(name)]);
            }
            if op.activity == crate::Activity::HttpRequest && op.http.is_some() {
                return Err(vec![problem("http.author", operation,
                    "This provider includes the project request mapping.",
                    "Keep the approved signature here and define the request in flow.yaml under httpRequests.").at(name)]);
            }
            if let Some(roles) = op.native.as_ref().and_then(|n| n.answer_roles.as_ref()) {
                if !v2
                    || op.activity != crate::Activity::RequestDecision
                    || !(1..=16).contains(&roles.len())
                    || roles.iter().any(|(name, role)| {
                        registry_platform_yaml::LocalId::new(name).is_err() || !role.valid()
                    })
                {
                    return Err(vec![problem(
                        "provider.answer-roles", operation,
                        "The approval requires a bounded set of findings under the v1alpha2 group contract.",
                        "Re-export this decision from Casework. Check each policy, allowed outcome, relationship, item limit and revisit limit.",
                    ).at(name)]);
                }
            }
            if let Some((_, remedy)) = recovery_issue(op, v2) {
                return Err(vec![problem(
                    "operation.settlement",
                    operation,
                    "The selected operation has no supported safe exit.",
                    remedy,
                )
                .at(name)]);
            }
        }
    }
    if v2 {
        export.capability_version = Some(registry_platform_yaml::BoundedU32::new(2).unwrap());
    }
    Ok(export)
}

/// Import one independently pinned installed export, even before a process
/// uses it. Check all selections with the native project reader's rules.
/// The caller supplies identity and digest from outside the draft.
pub fn verify_provider(
    bytes: &[u8],
    provider: &str,
    approved_digest: &str,
) -> Result<FlowProvider, Errors> {
    if bytes.len() > MAXIMUM_DOCUMENT_BYTES
        || !qualified(provider)
        || sha256_uri(bytes) != approved_digest
    {
        return Err(vec![problem(
            "provider.untrusted",
            "",
            "The provider export does not match its independent approval.",
            "Check the installed provider identity and the digest of the original file.",
        )]);
    }
    let name = format!("contracts/providers/{provider}.json");
    let (decoded, v2) =
        decode_profiles::<FlowProvider>(&name, bytes, PROVIDER_FORMAT, PROVIDER_V2_FORMAT)?;
    let contract = validate_provider(&name, decoded.value, provider, v2)?;
    check_provider(&contract, v2).map_err(|d| vec![d.at(&name)])?;
    Ok(contract)
}

pub(crate) fn decode_profiles<T: DeserializeOwned>(
    name: &str,
    bytes: &[u8],
    original: FormatSpec<'static>,
    next: FormatSpec<'static>,
) -> Result<(Decoded<T>, bool), Errors> {
    let versions = [project_version(original), project_version(next)];
    let spec = FormatSpec {
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &versions,
            retired_api_versions: &[],
        },
        ..original
    };
    let decoded = decode::<T>(name, bytes, &spec)?;
    let v2 = decoded.document.envelope().api_version.as_deref() == Some(versions[1].name);
    Ok((decoded, v2))
}
fn text<'a>(files: &'a Index<Vec<u8>>, name: &str) -> Result<&'a str, Errors> {
    let data = files.get(name).ok_or_else(|| unavailable(name))?;
    std::str::from_utf8(data).map_err(|_source_not_utf8| vec![file_error(name)])
}

fn project_manifest(
    files: &Index<Vec<u8>>,
    non_regular: bool,
) -> Result<(Decoded<FlowProject>, Option<crate::Composition>), Errors> {
    let bytes = files.get(ROOT).ok_or_else(|| unavailable(ROOT))?;
    let (decoded, composition) = manifest(bytes)?;
    for (id, process) in &decoded.value.processes {
        if !named(&process.file, "processes/", ".bpmn")
            || non_regular && !files.contains_key(&process.file)
        {
            return Err(vec![decoded.document.diagnostic_at_value(
                Severity::Error,
                "config.invalid-value",
                &format!("/processes/{id}/file"),
                "The process must name a regular BPMN file in this project's processes directory.",
                "Use processes/<id>.bpmn and include the file itself, not a link.",
            ).into()]);
        }
    }
    Ok((decoded, composition))
}

pub(crate) const fn project_version(format: FormatSpec<'static>) -> ApiVersion<'static> {
    match format.envelope {
        EnvelopeRule::ApiVersionKind {
            api_versions: [version],
            ..
        } => *version,
        _ => panic!("a project schema must have exactly one version"),
    }
}

/// Check an in-memory editor snapshot. File names are project relative and all
/// references resolve against these bytes alone. No filesystem access occurs.
pub fn load_sources(files: Index<Vec<u8>>) -> Result<Project, Errors> {
    load_nested(files, 0, &mut crate::imports::Budget::default())
}
pub(crate) fn load_nested(
    files: Index<Vec<u8>>,
    depth: usize,
    budget: &mut crate::imports::Budget,
) -> Result<Project, Errors> {
    load_analyzed(
        files,
        depth,
        budget,
        &mut crate::authoring::Query::default(),
    )
}
pub(crate) fn manifest(
    root: &[u8],
) -> Result<(Decoded<FlowProject>, Option<crate::Composition>), Errors> {
    let fail = || vec![file_error(ROOT)];
    // Read a single envelope with both supported project versions. Dispatch
    // using the declared version before decoding fields, even when another
    // diagnostic is present. Never infer a version from a decoding failure.
    let versions = [
        project_version(PROJECT_FORMAT),
        project_version(PROJECT_V2_FORMAT),
    ];
    let spec = FormatSpec {
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &versions,
            retired_api_versions: &[],
        },
        removed_keys: &[RemovedKey {
            pointer: "/processes/*/schedule",
            replacement: "The schedule now stands under callers. Move it to callers.schedule.",
        }],
        ..PROJECT_FORMAT
    };
    let document = Reader::new(ROOT)
        .with_hook(&mut AuthoredExpressions)
        .read(root, &Expect::one(&spec))
        .map_err(report)?;
    // Keys in these maps are LocalIds. Serde reports a rejected map key
    // as an invalid value, unlike a rejected struct key.
    let project_errors = |input| {
        let mut errors = report(input);
        for error in &mut errors {
            let Some((parent, key)) = error.path.rsplit_once('/') else {
                continue;
            };
            let local_map = matches!(parent, "/processes" | "/connections" | "/copies")
                || matches!(
                    parent.split('/').collect::<Vec<_>>().as_slice(),
                    ["", "processes", _, "callable", "returns"]
                );
            if error.code == "config.invalid-value" && local_map && !local(key) {
                error.finding.code = "config.unknown-key".into();
            }
        }
        errors
    };
    let (value, composition) = match document.envelope().api_version.as_deref() {
        Some(name) if name == versions[0].name => (
            document.decode::<FlowProject>().map_err(project_errors)?,
            None,
        ),
        Some(name) if name == versions[1].name => {
            let value = document
                .decode::<crate::ProjectV2>()
                .map_err(project_errors)?;
            let paths: Vec<_> = value
                .scripts
                .keys()
                .map(|name| format!("/scripts/{name}"))
                .collect();
            let ids: Vec<_> = value
                .scripts
                .keys()
                .zip(&paths)
                .map(|(id, path)| AuthoredId::at_key(id, path))
                .collect();
            let collisions =
                local_id_collision_diagnostics(&document, "flow.project.collision", &ids);
            if !collisions.is_empty() {
                return Err(collisions.into_iter().map(Diagnostic::from).collect());
            }
            let (value, c) = value.split().map_err(|d| vec![authored(d, &document)])?;
            let mut ids = Index::new();
            for (key, schedule) in &c.schedules {
                let path = format!("/processes/{key}/callers/schedule/id");
                if let Some(previous) = ids.insert(schedule.id.to_string(), path.clone()) {
                    let mut d = document.diagnostic_at_value(
                        registry_platform_yaml::Severity::Error,
                        "flow.schedule.duplicate-id",
                        &path,
                        "Two schedules have the same identifier.",
                        "Give each schedule its own identifier in this project.",
                    );
                    document.add_related_value(&mut d, &previous, "The other schedule is here.");
                    return Err(vec![d.into()]);
                }
            }
            let entries: Vec<_> = ids
                .iter()
                .map(|(id, path)| AuthoredId::at_value(id, path))
                .collect();
            let collisions =
                local_id_collision_diagnostics(&document, "flow.schedule.collision", &entries);
            if !collisions.is_empty() {
                return Err(collisions.into_iter().map(Diagnostic::from).collect());
            }
            (value, Some(c))
        }
        _ => return Err(fail()),
    };
    let decoded = Decoded { value, document };
    let manifest = &decoded.value;
    if manifest.project.version.is_empty()
        || manifest.project.version.len() > 128
        || manifest.processes.is_empty()
        || manifest.processes.len() > 64
    {
        return Err(fail());
    }
    for (group, ids) in [
        ("processes", manifest.processes.keys().collect::<Vec<_>>()),
        (
            "connections",
            manifest.connections.keys().collect::<Vec<_>>(),
        ),
    ] {
        let keys: Vec<_> = ids.iter().map(|id| format!("/{group}/{id}")).collect();
        let authored: Vec<_> = ids
            .iter()
            .zip(&keys)
            .map(|(id, k)| AuthoredId::at_key(id, k))
            .collect();
        let collisions =
            local_id_collision_diagnostics(&decoded.document, "flow.project.collision", &authored);
        if !collisions.is_empty() {
            return Err(collisions.into_iter().map(Diagnostic::from).collect());
        }
    }
    Ok((decoded, composition))
}
/// Point a finding about flow.yaml at the key that the author has to change.
fn authored(d: Diagnostic, document: &registry_platform_yaml::Document) -> Diagnostic {
    let mut d = d.at(ROOT);
    let span = document
        .key_span_of(&d.path)
        .or_else(|| document.span_of(&d.path));
    if let (Some(span), Some(source)) = (span, &mut d.finding.source) {
        source.line = Some(span.start.line);
        source.column = Some(span.start.column);
    }
    d
}

fn step_problem(
    code: &str,
    files: &Index<Vec<u8>>,
    process: &crate::Process,
    step: &crate::Step,
    found: &recovery::Issue,
) -> Diagnostic {
    let file = &process.definition.file;
    let finding = problem(code, &step.id, &found.message, &found.fix).at(file);
    match text(files, file) {
        Ok(source) => xml::locate(finding, source),
        // An imported procedure keeps its source in its package.
        Err(_kept_in_its_package) => finding,
    }
}

/// The installation accepts a direct register action in one flow and under one
/// operation name only, and refuses a second one without naming it.
fn second_owner(plan: &Plan) -> Option<(&crate::Process, &crate::Step, recovery::Issue)> {
    let mut owners = BTreeMap::new();
    for root in plan
        .processes
        .values()
        .filter(|p| plan.callable(&p.id).is_none())
    {
        let reachable = plan
            .composition
            .as_ref()
            .map(|c| &c.requirements[&root.id].processes);
        for process in plan
            .processes
            .values()
            .filter(|p| reachable.map_or(p.id == root.id, |r| r.contains(&p.id)))
        {
            for step in process.steps.values() {
                let action = plan
                    .operation(step)
                    .filter(|op| op.exclusive_key.is_some())
                    .and_then(|op| op.settings.get("action"));
                let (Some(action), Some((alias, _))) = (action, step.reference.split_once('.'))
                else {
                    continue;
                };
                let target = (&plan.contracts[alias].provider, action);
                let (flow, first) = *owners.entry(target).or_insert((root, step));
                let (one, two) = (recovery::called(first), recovery::called(step));
                let (message, fix) = if flow.id != root.id {
                    (
                        format!(
                            r#"The flows "{}" and "{}" use the same register action "{action}", in "{one}" and "{two}". Only one flow can use it."#,
                            flow.id, root.id
                        ),
                        "Put both into one flow with a choice.",
                    )
                } else if first.reference != step.reference {
                    (
                        format!(
                            r#"In the flow "{}", "{one}" and "{two}" use the register action "{action}" under two operation names, {} and {}."#,
                            root.id, first.reference, step.reference
                        ),
                        "Use the same operation name in both steps.",
                    )
                } else {
                    continue;
                };
                let found = recovery::Issue {
                    at: String::new(),
                    message,
                    fix: fix.into(),
                };
                return Some((process, step, found));
            }
        }
    }
    None
}

/// What runs, but gives up sooner than it has to or takes an unproven answer
/// for true. A reason in the acceptance file of the project settles a warning.
pub(crate) fn warnings(project: &Project, root: &Path) -> Errors {
    let plan = &project.plan;
    if plan.composition.is_none() {
        return Vec::new();
    }
    let mut found: Errors = plan
        .processes
        .values()
        .flat_map(|process| process.steps.values().map(move |step| (process, step)))
        .flat_map(|(process, step)| {
            let op = plan.operation(step);
            let current = step
                .reference
                .split_once('.')
                .and_then(|(alias, _)| plan.contracts.get(alias))
                .is_some_and(|contract| contract.capability_version.is_some());
            let once = op
                .filter(|_| current)
                .and_then(|op| recovery::sent_once(op, recovery::called(step)))
                .map(|issue| ("operation.sent-once", issue));
            let unproven = op
                .and_then(recovery::unproven)
                .map(|issue| ("external.unproven-refusal", issue));
            once.into_iter().chain(unproven).map(move |(code, issue)| {
                let mut warning = step_problem(code, &project.sources, process, step, &issue);
                warning.finding.severity = Severity::Warning;
                if let Some(source) = &mut warning.finding.source {
                    source.file = root.join(&source.file).display().to_string();
                }
                warning
            })
        })
        .collect();
    if found.is_empty() {
        return found;
    }
    let mut report = Report::new(found.iter().map(|d| d.finding.as_ref().clone()).collect());
    apply_check_acceptances(root, &mut report);
    let mut judged = report.into_diagnostics().into_iter();
    for (warning, finding) in found.iter_mut().zip(&mut judged) {
        *warning.finding = finding;
    }
    found.extend(judged.map(Diagnostic::from));
    found
}

/// A refused contract names its operation. Its author knows the step, so say
/// the name that stands on the canvas.
fn name_steps(
    mut errors: Errors,
    files: &Index<Vec<u8>>,
    processes: &std::collections::BTreeMap<registry_platform_yaml::LocalId, crate::ProcessFile>,
    alias: &str,
    v2: bool,
) -> Errors {
    let steps: Vec<_> = processes
        .values()
        .filter_map(|decl| {
            let source = text(files, &decl.file).ok()?;
            if v2 {
                xml::process_v2(source, decl, false)
                    .or_else(|_not_an_entry| xml::process_v2(source, decl, true))
                    .ok()
            } else {
                xml::process(source, decl).ok()
            }
        })
        .flat_map(|p| p.steps.into_values())
        .collect();
    for error in &mut errors {
        let mut parts = error.finding.path.split('/').skip(1);
        let first = parts.next().unwrap_or_default();
        let operation = if first == "operations" {
            parts.next().unwrap_or_default()
        } else {
            first
        };
        let reference = format!("{alias}.{operation}");
        let label = steps
            .iter()
            .find(|s| s.reference == reference)
            .map(|step| recovery::called(step).to_owned())
            .or_else(|| {
                processes
                    .values()
                    .find_map(|decl| xml::service_label(text(files, &decl.file).ok()?, &reference))
            });
        let Some(label) = label else {
            continue;
        };
        let quoted = format!("\"{operation}\"");
        let label = format!("\"{label}\"");
        error.finding.message = match error.finding.message.strip_prefix(&quoted) {
            Some(rest) => format!("{label}{rest}"),
            None => format!("{label}: {}", error.finding.message),
        };
    }
    errors
}
pub(crate) fn load_analyzed(
    files: Index<Vec<u8>>,
    depth: usize,
    budget: &mut crate::imports::Budget,
    query: &mut crate::authoring::Query,
) -> Result<Project, Errors> {
    let fail = || vec![file_error(ROOT)];
    if files.len() > 512
        || files.values().any(|d| d.len() > MAXIMUM_DOCUMENT_BYTES)
        || files.values().map(Vec::len).sum::<usize>() > 24 * MAXIMUM_DOCUMENT_BYTES
    {
        return Err(fail());
    }
    let (decoded, composition) = project_manifest(&files, false)?;
    let v2 = composition.is_some();
    let Decoded {
        value: manifest,
        document,
    } = decoded;
    let mut consumed = BTreeSet::from([ROOT.to_string()]);
    let mut plan = Plan {
        capability_version: manifest.capability_version,
        composition,
        profile: if v2 {
            "registry-flow/v1alpha2"
        } else {
            "registry-flow/v1alpha1"
        },
        project: manifest.project,
        processes: Index::new(),
        decisions: Index::new(),
        contracts: Index::new(),
        local: Index::new(),
        provider_digests: Index::new(),
        copies: manifest
            .copies
            .into_iter()
            .map(|(id, c)| (id.to_string(), c))
            .collect(),
    };
    let mut examples = Index::new();
    let mut timelines = Index::new();
    for (name, bytes) in &files {
        if named(name, "examples/", ".json") {
            let e = if v2 {
                let (e, timeline) = decode::<crate::ExampleV2>(name, bytes, &EXAMPLE_V2_FORMAT)?
                    .value
                    .split()
                    .map_err(|d| vec![d.at(name)])?;
                timelines.insert(name.clone(), timeline);
                e
            } else {
                decode::<FlowExample>(name, bytes, &EXAMPLE_FORMAT)?.value
            };
            if !manifest.processes.contains_key(&e.process) {
                return Err(vec![file_error(name)]);
            }
            examples.insert(name.clone(), e);
            consumed.insert(name.clone());
        } else if name == CHECK_ACCEPTANCES_FILE {
            read_project_check_acceptances(name, bytes).map_err(report)?;
            consumed.insert(name.clone());
        }
    }
    for (alias, provider) in manifest.connections {
        if !qualified(&provider) || alias.as_str() == "local" {
            return Err(fail());
        }
        let name = format!("contracts/providers/{provider}.json");
        if !consumed.insert(name.clone()) {
            return Err(fail());
        }
        let bytes = files.get(&name).ok_or_else(|| unavailable(&name))?;
        let mut contract = provider_contract(&name, bytes, &provider, v2)
            .map_err(|errors| name_steps(errors, &files, &manifest.processes, &alias, v2))?;
        if let Err(d) = check_provider(&contract, v2) {
            let mut errors = Vec::new();
            if d.code == "flow.provider.field" {
                // Refuse the malformed export. When the remaining XML is
                // readable, point at the actual consuming ports as well.
                for (id, decl) in &manifest.processes {
                    let Ok(source) = text(&files, &decl.file) else {
                        continue;
                    };
                    let Ok(p) = xml::process(source, decl) else {
                        continue;
                    };
                    for (step, port) in p.invalid_consumers(&alias, &contract) {
                        let mut finding = problem(
                            "mapping.invalid",
                            &format!("{step}.{port}"),
                            "The selected provider field has an inconsistent type.",
                            "Choose a valid source of the required type.",
                        )
                        .at(&decl.file);
                        finding.examples = examples
                            .iter()
                            .filter(|(_, e)| &e.process == id)
                            .map(|(key, _)| key.clone())
                            .collect();
                        errors.push(xml::locate(finding, source));
                        if errors.len() >= 32 {
                            break;
                        }
                    }
                    if errors.len() >= 32 {
                        break;
                    }
                }
            }
            errors.push(d.at(&name));
            return Err(errors);
        }
        if contract.capability_version.is_some() && plan.capability_version.is_none() {
            return Err(vec![problem(
                "provider.capability",
                alias.as_str(),
                "This export requires capability version 2.",
                "Review the export and select capabilityVersion 2 in the project.",
            )
            .at(ROOT)]);
        }
        if let Some(c) = &mut plan.composition {
            for op in contract
                .operations
                .values_mut()
                .flatten()
                .filter(|op| op.activity == crate::Activity::HttpRequest)
            {
                let key = &op.settings["request"];
                let path = format!("httpRequests.{key}");
                let mismatch = || {
                    vec![problem("http.signature",&path,
                    "The project request does not match the approved connection, inputs or recovery limits.",
                    "Choose the request by name and use the exact exported connection alias, typed inputs and recovery policy.").at(ROOT)]
                };
                let id = registry_platform_yaml::LocalId::new(key)
                    .map_err(|_invalid_request_id| mismatch())?;
                let req = c.http_requests.remove(&id).ok_or_else(mismatch)?;
                if req.connection != alias
                    || serde_json::json!(&req.inputs) != serde_json::json!(&op.inputs)
                    || serde_json::json!(&req.recovery) != serde_json::json!(&op.recovery)
                {
                    return Err(mismatch());
                }
                let http = req.mapping();
                http.validate(&op.inputs, &op.outputs, &op.recovery)
                    .map_err(|mut d| {
                        d.field = format!("{path}.{}", d.field);
                        vec![d.at(ROOT)]
                    })?;
                op.http = Some(crate::external::Http::Direct(Box::new(http)));
            }
        }
        plan.provider_digests
            .insert(alias.to_string(), sha256_uri(bytes));
        plan.contracts.insert(alias.to_string(), contract);
    }
    if let Some(name) = plan
        .composition
        .as_ref()
        .and_then(|c| c.http_requests.keys().next())
    {
        return Err(vec![problem(
            "http.unbound",
            &format!("httpRequests.{name}"),
            "This request has no matching approved operation.",
            "Select a connection with an approved request and version or remove this definition.",
        )
        .at(ROOT)]);
    }
    for name in manifest.decisions {
        if !named(&name, "decisions/", ".dmn") {
            return Err(fail());
        }
        consumed.insert(name.clone());
        let read = if v2 {
            decision::read_v2
        } else {
            decision::read
        };
        let d = read(&name, text(&files, &name)?).map_err(|d| vec![d.at(&name)])?;
        if plan.decisions.insert(d.id.clone(), d).is_some() {
            return Err(vec![file_error(&name)]);
        }
    }
    if let Some(c) = &mut plan.composition {
        for (name, script) in &c.scripts {
            let file = &script.file;
            if !named(file, "scripts/", ".rhai") || !consumed.insert(file.clone()) {
                return Err(vec![file_error(file)]);
            }
            let source = files.get(file).ok_or_else(|| unavailable(file))?;
            let pins = crate::script::Pins::new(source, Default::default());
            let checked = script.compile(source, &pins).map_err(|d| vec![d])?;
            c.script_pins.insert(name.clone(), pins);
            c.compiled_scripts.insert(name.clone(), checked);
        }
    }
    for (key, origin) in &plan.copies {
        if !plan.decisions.contains_key(key)
            || key == origin.source.as_str()
            || origin.version.is_empty()
        {
            return Err(fail());
        }
    }
    let mut used = BTreeSet::new();
    let mut diagnostics = Vec::new();
    for (key, decl) in manifest.processes {
        if !consumed.insert(decl.file.clone()) {
            return Err(fail());
        }
        let affected = || {
            examples
                .iter()
                .filter(|(_, e)| e.process == key)
                .map(|(name, _)| name.clone())
                .collect()
        };
        let source = text(&files, &decl.file)?;
        let parsed = if let Some(c) = &mut plan.composition {
            c.definitions
                .insert(key.to_string(), sha256_uri(source.as_bytes()));
            xml::process_v2(source, &decl, c.interfaces.contains_key(key.as_str()))
        } else {
            xml::process(source, &decl)
        };
        let mut p = match parsed {
            Ok(p) => p,
            Err(error) => {
                let mut d = error.at(&decl.file);
                d.examples = affected();
                diagnostics.push(d);
                continue;
            }
        };
        if p.id != key.as_str() {
            return Err(vec![file_error(&decl.file)]);
        }
        let callable = plan.callable(&p.id).is_some();
        if let Err(d) = crate::callers::check(&p, plan.schedule(&p.id).is_some(), callable) {
            let mut d = authored(d, &document);
            d.examples = affected();
            diagnostics.push(d);
            continue;
        }
        if let Some(request) = p.steps[&p.start].reference.strip_prefix("local.") {
            let name = format!("contracts/requests/{request}.schema.json");
            if consumed.insert(name.clone()) {
                let bytes = files.get(&name).ok_or_else(|| unavailable(&name))?;
                let schema = decode::<RequestSchema>(&name, bytes, &JSON_SCHEMA)?;
                let fields = schema.value.into_fields().map_err(|mut d| {
                    d.object_id = request.into();
                    d.examples = affected();
                    // A missing bound has no position. Point to its property key.
                    if let Some(span) = d
                        .path
                        .rsplit_once('/')
                        .and_then(|(parent, _)| schema.document.key_span_of(parent))
                    {
                        d.finding.source = Some(registry_platform_yaml::Source {
                            file: name.clone(),
                            line: Some(span.start.line),
                            column: Some(span.start.column),
                        });
                    }
                    vec![d.at(&name)]
                })?;
                plan.local.insert(request.into(), fields);
            }
        }
        for step in p
            .steps
            .values()
            .filter(|s| s.kind == Kind::Decide || s.kind == Kind::Local && !s.reference.is_empty())
        {
            used.insert(step.reference.clone());
        }
        if let Err(mut d) = if v2 {
            Ok(())
        } else {
            plan.check_process(&mut p, query)
        } {
            if d.file.is_empty() {
                d = d.at(&decl.file)
            }
            d.examples = affected();
            let consumers = p.affected(&d.object_id);
            if !consumers.is_empty() {
                d.affected = Some(Box::new(consumers));
            }
            let source = text(&files, &d.file)?;
            diagnostics.push(xml::locate(d, source));
            for mut extra in query.additional.drain(..) {
                extra.examples = affected();
                diagnostics.push(xml::locate(extra.at(&decl.file), source));
            }
        }
        for step in p.steps.values_mut() {
            recovery::fill_step(step, &plan.contracts);
        }
        plan.processes.insert(p.id.clone(), p);
    }
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    if let Some(c) = &plan.composition {
        // Resolve local names before expanding imports. An imported procedure
        // does not expose its private script namespace to the calling project.
        let mut called = BTreeSet::new();
        for p in plan.processes.values() {
            for step in p.steps.values() {
                if let Some(crate::local::Local::Script(name)) = &step.local {
                    if !c.scripts.contains_key(name) {
                        let d = problem(
                            "script.unavailable",
                            &step.id,
                            "This step does not select a packaged script.",
                            "Select a reviewed Rhai declaration from scripts in flow.yaml.",
                        )
                        .at(&p.definition.file);
                        return Err(vec![xml::locate(d, text(&files, &p.definition.file)?)]);
                    }
                    called.insert(name.as_str());
                }
            }
        }
        if let Some((name, script)) = c
            .scripts
            .iter()
            .find(|(name, _)| !called.contains(name.as_str()))
        {
            return Err(vec![problem(
                "script.unused",
                name,
                "No process uses this script.",
                "Select the script in a scriptTask or remove its file and declaration.",
            )
            .at(&script.file)]);
        }
        crate::imports::resolve(&mut plan, &files, &mut consumed, &mut used, depth, budget)?;
        for p in plan.processes.values() {
            for step in p.steps.values() {
                if let Some(found) = recovery::fixed_value_issue(&plan, step) {
                    return Err(vec![step_problem(
                        "operation.delivery",
                        &files,
                        p,
                        step,
                        &found,
                    )]);
                }
            }
        }
        let owners: Index<_> = plan
            .processes
            .iter()
            .map(|(key, p)| (p.definition.file.clone(), key.clone()))
            .collect();
        plan.prepare_composition(query).map_err(|d| {
            let file = d.file.clone();
            std::iter::once(d)
                .chain(query.additional.drain(..))
                .map(|mut d| {
                    let source = if d.file.is_empty() { &file } else { &d.file };
                    if let Some(process) = owners.get(source) {
                        d.examples = examples
                            .iter()
                            .filter(|(_, e)| e.process.as_str() == process)
                            .map(|(name, _)| name.clone())
                            .collect();
                    }
                    match files.get(source).and_then(|b| std::str::from_utf8(b).ok()) {
                        Some(t) if source.ends_with(".bpmn") => {
                            let path = source.clone();
                            xml::locate(d.at(&path), t)
                        }
                        _ => d,
                    }
                })
                .collect::<Errors>()
        })?;
    }
    for (alias, contract) in plan.contracts.iter().filter(|_| v2) {
        for (operation, variants) in &contract.operations {
            if variants
                .iter()
                .skip(1)
                .any(|op| recovery::has_defaults(op) && !recovery::same_recovery(op, &variants[0]))
            {
                let path = format!("contracts/providers/{}.json", contract.provider);
                return Err(vec![problem(
                    "operation.recovery",
                    operation,
                    &format!("The contracts of {alias}.{operation} have different retries."),
                    "Give them the same recovery, or an operation name of their own.",
                )
                .at(&path)]);
            }
        }
    }
    for p in plan.processes.values() {
        for step in p.steps.values() {
            if let Some(found) = recovery::step_issue(&plan, p, step) {
                return Err(vec![step_problem(
                    "operation.delivery",
                    &files,
                    p,
                    step,
                    &found,
                )]);
            }
        }
    }
    if let Some((process, step, found)) = second_owner(&plan) {
        return Err(vec![step_problem(
            "exclusive.owner",
            &files,
            process,
            step,
            &found,
        )]);
    }
    if let Some(d) = plan.decisions.values().find(|d| !used.contains(&d.id)) {
        let finding = problem(
            "decision.unused",
            &d.id,
            "No process uses this decision.",
            "Reference the decision in a process or remove its file and entry in flow.yaml.",
        )
        .at(&d.file);
        return Err(vec![xml::locate(finding, text(&files, &d.file)?)]);
    }
    if let Some(name) = files.keys().find(|name| !consumed.contains(*name)) {
        return Err(vec![problem(
            "project.unreferenced",
            "",
            "This file is not used by the project.",
            "Reference this file or move it outside the project. Keep notes in a sibling directory.",
        )
        .at(name)]);
    }
    for (name, timeline) in &mut timelines {
        let example = examples.get_mut(name).ok_or_else(fail)?;
        let process = &plan.processes[example.process.as_str()];
        if !process.rounds.is_empty() {
            for path in timeline
                .events
                .iter_mut()
                .filter_map(|e| e.step.as_mut())
                .chain(example.expect.calls.iter_mut().map(|c| &mut c.step))
                .chain(example.expect.route.iter_mut().flatten())
            {
                process.expand_round(path);
            }
        }
    }
    Ok(Project {
        plan,
        examples,
        timelines,
        sources: files,
        source_root: None,
    })
}

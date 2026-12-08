use super::{
    browser::BrowserServer, external_breg, plan, preview::BuildPlan,
    products::SessionPreviewUpdate, read_json, write_private, ProductRunner, RunInput,
};
use anyhow::{ensure, Context, Result};
use registry_platform_config::{SecretProvider, SecretReference};
use registry_platform_yaml::{LocalId, Reader};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const POINTER: &str = "functions-generation.json";
const STATE: &str = "functions-watch.json";
const RECEIPT: &str = "functions-active.json";
const INPUTS: &str = "function-inputs.json";
const POLL: Duration = Duration::from_millis(500);
const MAX_FILES: usize = 8192;
const MAX_DOCUMENT: u64 = registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1;
const INPUT_SCAN_ERROR: &str = "Cannot read watched preview inputs.";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct BuildDiagnostic {
    file: String,
    line: usize,
    message: String,
}

impl BuildDiagnostic {
    fn generic() -> Self {
        Self {
            file: "service.yaml".to_owned(),
            line: 1,
            message: "Preview build failed. Inspect the owner-only run build log.".to_owned(),
        }
    }

    fn input_scan() -> Self {
        Self {
            message: INPUT_SCAN_ERROR.to_owned(),
            ..Self::generic()
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct WatchState {
    enabled: bool,
    attempted: u64,
    restart_needed: Option<String>,
    build_error: Option<BuildDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<SessionActivation>,
}

impl WatchState {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            attempted: 1,
            restart_needed: None,
            build_error: None,
            session: None,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionActivation {
    generation: u64,
    runtime_config: PathBuf,
    activated_at: u64,
    unsandboxed_functions: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("could not restore the Session preview: {0}")]
pub(super) struct SessionRestartFailed(#[source] anyhow::Error);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    generation: u64,
    attempted: u64,
    last_reload: Option<u64>,
    startup_failed: bool,
}

fn receipt(root: &Path) -> Result<Option<Receipt>> {
    let path = root.join(RECEIPT);
    path.try_exists()?
        .then(|| read_json(&path, 1024))
        .transpose()
}

fn write_state(root: &Path, state: &WatchState) -> Result<()> {
    write_private(&root.join(STATE), &serde_json::to_vec(state)?)
}

pub(super) fn add_status(root: &Path, report: &mut Value) -> Result<()> {
    if report["status"] != "ready" {
        return Ok(());
    }
    let file = root.join(STATE);
    if !file.try_exists()? {
        return Ok(());
    }
    let state: WatchState = read_json(&file, 64 * 1024)?;
    let base = state
        .session
        .as_ref()
        .map_or(1, |session| session.generation);
    let receipt = receipt(root)?.filter(|receipt| receipt.generation >= base);
    let generation = receipt.as_ref().map_or(base, |receipt| receipt.generation);
    let last_reload = receipt
        .as_ref()
        .and_then(|receipt| receipt.last_reload)
        .or_else(|| state.session.as_ref().map(|session| session.activated_at));
    if let Some(session) = &state.session {
        report["runtimeConfigs"]["session"] = json!(session.runtime_config);
        if let Some(substitutions) = report["substitutions"].as_array_mut() {
            substitutions.retain(|entry| entry != super::PREVIEW_SANDBOX_SUBSTITUTION);
        }
        if session.unsandboxed_functions {
            super::add_substitution(report, super::PREVIEW_SANDBOX_SUBSTITUTION);
        }
    }
    let mut status =
        json!({"watching": state.enabled, "generation": generation, "lastReload": last_reload});
    let restart_needed = state.restart_needed.is_some();
    if let Some(message) = state.restart_needed {
        status["restartNeeded"] = json!(message);
    }
    if let Some(error) = state.build_error {
        status["buildError"] = json!(error);
    } else if !restart_needed {
        if let Some(receipt) =
            receipt.filter(|receipt| receipt.attempted == state.attempted && receipt.startup_failed)
        {
            status["startupError"] = json!({ "file": "service.yaml", "line": 1,
                "message": format!("Preview generation {} could not be activated. Inspect the owner-only preview runtime log.", receipt.attempted) });
        } else if state.attempted > generation {
            status["pendingGeneration"] = json!(state.attempted);
        }
    }
    report["functionReload"] = status;
    Ok(())
}

#[derive(PartialEq, Eq)]
struct ChangeStamp {
    inode: u64,
    length: u64,
    updated: (i64, i64, i64, i64),
}

type Snapshot = BTreeMap<PathBuf, Option<ChangeStamp>>;

fn watch_file(project: &Path, relative: &Path, files: &mut Snapshot) -> Result<()> {
    ensure!(
        files.len() < MAX_FILES || files.contains_key(relative),
        "too many function build inputs"
    );
    let path = project.join(relative);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => Some(ChangeStamp {
            inode: metadata.ino(),
            length: metadata.len(),
            updated: (
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    files.insert(relative.to_owned(), metadata);
    Ok(())
}

fn watch_functions(
    project: &Path,
    relative: &Path,
    depth: usize,
    files: &mut Snapshot,
) -> Result<()> {
    ensure!(
        depth <= 64,
        "function source directory is too deeply nested"
    );
    watch_file(project, relative, files)?;
    let directory = project.join(relative);
    if !fs::symlink_metadata(&directory).is_ok_and(|metadata| metadata.is_dir()) {
        return Ok(());
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "node_modules" || name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        watch_functions(project, &relative.join(name), depth + 1, files)?;
    }
    Ok(())
}

fn watch_page(
    project: &Path,
    relative: &Path,
    output: &Path,
    depth: usize,
    visited: &mut usize,
    files: &mut Snapshot,
) -> Result<()> {
    if relative == output {
        return Ok(());
    }
    let name = relative.file_name().unwrap_or_default().to_string_lossy();
    if matches!(name.as_ref(), "node_modules" | "generated")
        || name.starts_with('.')
        || ["~", ".tmp", ".temp", ".swp", ".swx", ".bak", ".tsbuildinfo"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
    {
        return Ok(());
    }
    *visited += 1;
    ensure!(
        depth <= 64 && *visited <= MAX_FILES,
        "too many preview page inputs"
    );
    let path = project.join(relative);
    if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
        // Directory mtimes include writes to excluded files and output.
        for entry in fs::read_dir(path)? {
            watch_page(
                project,
                &relative.join(entry?.file_name()),
                output,
                depth + 1,
                visited,
                files,
            )?;
        }
        Ok(())
    } else {
        watch_file(project, relative, files)
    }
}

fn read_authored_bytes(project: &Path, name: &str) -> Result<(Vec<u8>, String)> {
    let path = project.join(name);
    ensure!(
        path.canonicalize()? == path,
        "preview declaration must be a regular project file"
    );
    let bytes = plan::read(&path, MAX_DOCUMENT)?;
    let digest = registry_platform_config::sha256_uri(&bytes);
    Ok((bytes, digest))
}

fn parse_authored(name: &str, bytes: &[u8]) -> Result<Value> {
    let node = Reader::new(name)
        .scan(bytes)?
        .context("missing preview declaration")?;
    Ok(node.to_json_value())
}

fn read_authored(project: &Path, name: &str) -> Result<(Value, String)> {
    let (bytes, digest) = read_authored_bytes(project, name)?;
    Ok((parse_authored(name, &bytes)?, digest))
}

fn safe_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        && path
            .to_str()
            .is_some_and(|path| !path.chars().any(char::is_control))
}

fn without(object: &Value, fields: &[&str]) -> Value {
    let mut value = object.clone();
    if let Some(object) = value.as_object_mut() {
        for field in fields {
            object.remove(*field);
        }
    }
    value
}

fn dev_wiring(value: &Value) -> Value {
    let mut wiring = value.clone();
    if let Some(preview) = wiring.get_mut("preview") {
        *preview = without(preview, &["secrets"]);
    }
    wiring
}

fn session_declaration_restart(
    before: &Value,
    after: &Value,
    active_digest: &str,
    edited_digest: &str,
    run_id: &str,
) -> Option<String> {
    if !session_declaration_pending(active_digest, edited_digest) {
        return None;
    }
    let previous = before["functions"].as_object();
    let edited = after["functions"].as_object();
    let names: BTreeSet<_> = previous
        .into_iter()
        .chain(edited)
        .flat_map(|functions| functions.keys())
        .collect();
    if names.is_empty() {
        return None;
    }
    let changes: Vec<_> = names
        .into_iter()
        .filter(|name| LocalId::new(name.as_str()).is_ok())
        .filter_map(|name| {
            match (
                previous.and_then(|items| items.get(name)),
                edited.and_then(|items| items.get(name)),
            ) {
                (None, Some(_)) => Some(format!("function {name} added")),
                (Some(_), None) => Some(format!("function {name} removed")),
                (Some(original), Some(updated)) if original["limits"] != updated["limits"] => {
                    Some(format!("{name} limits changed"))
                }
                (Some(original), Some(updated)) if original != updated => {
                    Some(format!("function {name} changed"))
                }
                _ => None,
            }
        })
        .collect();
    let reason = if !changes.is_empty() {
        changes.join(", ")
    } else if before == after {
        "formatting or comments changed".to_owned()
    } else {
        "the service declaration changed".to_owned()
    };
    Some(format!(
        "Restart needed because service.yaml changed ({reason}). The running preview still serves the previous declarations. Run `rstack dev stop {run_id}` and repeat your `rstack dev start` command."
    ))
}

fn session_declaration_pending(active_digest: &str, edited_digest: &str) -> bool {
    edited_digest.strip_prefix("sha256:") != Some(active_digest)
}

fn session_function_edit(before: &Value, after: &Value) -> bool {
    if before["functions"] == after["functions"]
        || without(before, &["functions"]) != without(after, &["functions"])
    {
        return false;
    }
    let previous = before["functions"].as_object();
    after["functions"]
        .as_object()
        .into_iter()
        .flatten()
        .all(|(name, function)| {
            previous
                .and_then(|functions| functions.get(name))
                .is_none_or(|old| without(old, &["limits"]) == without(function, &["limits"]))
        })
}

fn service_for_reload<'a>(
    live: &'a Value,
    edited: Option<&'a Value>,
    session_pending: bool,
) -> &'a Value {
    if session_pending {
        live
    } else {
        edited.expect("an unpinned declaration was parsed")
    }
}

fn invalid_session_declaration_restart(run_id: &str) -> String {
    format!(
        "Restart needed because service.yaml is invalid. Correct the syntax or restore the checked service.yaml before restarting. The running preview still serves the previous declarations. Run `rstack dev stop {run_id}` and repeat your `rstack dev start` command."
    )
}

fn restart_needed(before: &Value, after: &Value, host: bool) -> Option<String> {
    let refusal = |name, field| Some(format!("restart needed: {name} {field} changed"));
    if without(before, &["functions"]) != without(after, &["functions"]) {
        return refusal("service", "declaration");
    }
    let functions = after["functions"].as_object()?;
    let original = before["functions"].as_object();
    let existing = original
        .into_iter()
        .flat_map(|map| map.values())
        .collect::<Vec<_>>();
    for (name, function) in functions {
        if LocalId::new(name.as_str()).is_err() {
            continue;
        }
        if let Some(prior) = original.and_then(|items| items.get(name)) {
            let prior = without(prior, &["limits", "secrets"]);
            let next = without(function, &["limits", "secrets"]);
            if prior != next {
                let field = [
                    "callers",
                    "asCaller",
                    "asService",
                    "connections",
                    "outbound",
                ]
                .into_iter()
                .find(|field| prior[*field] != next[*field])
                .unwrap_or("declaration");
                return refusal(name, field);
            }
            continue;
        }
        if !host {
            return refusal(name, "function host");
        }
        if ["machine", "coordinator"]
            .into_iter()
            .any(|key| !function["callers"][key].is_null())
        {
            return refusal(name, "callers");
        }
        for field in ["asCaller", "connections"] {
            if function[field]
                .as_array()
                .into_iter()
                .flatten()
                .any(|value| {
                    !existing.iter().any(|candidate| {
                        candidate[field]
                            .as_array()
                            .is_some_and(|values| values.contains(value))
                    })
                })
            {
                return refusal(name, field);
            }
        }
        let role = &function["asService"];
        if !role.is_null()
            && !existing.iter().any(|candidate| {
                let current = &candidate["asService"];
                current["role"] == role["role"]
                    && role["products"].as_array().is_some_and(|products| {
                        current["products"].as_array().is_some_and(|known| {
                            products.iter().all(|product| known.contains(product))
                        })
                    })
            })
        {
            return refusal(name, "asService");
        }
    }
    None
}

fn build_diagnostic(log: &str, files: &BTreeSet<PathBuf>) -> BuildDiagnostic {
    for line in log.lines() {
        let Some((location, code)) = line.split_once(" TS") else {
            continue;
        };
        let Some((file, row_and_column)) = location.split_once(':') else {
            continue;
        };
        let Some((row, column)) = row_and_column.split_once(':') else {
            continue;
        };
        if !safe_relative(Path::new(file))
            || !files.contains(Path::new(file))
            || !(4..=5).contains(&code.len())
            || !code.bytes().all(|byte| byte.is_ascii_digit())
            || column.parse::<usize>().is_err()
        {
            continue;
        }
        if let Ok(line) = row.parse::<usize>() {
            if line == 0 {
                continue;
            }
            return BuildDiagnostic {
                file: file.to_owned(),
                line,
                message: format!("TS{code}"),
            };
        }
    }
    BuildDiagnostic::generic()
}

fn reload_input_changed(before: &Snapshot, after: &Snapshot, session_file: Option<&Path>) -> bool {
    before.iter().chain(after).any(|(path, _)| {
        !matches!(path.to_str(), Some("dev.yaml" | "service.yaml"))
            && session_file != Some(path.as_path())
            && before.get(path) != after.get(path)
    })
}

fn reload_diagnostic(
    build: Option<&BuildDiagnostic>,
    declaration: Option<&BuildDiagnostic>,
) -> Option<BuildDiagnostic> {
    build.cloned().or_else(|| declaration.cloned())
}

pub(super) struct Watcher {
    root: PathBuf,
    dev: Value,
    service: Value,
    host: bool,
    page: Option<(PathBuf, PathBuf, bool)>,
    state: WatchState,
    build_error: Option<BuildDiagnostic>,
    declaration_error: Option<BuildDiagnostic>,
    inputs: BTreeSet<PathBuf>,
    secrets: BTreeSet<PathBuf>,
    session_file: Option<PathBuf>,
    snapshot: Snapshot,
    pending: Option<(u64, Value, Instant)>,
    session_plan: Option<Arc<BuildPlan>>,
    refused_declaration: Option<String>,
    next_poll: Instant,
}

struct Candidate {
    generation: u64,
    service: Value,
    replacement: Option<Box<SessionReplacement>>,
}

struct SessionReplacement {
    build: BuildPlan,
    secrets: Option<BTreeMap<LocalId, SecretReference>>,
}

impl Watcher {
    pub(super) fn start(root: &Path, input: &RunInput) -> Result<Option<Self>> {
        let Some(preview) = &input.preview else {
            return Ok(None);
        };
        let state = WatchState::new(!input.no_watch);
        write_state(root, &state)?;
        if input.no_watch {
            return Ok(None);
        }
        let (dev, dev_digest) = read_authored(&input.project, "dev.yaml")?;
        let (service, service_digest) = read_authored(&input.project, "service.yaml")?;
        if let Some(expected) = &input.authored_digests {
            ensure!(
                expected.dev == dev_digest && expected.service.as_ref() == Some(&service_digest),
                "preview declarations changed before function watching started; start again"
            );
        }
        let ui = &preview.plan.ui;
        let session_file = preview
            .plan
            .authored_session
            .as_ref()
            .map(|session| {
                session
                    .file
                    .strip_prefix(&input.project)
                    .map(Path::to_owned)
            })
            .transpose()?;
        let page = if input.strict || ui.dev.is_none() {
            Some((
                ui.project.strip_prefix(&input.project)?.to_owned(),
                ui.output.strip_prefix(&input.project)?.to_owned(),
                ui.build.is_some(),
            ))
        } else {
            None
        };
        let mut watcher = Self {
            root: root.to_owned(),
            dev,
            service,
            host: preview.plan.serves_functions(),
            page,
            state,
            build_error: None,
            declaration_error: None,
            inputs: BTreeSet::new(),
            secrets: BTreeSet::new(),
            session_file,
            snapshot: BTreeMap::new(),
            pending: None,
            session_plan: None,
            refused_declaration: None,
            next_poll: Instant::now() + POLL,
        };
        watcher.set_secret_paths(
            input
                .plan
                .preview
                .as_ref()
                .and_then(|preview| preview.secrets.as_ref()),
        );
        watcher.snapshot = watcher.snapshot(&input.project)?;
        Ok(Some(watcher))
    }

    fn set_secret_paths(&mut self, refs: Option<&BTreeMap<LocalId, SecretReference>>) {
        self.secrets = refs
            .into_iter()
            .flat_map(|secrets| secrets.values())
            .filter(|reference| reference.provider() == SecretProvider::File)
            .map(|reference| Path::new("fixture").join(reference.name()))
            .collect();
    }

    fn snapshot(&self, project: &Path) -> Result<Snapshot> {
        let mut files = BTreeMap::new();
        for path in [Path::new("dev.yaml"), Path::new("service.yaml")]
            .into_iter()
            .chain(self.inputs.iter().map(PathBuf::as_path))
            .chain(self.secrets.iter().map(PathBuf::as_path))
            .chain(self.session_file.as_deref())
        {
            if safe_relative(path) {
                watch_file(project, path, &mut files)?;
            }
        }
        watch_functions(project, Path::new("functions"), 0, &mut files)?;
        if let Some((ui, output, declared)) = &self.page {
            let mut visited = 0;
            if *declared {
                watch_page(project, ui, output, 0, &mut visited, &mut files)?;
            } else {
                for directory in ["src", "public"] {
                    watch_page(
                        project,
                        &ui.join(directory),
                        output,
                        0,
                        &mut visited,
                        &mut files,
                    )?;
                }
            }
        }
        Ok(files)
    }

    pub(super) fn capture_initial_inputs(&mut self, artifact: &Path, project: &Path) -> Result<()> {
        self.capture_inputs(artifact)?;
        for path in &self.inputs {
            if !self.snapshot.contains_key(path) {
                watch_file(project, path, &mut self.snapshot)?;
            }
        }
        Ok(())
    }

    fn capture_inputs(&mut self, artifact: &Path) -> Result<()> {
        let file = artifact.join(INPUTS);
        if file.try_exists()? {
            let paths: Vec<PathBuf> = read_json(&file, 512 * 1024)?;
            ensure!(
                paths.len() <= MAX_FILES && paths.iter().all(|path| safe_relative(path)),
                "invalid function build inputs"
            );
            self.inputs = paths.into_iter().collect();
        }
        Ok(())
    }

    pub(super) fn poll(
        &mut self,
        input: &RunInput,
        products: &mut ProductRunner<'_>,
        browser: Option<&BrowserServer>,
        run_deadline: Instant,
    ) -> Result<()> {
        if Instant::now() < self.next_poll {
            return Ok(());
        }
        self.next_poll = Instant::now() + POLL;
        if let Some((generation, service, deadline)) = &self.pending {
            if let Some(receipt) =
                receipt(&self.root)?.filter(|receipt| receipt.attempted == *generation)
            {
                if receipt.generation == *generation {
                    let historical = &mut self.service["functions"];
                    if historical.is_null() {
                        *historical = json!({});
                    }
                    if let (Some(historical), Some(served)) =
                        (historical.as_object_mut(), service["functions"].as_object())
                    {
                        for (name, declaration) in served {
                            historical
                                .entry(name.clone())
                                .or_insert_with(|| declaration.clone());
                        }
                    }
                }
                self.pending = None;
            } else if Instant::now() < *deadline {
                // Serialize publication until the preview accepts or rejects
                // the previous candidate. An edit during activation remains
                // visible against the pre-build snapshot.
                return Ok(());
            } else {
                self.pending = None;
                self.build_error = Some(BuildDiagnostic {
                    message: "The preview did not acknowledge the build generation. Inspect its owner-only runtime log.".to_owned(),
                    ..BuildDiagnostic::generic()
                });
                self.refresh_diagnostic();
                write_state(&self.root, &self.state)?;
            }
        }
        let snapshot = match self.snapshot(&input.project) {
            Ok(snapshot) => snapshot,
            Err(_) => {
                let error = BuildDiagnostic::input_scan();
                if self.state.build_error.as_ref() != Some(&error) {
                    self.publish_failure(error)?;
                }
                return Ok(());
            }
        };
        if snapshot == self.snapshot
            && self
                .state
                .build_error
                .as_ref()
                .is_none_or(|error| error.message != INPUT_SCAN_ERROR)
        {
            return Ok(());
        }
        // The build may add imports. Keep the pre-build snapshot of files
        // already watched so a save during the build is seen on the next poll.
        let reload_input_changed =
            reload_input_changed(&self.snapshot, &snapshot, self.session_file.as_deref());
        let service_declaration_changed = self.snapshot.get(Path::new("service.yaml"))
            != snapshot.get(Path::new("service.yaml"))
            || self
                .session_file
                .as_ref()
                .is_some_and(|path| self.snapshot.get(path) != snapshot.get(path));
        let mut tracked = self.snapshot.keys().cloned().collect::<BTreeSet<_>>();
        tracked.extend(snapshot.keys().cloned());
        let previous = std::mem::replace(&mut self.snapshot, snapshot);
        let result = self.rebuild(
            input,
            products,
            run_deadline,
            reload_input_changed,
            service_declaration_changed,
        );
        let post = match self.snapshot(&input.project) {
            Ok(post) => post,
            Err(_) => {
                // Retry the same edit once the scan succeeds. Keep the
                // active candidate and its declaration history intact.
                self.snapshot = previous;
                return self.publish_failure(BuildDiagnostic::input_scan());
            }
        };
        self.snapshot.retain(|path, _| post.contains_key(path));
        self.snapshot
            .extend(post.into_iter().filter(|(path, _)| !tracked.contains(path)));
        match result {
            Ok(Some(Candidate {
                generation,
                service,
                replacement: Some(replacement),
            })) => {
                let active = receipt(&self.root)?
                    .map_or(1, |receipt| receipt.generation)
                    .max(
                        self.state
                            .session
                            .as_ref()
                            .map_or(1, |session| session.generation),
                    );
                let browser = browser.context("missing preview issuer for Session replacement")?;
                let directory = self.root.join(format!("generation-{generation}"));
                let update = SessionPreviewUpdate {
                    build: &replacement.build,
                    directory: &directory,
                    secrets: replacement.secrets.as_ref(),
                    generation,
                    active_generation: active,
                };
                match products
                    .replace_session_preview(update, browser, run_deadline)
                    .map_err(SessionRestartFailed)?
                {
                    Some(runtime_config) => {
                        self.host = replacement.build.serves_functions();
                        self.session_plan = Some(Arc::new(replacement.build));
                        self.service = service;
                        self.refused_declaration = None;
                        self.state.session = Some(SessionActivation {
                            generation,
                            runtime_config,
                            activated_at: super::clock().map_err(SessionRestartFailed)?,
                            unsandboxed_functions: self.host
                                && super::preview_runs_without_sandbox(&self.root)
                                    .map_err(SessionRestartFailed)?,
                        });
                        self.state.attempted = generation;
                        self.state.restart_needed = None;
                        self.build_error = None;
                        self.refresh_diagnostic();
                        write_state(&self.root, &self.state).map_err(SessionRestartFailed)?;
                    }
                    None => {
                        self.refused_declaration =
                            Some(format!("sha256:{}", replacement.build.declaration_digest));
                        self.publish(generation, Some(BuildDiagnostic {
                            message: "Registry Session could not load the edited preview. The previous generation is ready. Inspect the owner-only Session and application logs.".to_owned(),
                            ..BuildDiagnostic::generic()
                        }))?;
                    }
                }
            }
            Ok(Some(Candidate {
                generation,
                service,
                replacement: None,
            })) => {
                if self.publish(generation, None).is_err() {
                    return self.publish_failure(BuildDiagnostic::generic());
                }
                self.pending = Some((
                    generation,
                    service,
                    Instant::now() + Duration::from_secs(30),
                ));
            }
            Ok(None) => {}
            Err(error) => self.publish_failure(error)?,
        }
        Ok(())
    }

    fn rebuild(
        &mut self,
        input: &RunInput,
        products: &ProductRunner<'_>,
        run_deadline: Instant,
        reload_input_changed: bool,
        service_declaration_changed: bool,
    ) -> std::result::Result<Option<Candidate>, BuildDiagnostic> {
        let (dev, _) = read_authored(&input.project, "dev.yaml")
            .map_err(|error| authored_failure("dev.yaml", &error))?;
        let (service_bytes, service_digest) =
            read_authored_bytes(&input.project, "service.yaml")
                .map_err(|error| authored_failure("service.yaml", &error))?;
        let session_plan = self.session_plan.clone();
        let preview = input
            .session_binary
            .as_ref()
            .and(input.preview.as_ref())
            .map(|preview| session_plan.as_deref().unwrap_or(&preview.plan));
        let session_pending = preview.is_some_and(|preview| {
            session_declaration_pending(&preview.declaration_digest, &service_digest)
        });
        let service = match parse_authored("service.yaml", &service_bytes) {
            Ok(service) => {
                self.declaration_error = None;
                Some(service)
            }
            Err(error) if session_pending => {
                self.declaration_error = Some(authored_failure("service.yaml", &error));
                None
            }
            Err(error) => return Err(authored_failure("service.yaml", &error)),
        };
        self.refresh_diagnostic();
        let replace_session = session_pending
            && (service_declaration_changed
                || self.refused_declaration.as_ref() != Some(&service_digest))
            && service
                .as_ref()
                .is_some_and(|service| session_function_edit(&self.service, service));
        let session_restart = preview.and_then(|preview| {
            if let Some(service) = service.as_ref() {
                session_declaration_restart(
                    &self.service,
                    service,
                    &preview.declaration_digest,
                    &service_digest,
                    &input.run_id,
                )
            } else {
                Some(invalid_session_declaration_restart(&input.run_id))
            }
        });
        let using_live_declaration = session_pending && !replace_session;
        let pinned_service =
            service_for_reload(&self.service, service.as_ref(), using_live_declaration).clone();
        let dev_restart = dev_wiring(&dev) != dev_wiring(&self.dev);
        let restart = if dev_restart {
            Some("restart needed: development preview wiring changed".to_owned())
        } else if replace_session {
            None
        } else {
            session_restart.or_else(|| {
                service
                    .as_ref()
                    .and_then(|edited| restart_needed(&self.service, edited, self.host))
            })
        };
        if let Some(message) = restart {
            eprintln!("{message}");
            self.state.restart_needed = Some(message);
            self.refresh_diagnostic();
            write_state(&self.root, &self.state).map_err(|_| BuildDiagnostic::generic())?;
            if dev_restart || !session_pending || !reload_input_changed {
                return Ok(None);
            }
        } else {
            self.state.restart_needed = None;
            if preview.is_some()
                && service_declaration_changed
                && !reload_input_changed
                && !replace_session
            {
                self.refresh_diagnostic();
                write_state(&self.root, &self.state).map_err(|_| BuildDiagnostic::generic())?;
                return Ok(None);
            }
        }
        if !self.host && self.page.is_none() && !replace_session {
            // A forwarded page with no functions has nothing to rebuild.
            self.refresh_diagnostic();
            write_state(&self.root, &self.state).map_err(|_| BuildDiagnostic::generic())?;
            return Ok(None);
        }
        let settings: super::preview::Preview = serde_json::from_value(dev["preview"].clone())
            .map_err(|_| BuildDiagnostic {
                file: "dev.yaml".to_owned(),
                ..BuildDiagnostic::generic()
            })?;
        let refs = settings.secrets.as_ref();
        self.set_secret_paths(refs);
        let rebuilt = if using_live_declaration {
            None
        } else {
            Some(
                settings
                    .build_plan_for_issuer(
                        &input.project,
                        &input.plan,
                        &plan::person_roles(&dev),
                        dev["issuer"].as_str().unwrap_or_default(),
                    )
                    .map_err(|error| authored_failure("service.yaml", &error))?,
            )
        };
        let build = if using_live_declaration {
            preview.expect("a pending Session declaration has a checked preview")
        } else {
            rebuilt
                .as_ref()
                .expect("a reload without a pending Session declaration has a rebuilt plan")
        };
        if !using_live_declaration
            && format!("sha256:{}", build.declaration_digest) != service_digest
        {
            self.next_poll = Instant::now();
            self.snapshot.clear();
            return Ok(None);
        }
        if replace_session
            && !preview
                .expect("a replacement has an active Session preview")
                .same_session_wiring(build, &input.plan)
        {
            self.refused_declaration = Some(service_digest);
            return Err(BuildDiagnostic {
                message: "The edited functions change product audiences, machine callers or connections. Stop the run and start it again to change that wiring.".to_owned(),
                ..BuildDiagnostic::generic()
            });
        }
        let generation = self.state.attempted + 1;
        let directory = self.root.join(format!("generation-{generation}"));
        if self.page.is_some()
            && build.ui.build.is_some()
            && products
                .build_declared_ui(&build.ui, Some((generation, run_deadline)))
                .is_err()
        {
            return Err(BuildDiagnostic {
                message: format!("ui.build failed. Check service.yaml and the owner-only ui-build-generation-{generation} log."),
                ..BuildDiagnostic::generic()
            });
        }
        if products
            .build_generation(
                build,
                &directory,
                generation,
                run_deadline,
                using_live_declaration.then(|| {
                    self.state
                        .session
                        .as_ref()
                        .map_or(1, |session| session.generation)
                }),
                replace_session,
            )
            .is_err()
        {
            let log = fs::File::open(products.generation_log(generation))
                .ok()
                .and_then(|file| {
                    let mut log = String::new();
                    file.take(64 * 1024).read_to_string(&mut log).ok()?;
                    Some(log)
                })
                .unwrap_or_default();
            let files = self.snapshot.keys().cloned().collect();
            return Err(build_diagnostic(&log, &files));
        }
        self.capture_inputs(&directory)
            .map_err(|_| BuildDiagnostic::generic())?;
        for name in build
            .declared_secrets
            .values()
            .flatten()
            .collect::<BTreeSet<_>>()
        {
            let reference = refs
                .and_then(|refs| refs.get(name))
                .ok_or_else(BuildDiagnostic::generic)?;
            let bytes = external_breg::private_fixture(&input.project, reference)
                .map_err(|_| BuildDiagnostic::generic())?;
            write_private(&directory.join(format!("secret-{name}")), &bytes)
                .map_err(|_| BuildDiagnostic::generic())?;
        }
        Ok(Some(Candidate {
            generation,
            service: pinned_service,
            replacement: replace_session.then(|| {
                Box::new(SessionReplacement {
                    build: rebuilt.expect("a replacement has a rebuilt plan"),
                    secrets: settings.secrets,
                })
            }),
        }))
    }

    fn publish_failure(&mut self, error: BuildDiagnostic) -> Result<()> {
        self.build_error = Some(error.clone());
        let generation = self.state.attempted + 1;
        if !self.host && self.page.is_none() {
            // A forwarded page has no generation pointer. Discard its failed
            // staging directory and consume the attempt before the next save.
            let directory = self.root.join(format!("generation-{generation}"));
            match fs::remove_dir_all(directory) {
                Ok(()) => self.state.attempted = generation,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    self.state.attempted = generation;
                    eprintln!(
                        "Cannot discard failed preview generation {generation} ({:?}).",
                        error.kind()
                    );
                }
            }
            self.refresh_diagnostic();
            return write_state(&self.root, &self.state);
        }
        self.publish(generation, Some(error))
    }

    fn publish(&mut self, generation: u64, error: Option<BuildDiagnostic>) -> Result<()> {
        let mut pointer = json!({"generation": generation});
        if let Some(error) = &error {
            pointer["error"] = json!(error);
        }
        write_private(&self.root.join(POINTER), &serde_json::to_vec(&pointer)?)?;
        self.build_error = error;
        self.state.attempted = generation;
        self.refresh_diagnostic();
        write_state(&self.root, &self.state)
    }

    fn refresh_diagnostic(&mut self) {
        self.state.build_error =
            reload_diagnostic(self.build_error.as_ref(), self.declaration_error.as_ref());
    }
}

fn authored_failure(file: &str, error: &anyhow::Error) -> BuildDiagnostic {
    if let Some(report) = error.downcast_ref::<registry_platform_yaml::Report>() {
        if let Some(diagnostic) = report
            .diagnostics()
            .iter()
            .find(|item| item.severity == registry_platform_yaml::Severity::Error)
        {
            let line = diagnostic
                .source
                .as_ref()
                .and_then(|source| source.line)
                .unwrap_or(1);
            let code = &diagnostic.code;
            if code.len() <= 100
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            {
                return BuildDiagnostic {
                    file: file.to_owned(),
                    line,
                    message: code.to_owned(),
                };
            }
        }
    }
    BuildDiagnostic {
        file: file.to_owned(),
        ..BuildDiagnostic::generic()
    }
}

#[cfg(test)]
mod tests;

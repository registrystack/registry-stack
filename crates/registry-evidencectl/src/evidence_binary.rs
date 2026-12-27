//! Resolution of the Evidence runtime binary delegated work runs through, and
//! the bounds every delegated run is held to.

use std::{
    env,
    ffi::OsStr,
    fs::{self, File},
    io::{Read as _, Seek as _},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result};

/// The `apiVersion` of the runtime document the matching `evidence` binary
/// reads. evidencectl writes runtime documents; the runtime owns the grammar
/// and refuses any other envelope.
pub(crate) const EVIDENCE_RUNTIME_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/runtime/v1";

/// The `kind` of the runtime document the matching `evidence` binary reads.
pub(crate) const EVIDENCE_RUNTIME_KIND: &str = "EvidenceRuntimeConfig";

/// The `apiVersion` of the bundle the matching `evidence` binary reads.
/// evidencectl writes bundles; the runtime owns the grammar and refuses any
/// other envelope.
pub(crate) const EVIDENCE_BUNDLE_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/bundle/v1";

/// The `kind` of the bundle the matching `evidence` binary reads.
pub(crate) const EVIDENCE_BUNDLE_KIND: &str = "EvidenceBundle";

/// How long a delegated `evidence` run may take before evidencectl stops it.
///
/// Compilation and fixture evaluation are local, bounded work against a bundle
/// the runtime already holds, so ten minutes is far past what any of it needs.
/// The deadline exists so a child that never exits cannot hold a build open.
pub(crate) const DELEGATED_RUN_DEADLINE: Duration = Duration::from_secs(600);

/// How long the `--version` handshake may take.
///
/// The runtime prints one line and exits, so thirty seconds bounds a binary
/// that hangs before evidencectl has handed it any work.
pub(crate) const VERSION_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(30);

/// The most `evidence --version` may print before evidencectl stops reading.
///
/// One version line is a few dozen bytes. Anything near this is not a runtime
/// identifying itself.
const MAX_VERSION_OUTPUT_BYTES: u64 = 64 * 1024;

/// Maximum bytes captured from stdout or stderr of a delegated runtime command.
pub(crate) const MAX_DELEGATED_OUTPUT_BYTES: u64 = 1024 * 1024;

/// How often a delegated run is checked while it is still running.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Copy)]
pub(crate) struct HelperSpec {
    pub(crate) binary: &'static str,
    /// How a refusal names what this helper should have reported, such as
    /// "an Evidence runtime".
    pub(crate) noun: &'static str,
    pub(crate) component: &'static str,
    pub(crate) explicit_flag: &'static str,
    pub(crate) explicit_env: &'static str,
    pub(crate) managed_env: &'static str,
}

const EVIDENCE_HELPER: HelperSpec = HelperSpec {
    binary: "evidence",
    noun: "an Evidence runtime",
    component: "evidence",
    explicit_flag: "--evidence-bin",
    explicit_env: "EVIDENCE_BIN",
    managed_env: "RSTACK_EVIDENCE_BIN",
};

#[derive(Debug)]
pub(crate) struct DelegatedRunBoundError {
    message: String,
}

impl std::fmt::Display for DelegatedRunBoundError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for DelegatedRunBoundError {}

#[cfg(test)]
impl DelegatedRunBoundError {
    pub(crate) fn for_test() -> Self {
        Self {
            message: "the delegated run exceeded its bound".to_owned(),
        }
    }
}

/// Resolve the selected-generation Evidence runtime for an rstack invocation,
/// or an explicit binary, `EVIDENCE_BIN`, a matching installed sibling, or
/// `PATH` outside rstack. Every selected binary still has its version checked.
pub(crate) fn resolve(explicit: Option<&Path>) -> Result<PathBuf> {
    resolve_with_environment(
        explicit,
        env::var_os(EVIDENCE_HELPER.explicit_env).as_deref(),
        env::var_os("RSTACK_GENERATION_DIR").as_deref(),
        env::var_os(EVIDENCE_HELPER.managed_env).as_deref(),
        env::var_os("RSTACK_RELEASE_TAG").as_deref(),
        env::var_os("PATH").as_deref(),
    )
}

pub(crate) fn resolve_with_environment(
    explicit: Option<&Path>,
    explicit_env: Option<&OsStr>,
    generation_dir: Option<&OsStr>,
    managed_path: Option<&OsStr>,
    release_tag: Option<&OsStr>,
    path: Option<&OsStr>,
) -> Result<PathBuf> {
    resolve_helper_with_environment(
        EVIDENCE_HELPER,
        explicit,
        explicit_env,
        generation_dir,
        managed_path,
        release_tag,
        path,
    )
}

pub(crate) fn resolve_helper_with_environment(
    spec: HelperSpec,
    explicit: Option<&Path>,
    explicit_env: Option<&OsStr>,
    generation_dir: Option<&OsStr>,
    managed_path: Option<&OsStr>,
    release_tag: Option<&OsStr>,
    path: Option<&OsStr>,
) -> Result<PathBuf> {
    if let Some(generation_dir) = generation_dir {
        return resolve_managed_helper(
            spec,
            explicit,
            explicit_env,
            Path::new(generation_dir),
            managed_path,
            release_tag,
        );
    }
    resolve_unmanaged_helper(spec, explicit, explicit_env, path)
}

fn resolve_unmanaged_helper(
    spec: HelperSpec,
    explicit: Option<&Path>,
    explicit_env: Option<&OsStr>,
    path: Option<&OsStr>,
) -> Result<PathBuf> {
    let current = env::current_exe().context("cannot locate the running operator tool")?;
    resolve_unmanaged_helper_at(spec, explicit, explicit_env, path, &current)
}

fn resolve_unmanaged_helper_at(
    spec: HelperSpec,
    explicit: Option<&Path>,
    explicit_env: Option<&OsStr>,
    path: Option<&OsStr>,
    current: &Path,
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        require_file(path, spec.binary, None)?;
        return Ok(path.to_path_buf());
    }
    if let Some(env_path) = explicit_env {
        let path = PathBuf::from(env_path);
        require_file(&path, spec.binary, Some(spec.explicit_env))?;
        return Ok(path);
    }
    if let Some(sibling) = sibling_binary(current, spec.binary) {
        return Ok(sibling);
    }
    find_on_path_value(spec.binary, path).ok_or_else(|| {
        operational_error(format!(
            "{} binary not found: pass {}, set {}, or add `{}` to PATH",
            spec.binary, spec.explicit_flag, spec.explicit_env, spec.binary
        ))
    })
}

/// Shared installed-component lookup for delegated runtime and development tools.
pub(crate) fn sibling_binary(current: &Path, name: &str) -> Option<PathBuf> {
    let sibling = current.parent()?.join(name);
    is_candidate_executable(&sibling).then_some(sibling)
}

fn resolve_managed_helper(
    spec: HelperSpec,
    explicit: Option<&Path>,
    explicit_env: Option<&OsStr>,
    generation_dir: &Path,
    managed_path: Option<&OsStr>,
    release_tag: Option<&OsStr>,
) -> Result<PathBuf> {
    let release = release_tag
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "selected release".to_owned());
    let generation = fs::canonicalize(generation_dir).map_err(|error| {
        operational_invalid_data(format!(
            "rstack {release} selected generation {} cannot be resolved: {error}",
            generation_dir.display()
        ))
    })?;
    let layout_path = generation
        .join("components")
        .join(spec.component)
        .join(spec.binary)
        .join(spec.binary);
    let managed_path = managed_path.ok_or_else(|| {
        operational_invalid_data(format!(
            "rstack {release} did not provide {} for its selected generation; install or repair component {} with rstack before retrying, evidencectl will not install helpers automatically",
            spec.managed_env, spec.component
        ))
    })?;
    let selected = canonical_helper(Path::new(managed_path), spec, Some(spec.managed_env))?;
    let layout = canonical_helper(&layout_path, spec, Some("the selected generation"))?;
    if selected != layout {
        return Err(operational_invalid_data(format!(
            "rstack {release} provided {} outside the selected generation helper path: {} (expected {})",
            spec.managed_env,
            selected.display(),
            layout.display()
        )));
    }

    for (override_path, source) in [
        (explicit, spec.explicit_flag),
        (explicit_env.map(Path::new), spec.explicit_env),
    ] {
        let Some(override_path) = override_path else {
            continue;
        };
        let canonical = canonical_helper(override_path, spec, Some(source))?;
        if canonical != selected {
            return Err(operational_invalid_data(format!(
                "{} points to {} but rstack {release} requires the {} helper from its selected generation at {}; a matching version string does not establish selected-generation identity",
                source,
                override_path.display(),
                spec.binary,
                selected.display()
            )));
        }
    }
    Ok(selected)
}

fn require_file(path: &Path, binary: &str, source: Option<&str>) -> Result<()> {
    if path.is_file() {
        return Ok(());
    }
    let suffix = source
        .map(|source| format!(" (from {source})"))
        .unwrap_or_default();
    Err(operational_error(format!(
        "{binary} binary not found at {}{suffix}",
        path.display()
    )))
}

fn canonical_helper(path: &Path, spec: HelperSpec, source: Option<&str>) -> Result<PathBuf> {
    require_file(path, spec.binary, source)?;
    fs::canonicalize(path).map_err(|error| {
        operational_invalid_data(format!(
            "cannot resolve {} helper at {}{}: {error}",
            spec.binary,
            path.display(),
            source
                .map(|source| format!(" (from {source})"))
                .unwrap_or_default()
        ))
    })
}

fn operational_error(message: impl Into<String>) -> anyhow::Error {
    std::io::Error::new(std::io::ErrorKind::NotFound, message.into()).into()
}

/// Resolve the Evidence runtime binary and refuse one that is not this
/// build's, in the one order every delegating command needs.
///
/// Resolution and the version handshake belong together: a command that
/// resolves without asking would hand work to whatever `evidence` happened to
/// be reachable, and the answer it printed would read exactly like one from
/// the matching runtime.
pub(crate) fn resolve_matching(explicit: Option<&Path>) -> Result<PathBuf> {
    let evidence_bin = resolve(explicit)?;
    ensure_matching_version(&evidence_bin)?;
    Ok(evidence_bin)
}

pub(crate) fn resolve_matching_within(
    explicit: Option<&Path>,
    deadline: Duration,
) -> Result<PathBuf> {
    let evidence_bin = resolve(explicit)?;
    ensure_matching_version_within(&evidence_bin, deadline)?;
    Ok(evidence_bin)
}

/// Refuse an `evidence` binary that is not the one this build delegates to.
///
/// Adopter tooling makes no semantic decision of its own: it asks `evidence`
/// and reports the answer. A foreign binary, or a build of another version,
/// therefore produces a result that reads exactly like a real one, and the
/// mismatch surfaces long after the run that was trusted. Asking the binary to
/// identify itself is the one check that cannot be delegated, so it happens
/// before any work is handed over.
pub(crate) fn ensure_matching_version(evidence_bin: &Path) -> Result<()> {
    ensure_matching_version_within(evidence_bin, VERSION_HANDSHAKE_DEADLINE)
}

fn ensure_matching_version_within(evidence_bin: &Path, deadline: Duration) -> Result<()> {
    ensure_helper_matching_version_within(EVIDENCE_HELPER, evidence_bin, deadline)
}

/// Resolve a delegated helper binary and refuse one that is not this build's,
/// under the same handshake the `evidence` runtime is held to.
///
/// The helper is launched with the operator's configuration and credentials in
/// reach, so a build of another version must not run just because it is the
/// one resolution found.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_matching_helper_with_environment(
    spec: HelperSpec,
    explicit: Option<&Path>,
    explicit_env: Option<&OsStr>,
    generation_dir: Option<&OsStr>,
    managed_path: Option<&OsStr>,
    release_tag: Option<&OsStr>,
    path: Option<&OsStr>,
) -> Result<PathBuf> {
    let binary = resolve_helper_with_environment(
        spec,
        explicit,
        explicit_env,
        generation_dir,
        managed_path,
        release_tag,
        path,
    )?;
    ensure_helper_matching_version_within(spec, &binary, VERSION_HANDSHAKE_DEADLINE)?;
    Ok(binary)
}

/// Ask `binary` to identify itself and require it to name this build's
/// version. The refusals name the binary found, the version it reported when it
/// reported one, and the version this build expects.
fn ensure_helper_matching_version_within(
    spec: HelperSpec,
    binary: &Path,
    deadline: Duration,
) -> Result<()> {
    let expected = registry_platform_buildinfo::DISPLAY_VERSION;
    let (status, printed) = ask_for_version(binary, deadline).with_context(|| {
        format!(
            "failed to ask {} for its version, which evidencectl {expected} must match before delegating any work",
            binary.display()
        )
    })?;

    let stdout = String::from_utf8_lossy(&printed).into_owned();
    let reported = if status.success() {
        reported_version(&stdout, spec.binary)
    } else {
        None
    };
    let Some(reported) = reported else {
        return Err(operational_invalid_data(format!(
            "{} did not report {} version; evidencectl {expected} delegates to the matching {} binary, so pass {} pointing at it, set {}, or put it on PATH",
            binary.display(),
            spec.noun,
            spec.binary,
            spec.explicit_flag,
            spec.explicit_env
        )));
    };
    if reported != expected {
        return Err(operational_invalid_data(format!(
            "{} at {} reports version {reported}, and this evidencectl is {expected}; the two must match, so pass {} pointing at {} {expected}, set {} to it, or put it on PATH",
            spec.binary,
            binary.display(),
            spec.explicit_flag,
            spec.binary,
            spec.explicit_env
        )));
    }
    Ok(())
}

fn operational_invalid_data(message: impl Into<String>) -> anyhow::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into()).into()
}

/// Ask the binary to identify itself, under the bounds every delegated run is
/// held to: a private capture the child writes into, a byte limit on what it
/// may print, and a deadline.
///
/// A binary that never answers is exactly the case this handshake exists to
/// catch, so waiting for one forever would defeat it.
fn ask_for_version(evidence_bin: &Path, deadline: Duration) -> Result<(ExitStatus, Vec<u8>)> {
    let what = format!("the version handshake with {}", evidence_bin.display());
    let mut capture =
        tempfile::tempfile().with_context(|| format!("creating a private capture for {what}"))?;
    let mut child = Command::new(evidence_bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::from(capture.try_clone()?))
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {what}"))?;
    let status = wait_bounded(&mut child, &what, deadline, &|| Ok(()), &|| {
        capture_over_limit(&capture, MAX_VERSION_OUTPUT_BYTES)
    })?;
    let stdout = drain_capture(&mut capture, MAX_VERSION_OUTPUT_BYTES, &what)?;
    Ok((status, stdout))
}

/// Wait for a delegated `evidence` child under three bounds: the caller's
/// interruption, a byte limit the caller measures, and a deadline.
///
/// A child that outlives any of the three is stopped and reaped, so no
/// delegated run holds a command open on a binary that never finishes.
pub(crate) fn wait_bounded(
    child: &mut Child,
    what: &str,
    deadline: Duration,
    interrupted: &dyn Fn() -> Result<()>,
    over_limit: &dyn Fn() -> bool,
) -> Result<ExitStatus> {
    let started = Instant::now();
    loop {
        if let Err(error) = interrupted() {
            terminate_child(child);
            return Err(error);
        }
        if over_limit() {
            terminate_child(child);
            return Err(DelegatedRunBoundError {
                message: format!("{what} output exceeded its byte limit"),
            }
            .into());
        }
        if started.elapsed() > deadline {
            terminate_child(child);
            return Err(DelegatedRunBoundError {
                message: format!("{what} did not finish within its {deadline:?} deadline"),
            }
            .into());
        }
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(error) => {
                terminate_child(child);
                return Err(error).context(format!("waiting for {what}"));
            }
        }
    }
}

/// Whether a delegated child has already written more than it is allowed to.
pub(crate) fn capture_over_limit(file: &File, limit: u64) -> bool {
    file.metadata().is_ok_and(|metadata| metadata.len() > limit)
}

/// Read a finished child's capture back, refusing one that ran past its limit.
pub(crate) fn drain_capture(file: &mut File, limit: u64, what: &str) -> Result<Vec<u8>> {
    let mut captured = Vec::new();
    file.rewind()?;
    file.take(limit + 1).read_to_end(&mut captured)?;
    if captured.len() as u64 > limit {
        return Err(DelegatedRunBoundError {
            message: format!("{what} output exceeded its byte limit"),
        }
        .into());
    }
    Ok(captured)
}

/// Stop a delegated child and reap it.
///
/// Both calls report failure only when the child is already gone, which is the
/// state this function exists to reach.
pub(crate) fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Output captured from one bounded delegated runtime command.
pub(crate) struct CapturedRun {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// How a bounded delegated runtime command can fail before producing output.
pub(crate) enum CapturedRunError {
    /// Private capture creation or child process launch failed.
    Launch(anyhow::Error),
    /// The child exceeded its deadline or output bound, or waiting/reading failed.
    Bounded,
}

/// Whether an error chain carries a delegated time or output bound violation.
pub(crate) fn is_bound_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<DelegatedRunBoundError>().is_some())
}

/// Effective deadline for delegated runtime inspection commands (`doctor` and `status`).
pub(crate) fn delegated_run_deadline() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(milliseconds) = std::env::var_os("EVIDENCECTL_TEST_DOCTOR_DEADLINE_MS")
        .and_then(|value| value.to_str().and_then(|value| value.parse::<u64>().ok()))
    {
        return Duration::from_millis(milliseconds.max(1));
    }
    DELEGATED_RUN_DEADLINE
}

/// Effective deadline for the `--version` handshake before delegated runtime commands.
pub(crate) fn version_handshake_deadline() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(milliseconds) = std::env::var_os("EVIDENCECTL_TEST_DOCTOR_VERSION_DEADLINE_MS")
        .and_then(|value| value.to_str().and_then(|value| value.parse::<u64>().ok()))
    {
        return Duration::from_millis(milliseconds.max(1));
    }
    VERSION_HANDSHAKE_DEADLINE
}

/// Run a delegated `evidence` command with null stdin and private bounded
/// captures on stdout and stderr.
pub(crate) fn run_bounded_capture(
    command: &mut Command,
    what: &str,
    deadline: Duration,
    max_bytes: u64,
) -> std::result::Result<CapturedRun, CapturedRunError> {
    let mut stdout = tempfile::tempfile()
        .with_context(|| format!("creating private capture for {what} output"))
        .map_err(CapturedRunError::Launch)?;
    let mut stderr = tempfile::tempfile()
        .with_context(|| format!("creating private capture for {what} diagnostics"))
        .map_err(CapturedRunError::Launch)?;
    let stdout_handle = stdout
        .try_clone()
        .with_context(|| format!("cloning private capture for {what} output"))
        .map_err(CapturedRunError::Launch)?;
    let stderr_handle = stderr
        .try_clone()
        .with_context(|| format!("cloning private capture for {what} diagnostics"))
        .map_err(CapturedRunError::Launch)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_handle))
        .stderr(Stdio::from(stderr_handle))
        .spawn()
        .with_context(|| format!("starting {what}"))
        .map_err(CapturedRunError::Launch)?;
    let status = wait_bounded(&mut child, what, deadline, &|| Ok(()), &|| {
        capture_over_limit(&stdout, max_bytes) || capture_over_limit(&stderr, max_bytes)
    })
    .map_err(|_| CapturedRunError::Bounded)?;
    let captured_stdout = drain_capture(&mut stdout, max_bytes, &format!("{what} output"))
        .map_err(|_| CapturedRunError::Bounded)?;
    let captured_stderr = drain_capture(&mut stderr, max_bytes, &format!("{what} diagnostics"))
        .map_err(|_| CapturedRunError::Bounded)?;
    Ok(CapturedRun {
        status,
        stdout: captured_stdout,
        stderr: captured_stderr,
    })
}

/// Read the version out of `<binary> <version>`, the single line a helper
/// prints for `--version`. Anything else is not that helper identifying
/// itself, and is reported as such rather than parsed into a guess.
fn reported_version<'a>(stdout: &'a str, binary: &str) -> Option<&'a str> {
    let line = stdout.lines().find(|line| !line.trim().is_empty())?;
    let version = line.trim().strip_prefix(binary)?.strip_prefix(' ')?.trim();
    (!version.is_empty()).then_some(version)
}

fn find_on_path_value(name: &str, path_var: Option<&OsStr>) -> Option<PathBuf> {
    env::split_paths(path_var?).find_map(|dir| {
        let candidate = dir.join(name);
        is_candidate_executable(&candidate).then_some(candidate)
    })
}

fn is_candidate_executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Run a freshly written executable stub, waiting only for Linux ETXTBSY.
/// A concurrent test's fork can inherit the writer descriptor until its own
/// exec closes it. Deployed binaries are not being written, so this bounded
/// retry belongs exclusively to tests, never runtime delegation.
#[cfg(test)]
pub(crate) fn retry_busy_stub<T>(run: impl FnMut() -> Result<T>) -> Result<T> {
    let deadline = Instant::now() + Duration::from_secs(60);
    retry_busy_stub_while(run, || {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
        true
    })
}

#[cfg(test)]
fn retry_busy_stub_while<T>(
    mut run: impl FnMut() -> Result<T>,
    mut wait_and_retry: impl FnMut() -> bool,
) -> Result<T> {
    loop {
        match run() {
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::ExecutableFileBusy)
                }) && wait_and_retry() => {}
            result => return result,
        }
    }
}

/// Return only once the stub at `path` can be exec'd. A stub that product code
/// is about to exec cannot be retried by the test, so the test proves it
/// runnable first; once one exec has succeeded no later exec of the file can be
/// refused. The stub is run with `--version` and null standard streams, so it
/// must answer that without side effects or delay.
#[cfg(test)]
pub(crate) fn wait_until_executable(path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match std::process::Command::new(path)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("the stub {} could not be run: {error}", path.display()),
            Ok(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        env,
        ffi::OsStr,
        fs::{self, OpenOptions},
        io::Write as _,
        os::unix::fs::OpenOptionsExt as _,
        path::Path,
    };

    use super::{
        ensure_matching_version_within, reported_version, resolve_with_environment,
        retry_busy_stub, retry_busy_stub_while, Duration,
    };

    fn write_stub(path: &Path, script: &str) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(path)
            .expect("stub");
        file.write_all(script.as_bytes()).expect("write stub");
    }

    #[test]
    fn unmanaged_resolution_prefers_option_then_environment_then_sibling_then_path() {
        let root = tempfile::tempdir().unwrap();
        let install = root.path().join("installed");
        let older = root.path().join("older");
        fs::create_dir(&install).unwrap();
        fs::create_dir(&older).unwrap();
        let current = install.join("evidencectl");
        let sibling = install.join("evidence");
        let on_path = older.join("evidence");
        let explicit = root.path().join("explicit");
        let environment = root.path().join("environment");
        for path in [&sibling, &on_path, &explicit, &environment] {
            write_stub(path, "#!/bin/sh\nexit 0\n");
        }
        let path = env::join_paths([older]).unwrap();
        let resolve = |option, environment| {
            super::resolve_unmanaged_helper_at(
                super::EVIDENCE_HELPER,
                option,
                environment,
                Some(&path),
                &current,
            )
            .unwrap()
        };
        assert_eq!(
            resolve(Some(explicit.as_path()), Some(environment.as_os_str())),
            explicit
        );
        assert_eq!(resolve(None, Some(environment.as_os_str())), environment);
        assert_eq!(resolve(None, None), sibling);
        let without_sibling = root.path().join("elsewhere/evidencectl");
        assert_eq!(
            super::resolve_unmanaged_helper_at(
                super::EVIDENCE_HELPER,
                None,
                None,
                Some(&path),
                &without_sibling
            )
            .unwrap(),
            on_path
        );
    }

    fn managed_evidence_paths(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let generation = root.join("selected-generation");
        let evidence = generation.join("components/evidence/evidence/evidence");
        fs::create_dir_all(evidence.parent().unwrap()).unwrap();
        write_stub(
            &evidence,
            &format!(
                "#!/bin/sh\necho 'evidence {}'\n",
                registry_platform_buildinfo::DISPLAY_VERSION
            ),
        );
        (generation, evidence)
    }

    #[test]
    fn managed_resolution_uses_the_selected_generation_when_path_conflicts() {
        let root = tempfile::tempdir().unwrap();
        let (generation, selected) = managed_evidence_paths(root.path());
        let conflicting_directory = root.path().join("conflicting-path");
        fs::create_dir(&conflicting_directory).unwrap();
        write_stub(
            &conflicting_directory.join("evidence"),
            &format!(
                "#!/bin/sh\necho 'evidence {}'\n",
                registry_platform_buildinfo::DISPLAY_VERSION
            ),
        );
        let path = env::join_paths([conflicting_directory]).unwrap();

        let resolved = resolve_with_environment(
            None,
            None,
            Some(generation.as_os_str()),
            Some(selected.as_os_str()),
            Some(OsStr::new("v-test")),
            Some(&path),
        )
        .unwrap();

        assert_eq!(resolved, fs::canonicalize(selected).unwrap());
    }

    #[test]
    fn managed_resolution_refuses_an_explicit_same_version_binary_with_wrong_identity() {
        let root = tempfile::tempdir().unwrap();
        let (generation, selected) = managed_evidence_paths(root.path());
        let override_path = root.path().join("same-version-evidence");
        write_stub(
            &override_path,
            &format!(
                "#!/bin/sh\necho 'evidence {}'\n",
                registry_platform_buildinfo::DISPLAY_VERSION
            ),
        );

        let error = resolve_with_environment(
            Some(&override_path),
            None,
            Some(generation.as_os_str()),
            Some(selected.as_os_str()),
            Some(OsStr::new("v-test")),
            None,
        )
        .unwrap_err();
        let diagnostic = format!("{error:#}");

        assert!(diagnostic.contains("v-test"), "{diagnostic}");
        assert!(diagnostic.contains("selected generation"), "{diagnostic}");
        assert!(diagnostic.contains("--evidence-bin"), "{diagnostic}");
        assert!(diagnostic.contains("same-version-evidence"), "{diagnostic}");
    }

    #[test]
    fn managed_resolution_refuses_a_same_version_environment_override_with_wrong_identity() {
        let root = tempfile::tempdir().unwrap();
        let (generation, selected) = managed_evidence_paths(root.path());
        let override_path = root.path().join("same-version-evidence");
        write_stub(
            &override_path,
            &format!(
                "#!/bin/sh\necho 'evidence {}'\n",
                registry_platform_buildinfo::DISPLAY_VERSION
            ),
        );

        let error = resolve_with_environment(
            None,
            Some(override_path.as_os_str()),
            Some(generation.as_os_str()),
            Some(selected.as_os_str()),
            Some(OsStr::new("v-test")),
            None,
        )
        .unwrap_err();
        let diagnostic = format!("{error:#}");

        assert!(diagnostic.contains("EVIDENCE_BIN"), "{diagnostic}");
        assert!(diagnostic.contains("selected generation"), "{diagnostic}");
    }

    #[test]
    fn managed_resolution_does_not_fall_back_to_path_when_the_selected_helper_is_absent() {
        let root = tempfile::tempdir().unwrap();
        let generation = root.path().join("selected-generation");
        fs::create_dir(&generation).unwrap();
        let path_directory = root.path().join("path");
        fs::create_dir(&path_directory).unwrap();
        write_stub(
            &path_directory.join("evidence"),
            &format!(
                "#!/bin/sh\necho 'evidence {}'\n",
                registry_platform_buildinfo::DISPLAY_VERSION
            ),
        );
        let path = env::join_paths([path_directory]).unwrap();

        let error = resolve_with_environment(
            None,
            None,
            Some(generation.as_os_str()),
            None,
            Some(OsStr::new("v-test")),
            Some(&path),
        )
        .unwrap_err();
        let diagnostic = format!("{error:#}");

        assert!(diagnostic.contains("RSTACK_EVIDENCE_BIN"), "{diagnostic}");
        assert!(diagnostic.contains("will not install"), "{diagnostic}");
    }

    /// A binary that never answers is exactly what the handshake exists to
    /// catch, so waiting for one forever would defeat it.
    #[test]
    fn a_binary_that_never_answers_the_handshake_is_refused_at_the_deadline() {
        let root = tempfile::tempdir().expect("tempdir");
        let evidence = root.path().join("evidence-stub");
        write_stub(&evidence, "#!/bin/sh\nsleep 60\n");

        let error = retry_busy_stub(|| {
            ensure_matching_version_within(&evidence, Duration::from_millis(200))
        })
        .expect_err("a binary that never answers must be refused");

        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains("did not finish within its 200ms deadline"),
            "{diagnostic}"
        );
        assert!(
            diagnostic.contains("must match before delegating any work"),
            "the refusal must say why the handshake matters: {diagnostic}"
        );
    }

    /// A binary that answers without end is not a runtime printing one line.
    #[test]
    fn a_binary_that_floods_the_handshake_is_refused_at_its_byte_limit() {
        let root = tempfile::tempdir().expect("tempdir");
        let evidence = root.path().join("evidence-stub");
        write_stub(
            &evidence,
            "#!/bin/sh\nyes 'evidence 0.0.0' | head -c 1048576\n",
        );

        let error =
            retry_busy_stub(|| ensure_matching_version_within(&evidence, Duration::from_secs(30)))
                .expect_err("a flooding binary must be refused");

        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains("output exceeded its byte limit"),
            "{diagnostic}"
        );
    }

    #[test]
    fn a_binary_that_answers_at_once_completes_the_handshake() {
        let root = tempfile::tempdir().expect("tempdir");
        let evidence = root.path().join("evidence-stub");
        write_stub(
            &evidence,
            &format!(
                "#!/bin/sh\necho 'evidence {}'\n",
                registry_platform_buildinfo::DISPLAY_VERSION
            ),
        );

        retry_busy_stub(|| ensure_matching_version_within(&evidence, Duration::from_secs(30)))
            .expect("the matching runtime is accepted");
    }

    #[test]
    fn freshly_written_stub_retries_a_busy_error_in_its_context_chain() {
        let mut attempts = 0;
        let result = retry_busy_stub_while(
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(anyhow::Error::new(std::io::Error::from(
                        std::io::ErrorKind::ExecutableFileBusy,
                    ))
                    .context("starting test stub"))
                } else {
                    Ok("completed")
                }
            },
            || true,
        );
        assert_eq!(result.unwrap(), "completed");
        assert_eq!(attempts, 2);
    }

    #[test]
    fn freshly_written_stub_preserves_an_unrelated_failure_without_waiting() {
        let error = retry_busy_stub_while::<()>(
            || {
                Err(
                    anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                        .context("starting test stub"),
                )
            },
            || panic!("only an executable-busy failure may wait"),
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(error.to_string(), "starting test stub");
    }

    #[test]
    fn freshly_written_stub_returns_the_busy_failure_when_the_wait_expires() {
        let mut attempts = 0;
        let mut waits = 0;
        let error = retry_busy_stub_while::<()>(
            || {
                attempts += 1;
                Err(std::io::Error::from(std::io::ErrorKind::ExecutableFileBusy).into())
            },
            || {
                waits += 1;
                waits < 3
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 3);
        assert_eq!(waits, 3);
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::ExecutableFileBusy
        );
    }

    #[test]
    fn the_runtimes_own_version_line_is_read() {
        assert_eq!(
            reported_version("evidence 1.2.3\n", "evidence"),
            Some("1.2.3")
        );
        assert_eq!(
            reported_version("evidence 1.2.3-dev\n", "evidence"),
            Some("1.2.3-dev")
        );
    }

    #[test]
    fn a_line_that_is_not_the_runtime_identifying_itself_reads_as_nothing() {
        assert_eq!(reported_version("", "evidence"), None);
        assert_eq!(reported_version("\n\n", "evidence"), None);
        assert_eq!(reported_version("evidence\n", "evidence"), None);
        assert_eq!(reported_version("evidence \n", "evidence"), None);
        assert_eq!(reported_version("evidencectl 1.2.3\n", "evidence"), None);
        assert_eq!(
            reported_version("some other tool 1.2.3\n", "evidence"),
            None
        );
    }

    #[test]
    fn only_the_first_printed_line_identifies_the_binary() {
        assert_eq!(
            reported_version("evidence 1.2.3\nevidence 9.9.9\n", "evidence"),
            Some("1.2.3")
        );
        assert_eq!(
            reported_version("banner\nevidence 1.2.3\n", "evidence"),
            None
        );
    }
}

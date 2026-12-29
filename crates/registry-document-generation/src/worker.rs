//! The supervised worker process. `typst::compile` has no timeout or
//! cancellation parameter, so `serve` renders in a child process it can
//! kill: the only true CPU wall. The child also caps its own address space
//! with RLIMIT_AS before rendering and dies on panic — so a pathological
//! template is isolated bytes, not a degraded service.
//!
//! Protocol: 4-byte little-endian length + JSON, one request and one
//! response per process (spawn-per-request; simple, and recycling after a
//! panic is a process exit).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use base64::Engine as _;
use registry_platform_yaml::Diagnostic;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::problem::{DocumentGenerationProblem, ProblemKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub bundle: PathBuf,
    pub document: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    pub data: Value,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub assets: BTreeMap<String, String>,
    /// RFC 3339 issuance time.
    pub issued_at: String,
    #[serde(default)]
    pub strict: bool,
    /// Serve mode pins the package per request, not just at startup: the
    /// worker must verify it and the response must carry the package digest.
    #[serde(default)]
    pub require_package: bool,
    #[serde(default = "default_max_output")]
    pub max_output_bytes: usize,
    #[serde(default = "default_memory_limit")]
    pub memory_limit_bytes: u64,
    /// Present only on a seal request: render with the `signing` member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<WorkerSeal>,
}

/// What a seal tells the worker: the template payload's `signing` member,
/// and nothing more. The worker renders the first revision with it and
/// answers like a plain render; the parent writes the signature field after
/// that revision, signs and embeds, so the worker holds no key and writes no
/// byte after the first revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerSeal {
    /// The template payload's `signing` member.
    pub signing: crate::envelope::SigningPayload,
}

fn default_max_output() -> usize {
    crate::render::DEFAULT_MAX_OUTPUT_BYTES
}

fn default_memory_limit() -> u64 {
    512 * 1024 * 1024
}

/// A problem as it crosses the process boundary: kind slug plus fields, so
/// the parent reconstructs the same exit codes and HTTP statuses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerProblem {
    pub kind: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
}

impl From<&DocumentGenerationProblem> for WorkerProblem {
    fn from(problem: &DocumentGenerationProblem) -> Self {
        Self {
            kind: problem.kind.slug().to_owned(),
            detail: problem.detail.clone(),
            pointers: problem.pointers.clone(),
            locations: problem.locations.clone(),
            diagnostics: problem.diagnostics.clone(),
        }
    }
}

impl WorkerProblem {
    fn into_render_problem(self) -> DocumentGenerationProblem {
        let kind = ProblemKind::from_slug(&self.kind);
        let mut problem = DocumentGenerationProblem::new(kind, self.detail);
        problem.pointers = self.pointers;
        problem.locations = self.locations;
        problem.diagnostics = self.diagnostics;
        problem
    }
}

/// A render's answer, for a plain render and for a seal's first revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRendered {
    pub document_id: String,
    pub pdf_base64: String,
    pub pdf_sha256: String,
    pub data_sha256: String,
    pub document_version: u32,
    pub project_version: String,
    pub bundle_hash: String,
    #[serde(default)]
    pub deps: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// The worker's answer, externally tagged: `{"rendered": {...}}` or
/// `{"failed": {"problem": {...}}}`. No member is buffered (no internal tag,
/// no untagged or flattened member), and the answer and problem structs
/// refuse unknown members, so the parent types a frame as it reads it. An
/// internally tagged enum would first read the whole frame into an untyped
/// tree, as parsing into a `serde_json::Value` does.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WorkerResponse {
    Rendered(Box<WorkerRendered>),
    Failed { problem: WorkerProblem },
}

impl ProblemKind {
    pub fn from_slug(slug: &str) -> Self {
        match slug {
            "invalid-argument" => Self::InvalidArgument,
            "manifest-invalid" => Self::ManifestInvalid,
            "bundle-tampered" => Self::BundleTampered,
            "package-checksums-missing" => Self::PackageChecksumsMissing,
            "unknown-document" => Self::UnknownDocument,
            "labels-invalid" => Self::LabelsInvalid,
            "font-invalid" => Self::FontInvalid,
            "data-invalid" => Self::DataInvalid,
            "asset-invalid" => Self::AssetInvalid,
            "issued-at-missing" => Self::IssuedAtMissing,
            "compile-failed" => Self::CompileFailed,
            "strict-warnings" => Self::StrictWarnings,
            "output-too-large" => Self::OutputTooLarge,
            "render-timeout" => Self::RenderTimeout,
            "render-panicked" => Self::RenderPanicked,
            "unauthorized" => Self::Unauthorized,
            "body-too-large" => Self::BodyTooLarge,
            "rate-limited" => Self::RateLimited,
            "audit-failed" => Self::AuditFailed,
            "runtime-invalid" => Self::RuntimeInvalid,
            _ => Self::Internal,
        }
    }
}

fn write_frame(writer: &mut impl Write, value: &Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value).expect("worker frame serializes");
    writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

fn read_frame(reader: &mut impl Read) -> std::io::Result<Value> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    // Frames carry a PDF in base64; 64 MiB is far beyond any legitimate
    // render and stops a confused peer from ballooning the parent.
    if len > 64 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "worker frame too large",
        ));
    }
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

/// The child side: one request in, one response out, then exit.
pub fn worker_main() -> i32 {
    let mut stdin = std::io::stdin().lock();
    let request: WorkerRequest = match read_frame(&mut stdin) {
        Ok(value) => match serde_json::from_value(value) {
            Ok(request) => request,
            Err(err) => {
                let problem = DocumentGenerationProblem::new(
                    ProblemKind::Internal,
                    format!("worker request malformed: {err}"),
                );
                return respond(WorkerResponse::Failed {
                    problem: (&problem).into(),
                });
            }
        },
        Err(err) => {
            eprintln!("registry-document-generation worker: cannot read request: {err}");
            return 11;
        }
    };
    cap_address_space(request.memory_limit_bytes);
    let response = render_in_worker(&request);
    respond(response)
}

fn respond(response: WorkerResponse) -> i32 {
    let mut stdout = std::io::stdout().lock();
    let value = serde_json::to_value(&response).expect("worker response serializes");
    if write_frame(&mut stdout, &value).is_err() {
        return 11;
    }
    0
}

/// Best-effort RLIMIT_AS; a failure to set it is logged, not fatal — the
/// supervisor kill remains the hard wall.
fn cap_address_space(limit: u64) {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Resource, Rlimit};
        let lim = Rlimit {
            current: Some(limit),
            maximum: Some(limit),
        };
        if let Err(err) = rustix::process::setrlimit(Resource::As, lim) {
            eprintln!("registry-document-generation worker: cannot set address-space limit: {err}");
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // RLIMIT_AS is not portable through rustix; the supervisor kill
        // remains the hard resource wall on these platforms.
        let _ = limit;
    }
}

/// Bundle-load problems format host paths (the manifest it cannot read, a
/// symlink the package walk refuses), and in serve mode they cross the pipe to
/// the caller. The bundle root is replaced with `<bundle>` the way render
/// diagnostics already are, in both its given and its canonical spelling.
fn redact_bundle_root(
    mut problem: DocumentGenerationProblem,
    root: &Path,
) -> DocumentGenerationProblem {
    let mut roots = vec![root.to_string_lossy().into_owned()];
    if let Ok(canonical) = root.canonicalize() {
        let canonical = canonical.to_string_lossy().into_owned();
        if !roots.contains(&canonical) {
            roots.push(canonical);
        }
    }
    let redact = |text: &str| {
        roots
            .iter()
            .fold(text.to_owned(), |acc, root| acc.replace(root, "<bundle>"))
    };
    problem.detail = redact(&problem.detail);
    problem.locations = problem
        .locations
        .iter()
        .map(|location| redact(location))
        .collect();
    for diagnostic in &mut problem.diagnostics {
        if let Some(source) = &mut diagnostic.source {
            source.file = redact(&source.file);
        }
        for related in &mut diagnostic.related {
            related.file = redact(&related.file);
        }
    }
    problem
}

fn render_in_worker(request: &WorkerRequest) -> WorkerResponse {
    // Serve pins the package per request: the worker verifies the common
    // envelope, captures one immutable product snapshot, binds those consumed
    // bytes to the verified digests, and renders only from that snapshot.
    let bundle = if request.require_package {
        registry_platform_config::package::verify_package(
            &request.bundle,
            &crate::runtime::package_limits(),
            "registry-document-generation package",
        )
        .map_err(|error| {
            let kind = match error.kind() {
                registry_platform_config::package::PackageErrorKind::SumFileMissing => {
                    ProblemKind::PackageChecksumsMissing
                }
                _ => ProblemKind::BundleTampered,
            };
            DocumentGenerationProblem::new(kind, error.to_string())
        })
        .and_then(|verified| crate::bundle::Bundle::load_package(&request.bundle, &verified))
    } else {
        crate::bundle::Bundle::load_for_preview(&request.bundle)
    };
    let bundle = match bundle {
        Ok(bundle) => bundle,
        Err(problem) => {
            return WorkerResponse::Failed {
                problem: (&redact_bundle_root(problem, &request.bundle)).into(),
            }
        }
    };
    let document = match bundle.document(&request.document) {
        Ok(document) => document,
        Err(problem) => {
            return WorkerResponse::Failed {
                problem: (&problem).into(),
            }
        }
    };
    let issued_at = match chrono::DateTime::parse_from_rfc3339(&request.issued_at) {
        Ok(at) => at.with_timezone(&chrono::Utc),
        Err(err) => {
            return WorkerResponse::Failed {
                problem: (&DocumentGenerationProblem::new(
                    ProblemKind::InvalidArgument,
                    format!("issuedAt must be RFC 3339: {err}"),
                ))
                    .into(),
            }
        }
    };
    let render_request = crate::render::RenderRequest {
        locale: request.locale.clone(),
        data: request.data.clone(),
        assets: request.assets.clone(),
        issued_at,
    };
    let rendered = match &request.seal {
        Some(seal) => crate::render::render_for_sealing(
            &bundle,
            document,
            &render_request,
            &seal.signing,
            request.strict,
            request.max_output_bytes,
        ),
        None => crate::render::render_with_limits(
            &bundle,
            document,
            &render_request,
            request.strict,
            request.max_output_bytes,
        ),
    };
    match rendered {
        Ok(rendered) => WorkerResponse::Rendered(Box::new(WorkerRendered {
            document_id: rendered.document_id.clone(),
            pdf_base64: base64::engine::general_purpose::STANDARD.encode(&rendered.pdf),
            pdf_sha256: rendered.pdf_sha256,
            data_sha256: rendered.data_sha256,
            document_version: rendered.document_version,
            project_version: rendered.project_version,
            bundle_hash: rendered.bundle_hash,
            deps: rendered.deps,
            warnings: rendered.warnings,
        })),
        Err(problem) => WorkerResponse::Failed {
            problem: (&problem).into(),
        },
    }
}

/// The parent side of a render, plain or a seal's first revision: see
/// [`exchange`].
pub async fn supervise(
    request: WorkerRequest,
    timeout: Duration,
) -> Result<WorkerRendered, DocumentGenerationProblem> {
    match exchange(request, timeout).await? {
        WorkerResponse::Rendered(rendered) => Ok(*rendered),
        WorkerResponse::Failed { problem } => Err(problem.into_render_problem()),
    }
}

/// Spawn a worker, send the request, await the response, kill at the
/// timeout. Spawn-per-request: bounded by the caller's semaphore, recycled
/// by construction.
async fn exchange(
    request: WorkerRequest,
    timeout: Duration,
) -> Result<WorkerResponse, DocumentGenerationProblem> {
    let exe = std::env::current_exe().map_err(|err| {
        DocumentGenerationProblem::new(
            ProblemKind::Internal,
            format!("cannot locate the registry-document-generation binary: {err}"),
        )
    })?;
    exchange_with(worker_command(&exe), request, timeout).await
}

/// [`exchange`] over a given worker command, so a test can stand in for the
/// worker.
async fn exchange_with(
    mut command: tokio::process::Command,
    request: WorkerRequest,
    timeout: Duration,
) -> Result<WorkerResponse, DocumentGenerationProblem> {
    let mut child = command.spawn().map_err(|err| {
        DocumentGenerationProblem::new(
            ProblemKind::Internal,
            format!("cannot spawn render worker: {err}"),
        )
    })?;
    let mut stderr = child.stderr.take().expect("stderr piped");
    let drain = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut sink = [0u8; 4096];
        while matches!(stderr.read(&mut sink).await, Ok(n) if n > 0) {}
    });
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stdin = child.stdin.take().expect("stdin piped");
    let payload = serde_json::to_vec(&request).expect("worker request serializes");
    let write = async {
        stdin
            .write_all(&(payload.len() as u32).to_le_bytes())
            .await?;
        stdin.write_all(&payload).await?;
        stdin.flush().await
    };
    let mut stdout = child.stdout.take().expect("stdout piped");
    let read = async {
        let mut len = [0u8; 4];
        stdout.read_exact(&mut len).await?;
        let len = u32::from_le_bytes(len) as usize;
        if len > 64 * 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "worker frame too large",
            ));
        }
        let mut bytes = vec![0u8; len];
        stdout.read_exact(&mut bytes).await?;
        Ok(bytes)
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let frame = tokio::time::timeout_at(deadline, async {
        write.await?;
        read.await
    });
    let response = match frame.await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            if matches!(err.kind(), ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe) {
                // Pipe closure can precede the OS publishing an exit status.
                // Reap within the existing deadline, before any supervisor kill.
                if let Ok(Ok(status)) = tokio::time::timeout_at(deadline, child.wait()).await {
                    drain.abort();
                    let configured_address_space_cap_bytes =
                        cfg!(target_os = "linux").then_some(request.memory_limit_bytes);
                    tracing::warn!(
                        exit_status = %status,
                        configured_address_space_cap_bytes,
                        "render worker exited before sending a complete response frame"
                    );
                    let mut detail = format!(
                        "render worker exited before sending a complete response frame ({status})"
                    );
                    if let Some(cap) = configured_address_space_cap_bytes {
                        detail.push_str(&format!("; configured address-space cap: {cap} bytes"));
                    }
                    return Err(DocumentGenerationProblem::new(
                        ProblemKind::RenderPanicked,
                        detail,
                    ));
                }
            }
            let _ = child.kill().await;
            drain.abort();
            return Err(DocumentGenerationProblem::new(
                ProblemKind::RenderPanicked,
                format!("render worker failed: {err}"),
            ));
        }
        Err(_) => {
            let _ = child.kill().await;
            drain.abort();
            return Err(DocumentGenerationProblem::new(
                ProblemKind::RenderTimeout,
                format!("render exceeded {}s and was killed", timeout.as_secs()),
            ));
        }
    };
    // The answer is in. A worker that does not exit, or a process it started
    // that holds its stderr open, would pin this request and its render
    // permit, so the waits share the render deadline; the answer is kept.
    let mut drain = drain;
    let exited = tokio::time::timeout_at(deadline, async {
        let _ = child.wait().await;
        let _ = (&mut drain).await;
    })
    .await;
    if exited.is_err() {
        let _ = child.kill().await;
        drain.abort();
        tracing::warn!(
            "render worker killed: it did not exit after answering, by the render deadline"
        );
    }
    // Typed straight from the frame's bytes, never through an untyped value.
    serde_json::from_slice(&response).map_err(|err| {
        DocumentGenerationProblem::new(
            ProblemKind::RenderPanicked,
            format!("render worker returned an unreadable response: {err}"),
        )
    })
}

/// The command every supervised worker (serve and compile) is spawned from.
fn worker_command(exe: &Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(exe);
    command
        .arg("__worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // Worker stderr is piped and drained, never inherited: a panic
        // message can carry host paths or data fragments, and the operator
        // log is value-free by contract. The parent reports only bounded
        // process metadata for a premature exit.
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    isolate_environment(&mut command, std::env::vars_os());
    // Typst lazily starts Rayon's global pool. One worker thread keeps its
    // stack and allocator mappings within the per-render address-space cap.
    command.env("RAYON_NUM_THREADS", "1");
    command
}

/// The variables a worker keeps from the parent: the dynamic loader's search
/// paths, because the worker is this same executable and must load the same
/// shared libraries (on macOS development builds, the AWS-LC FIPS library).
const WORKER_ENVIRONMENT: [&str; 3] = [
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "LD_LIBRARY_PATH",
];

/// The worker runs template code, so it starts from an empty environment:
/// a credential the operator gives the parent as a variable, or through
/// `${VAR}` in the runtime file, is not passed to it. Typst gives templates
/// no environment access; this keeps a Typst defect from becoming one. It
/// does not make the worker a sandbox: it still runs as the parent's user.
fn isolate_environment(
    command: &mut tokio::process::Command,
    parent: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) {
    command.env_clear();
    command.envs(
        parent
            .into_iter()
            .filter(|(name, _)| WORKER_ENVIRONMENT.iter().any(|kept| name == kept)),
    );
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::path::Path;
    use std::process::Stdio;

    use tokio::process::Command;

    use super::{
        exchange_with, isolate_environment, worker_command, WorkerProblem, WorkerResponse,
        WORKER_ENVIRONMENT,
    };

    fn kept_names(command: &Command) -> BTreeSet<String> {
        command
            .as_std()
            .get_envs()
            .filter(|(_, value)| value.is_some())
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect()
    }

    /// Names (never values) of the variables a command's child prints.
    async fn printed_names(command: &mut Command) -> BTreeSet<String> {
        let output = command.output().await.expect("stand-in runs");
        assert!(output.status.success(), "stand-in exits cleanly");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name.to_owned()))
            .collect()
    }

    /// Spawns the production worker command with a stand-in executable that
    /// prints its environment, under this test process's real environment
    /// (cargo sets many variables). Names only: a failure must not print a
    /// value.
    #[tokio::test]
    async fn a_worker_sees_no_parent_variable_beyond_the_loader_paths() {
        assert!(
            std::env::var_os("PATH").is_some(),
            "the test process needs an environment for the worker not to inherit"
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let stand_in = dir.path().join("print-environment");
        // Another process writes it: a descriptor open for writing in this one
        // could be copied by a concurrent fork and refuse the start (ETXTBSY).
        let written = Command::new("/bin/sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\nexec /usr/bin/env\\n' > \"$1\" && chmod 700 \"$1\"",
                "sh",
            ])
            .arg(&stand_in)
            .status()
            .await
            .expect("write stand-in");
        assert!(written.success(), "write stand-in");
        // The shell sets a few variables itself (PWD, SHLVL) even when started
        // with none; anything beyond those came from the parent.
        let from_nothing = printed_names(tokio::process::Command::new(&stand_in).env_clear()).await;
        let names = printed_names(&mut worker_command(&stand_in)).await;
        let unexpected: Vec<&String> = names
            .iter()
            .filter(|name| {
                !WORKER_ENVIRONMENT.contains(&name.as_str())
                    && !from_nothing.contains(*name)
                    && name.as_str() != "RAYON_NUM_THREADS"
            })
            .collect();
        assert!(unexpected.is_empty(), "the worker inherited {unexpected:?}");
    }

    // Checked on the command, not by spawning: macOS strips DYLD_ variables
    // from the system binaries a test could spawn to print its environment.
    #[test]
    fn a_worker_keeps_the_parents_loader_paths() {
        let expected: BTreeSet<String> = std::env::vars_os()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .filter(|name| WORKER_ENVIRONMENT.contains(&name.as_str()))
            .collect();
        let command = worker_command(Path::new("/usr/bin/env"));
        let mut expected = expected;
        expected.insert("RAYON_NUM_THREADS".to_owned());
        assert_eq!(kept_names(&command), expected);
        assert!(command.as_std().get_envs().any(|(name, value)| {
            name == "RAYON_NUM_THREADS" && value == Some(std::ffi::OsStr::new("1"))
        }));
    }

    /// A stand-in worker that answers with a framed `Failed` response and
    /// then runs `after` (shell), so a test controls how it exits.
    fn answering_stand_in(dir: &Path, after: &str) -> Command {
        let answer = WorkerResponse::Failed {
            problem: WorkerProblem {
                kind: "internal".to_owned(),
                detail: "stand-in answer".to_owned(),
                pointers: Vec::new(),
                locations: Vec::new(),
                diagnostics: Vec::new(),
            },
        };
        let body = serde_json::to_vec(&answer).expect("answer serializes");
        framing_stand_in(dir, &body, after)
    }

    /// A stand-in worker that reads the whole request frame, writes `body` as
    /// one frame and then runs `after` (shell). A real worker reads its request
    /// before it answers; one that answers and exits first would make the
    /// parent's request write fail with a broken pipe. The parent keeps stdin
    /// open until it has the answer, so the request is read by its length
    /// prefix (little-endian `u32`), one byte per `dd` read so that nothing
    /// past the frame is consumed.
    fn framing_stand_in(dir: &Path, body: &[u8], after: &str) -> Command {
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(body);
        stand_in_with_output(dir, &frame, after)
    }

    fn stand_in_with_output(dir: &Path, stdout: &[u8], after: &str) -> Command {
        let frame_file = dir.join("answer.frame");
        std::fs::write(&frame_file, stdout).expect("write frame");
        let stand_in = dir.join("answering-worker.sh");
        std::fs::write(
            &stand_in,
            format!(
                "set -- $(dd bs=1 count=4 2>/dev/null | od -An -tu1)\n\
                 dd bs=1 count=$(($1 + $2 * 256 + $3 * 65536 + $4 * 16777216)) \
                 of=/dev/null 2>/dev/null\n\
                 cat '{}'\n{after}\n",
                frame_file.display()
            ),
        )
        .expect("write stand-in script");
        stand_in_command(&stand_in)
    }

    fn stand_in_command(script: &Path) -> Command {
        // Executing a freshly written script directly can race concurrent
        // forks on Linux and fail with ETXTBSY. The shell reads it as data.
        let mut command = Command::new("/bin/sh");
        command
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        isolate_environment(&mut command, std::env::vars_os());
        command
    }

    /// Longer than any stand-in takes to do its part on a loaded machine.
    const PATIENT: std::time::Duration = std::time::Duration::from_secs(60);

    /// Exchange with a stand-in that outlives the render deadline. The clock
    /// moves to the deadline once the stand-in has written `reached`, so no
    /// delay in starting it can bring the deadline first.
    async fn exchange_past_the_deadline(
        stand_in: Command,
        reached: &Path,
    ) -> Result<WorkerResponse, super::DocumentGenerationProblem> {
        let exchange = exchange_with(stand_in, super::seal_tests::receipt_request(None), PATIENT);
        tokio::pin!(exchange);
        let deadline_passes = async {
            while !reached.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            tokio::time::pause();
            tokio::time::advance(PATIENT).await;
        };
        tokio::select! {
            biased;
            answer = &mut exchange => return answer,
            () = deadline_passes => {}
        }
        let answer = exchange.await;
        tokio::time::resume();
        answer
    }

    #[tokio::test]
    async fn a_worker_that_exits_before_answering_reports_only_bounded_process_details() {
        use tracing::instrument::WithSubscriber as _;

        let dir = tempfile::tempdir().expect("tempdir");
        for (terminate, expected) in [
            ("exit 23", "exit status: 23"),
            ("kill -TERM $$", "signal: 15"),
        ] {
            let stand_in = stand_in_with_output(
                dir.path(),
                b"",
                &format!(
                    "printf '%s\\n' worker-stderr-canary >&2\n\
                     dd if=/dev/zero bs=4096 count=32 >&2 2>/dev/null\n{terminate}"
                ),
            );
            let mut request = super::seal_tests::receipt_request(None);
            request.memory_limit_bytes = 314_572_800;
            let log = tempfile::NamedTempFile::new().expect("worker operator log");
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_writer(log.reopen().expect("open worker operator log"))
                .finish();
            let problem = exchange_with(stand_in, request, PATIENT)
                .with_subscriber(subscriber)
                .await
                .expect_err("worker sent no response");
            assert_eq!(
                problem.kind,
                crate::problem::ProblemKind::RenderPanicked,
                "{}",
                problem.detail
            );
            assert!(problem.detail.contains(expected), "{}", problem.detail);
            #[cfg(target_os = "linux")]
            assert!(problem
                .detail
                .contains("configured address-space cap: 314572800 bytes"));
            #[cfg(not(target_os = "linux"))]
            assert!(!problem.detail.contains("address-space cap"));
            assert!(!problem.detail.contains("worker-stderr-canary"));

            let log = std::fs::read_to_string(log.path()).expect("read worker operator log");
            assert!(!log.contains("worker-stderr-canary"));
            let event: serde_json::Value = serde_json::from_str(&log).expect("one log event");
            assert_eq!(event["level"], "WARN");
            assert!(event["fields"]["exit_status"]
                .as_str()
                .is_some_and(|status| status.contains(expected)));
            #[cfg(target_os = "linux")]
            assert_eq!(
                event["fields"]["configured_address_space_cap_bytes"],
                314_572_800
            );
            #[cfg(not(target_os = "linux"))]
            assert!(event["fields"]["configured_address_space_cap_bytes"].is_null());
        }
    }

    #[tokio::test]
    async fn a_worker_that_closes_its_response_pipe_is_not_reported_as_killed_by_a_signal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let closed = dir.path().join("closed");
        let after = format!("exec 1>&-\n: > '{}'\nexec sleep 600", closed.display());
        let stand_in = stand_in_with_output(dir.path(), b"", &after);
        let problem = exchange_past_the_deadline(stand_in, &closed)
            .await
            .expect_err("worker closed its response pipe");
        assert_eq!(
            problem.kind,
            crate::problem::ProblemKind::RenderPanicked,
            "{}",
            problem.detail
        );
        assert!(!problem.detail.contains("signal"), "{}", problem.detail);
    }

    /// The render deadline bounds the whole exchange: a worker that answers
    /// and then does not exit, or leaves a process holding its stderr open,
    /// is cut off at the deadline and the answer it gave is kept.
    #[tokio::test]
    async fn a_worker_that_lingers_after_answering_is_cut_off_at_the_deadline() {
        for (waits_itself, after) in [
            (
                true,
                "echo $$ > \"$reached.new\"\nmv \"$reached.new\" \"$reached\"\nexec sleep 600",
            ),
            (
                false,
                "sleep 600 &\necho $! > \"$reached.new\"\nmv \"$reached.new\" \"$reached\"\nexit 0",
            ),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let reached = dir.path().join("lingering.pid");
            let after = format!("reached='{}'\n{after}", reached.display());
            let stand_in = answering_stand_in(dir.path(), &after);
            let started = std::time::Instant::now();
            let answer = exchange_past_the_deadline(stand_in, &reached).await;
            let elapsed = started.elapsed();
            // The exchange kills the worker, but not a process it left behind.
            let pid = std::fs::read_to_string(&reached).expect("the lingering process");
            let still_running = std::process::Command::new("kill")
                .arg(pid.trim())
                .stderr(Stdio::null())
                .status()
                .expect("run kill")
                .success();
            assert_eq!(still_running, !waits_itself, "{after}");
            match answer {
                Ok(WorkerResponse::Failed { problem }) => {
                    assert_eq!(problem.detail, "stand-in answer");
                }
                other => panic!("{after}: {other:?}"),
            }
            assert!(
                elapsed < std::time::Duration::from_secs(300),
                "{after}: the exchange took {elapsed:?}"
            );
        }
    }

    /// U2: the parent types a worker's answer as it reads the frame. A member
    /// the protocol does not have is refused at its name, before its value
    /// is read, so a hostile frame of nested arrays costs the parent no more
    /// than the frame's own bytes. A frame read into an untyped tree first
    /// would walk the whole nesting and stop at the parser's depth limit.
    #[tokio::test]
    async fn a_worker_answer_is_typed_as_the_frame_is_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = format!("{}{}", "[".repeat(1000), "]".repeat(1000));
        let body = format!(r#"{{"rendered":{{"smuggled":{nested}}}}}"#);
        let stand_in = framing_stand_in(dir.path(), body.as_bytes(), "exit 0");
        let answer =
            exchange_with(stand_in, super::seal_tests::receipt_request(None), PATIENT).await;
        let Err(problem) = answer else {
            panic!("a frame with an unknown member was accepted: {answer:?}");
        };
        assert_eq!(problem.kind, crate::problem::ProblemKind::RenderPanicked);
        assert!(
            problem.detail.contains("unknown field `smuggled`"),
            "{}",
            problem.detail
        );
    }

    #[test]
    fn only_the_loader_search_paths_are_kept() {
        let mut command = tokio::process::Command::new("/usr/bin/env");
        isolate_environment(
            &mut command,
            [
                ("DYLD_FALLBACK_LIBRARY_PATH", "/opt/fips/lib"),
                ("DYLD_LIBRARY_PATH", "/opt/other/lib"),
                ("DYLD_INSERT_LIBRARIES", "/opt/insert.dylib"),
                ("LD_LIBRARY_PATH", "/opt/fips/lib"),
                ("LD_PRELOAD", "/opt/preload.so"),
                ("HOME", "/home/render"),
                ("VAULT_TOKEN", "not-a-real-token"),
            ]
            .map(|(name, value)| (OsString::from(name), OsString::from(value))),
        );
        let expected: BTreeSet<String> = WORKER_ENVIRONMENT.map(str::to_owned).into();
        assert_eq!(kept_names(&command), expected);
    }
}

#[cfg(test)]
pub(crate) mod seal_tests {
    use super::*;

    pub(crate) fn receipt_request(seal: Option<WorkerSeal>) -> WorkerRequest {
        let bundle = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/document-generation/bundles/receipt");
        let data: Value = serde_json::from_str(
            &std::fs::read_to_string(bundle.join("fixtures/data.json")).unwrap(),
        )
        .unwrap();
        WorkerRequest {
            bundle,
            document: "receipt".to_owned(),
            locale: Some("fr".to_owned()),
            data,
            assets: BTreeMap::new(),
            issued_at: "2026-09-16T10:32:00Z".to_owned(),
            strict: false,
            require_package: true,
            max_output_bytes: crate::render::DEFAULT_MAX_OUTPUT_BYTES,
            memory_limit_bytes: default_memory_limit(),
            seal,
        }
    }

    /// The packaged receipt's first revision for `seal`, rendered in
    /// process as a worker answers the parent.
    pub(crate) fn sealed_receipt(seal: WorkerSeal) -> Vec<u8> {
        match render_in_worker(&receipt_request(Some(seal))) {
            WorkerResponse::Rendered(rendered) => base64::engine::general_purpose::STANDARD
                .decode(&rendered.pdf_base64)
                .expect("the worker answers base64"),
            other => panic!("seal render: {other:?}"),
        }
    }

    fn seal() -> WorkerSeal {
        WorkerSeal {
            signing: crate::envelope::SigningPayload {
                signer_name: Some("Registry Stack Test Ministry".to_owned()),
                test_only: true,
            },
        }
    }

    fn rendered(response: WorkerResponse) -> WorkerRendered {
        match response {
            WorkerResponse::Rendered(rendered) => *rendered,
            other => panic!("render: {other:?}"),
        }
    }

    /// A seal request answers like a plain render, with the first revision
    /// only: a byte-stable single-revision PDF rendered with the `signing`
    /// member, holding no signature field. The parent writes the field.
    #[test]
    fn a_seal_request_returns_the_sealed_first_revision_only() {
        let plain = rendered(render_in_worker(&receipt_request(None)));
        let sealed = rendered(render_in_worker(&receipt_request(Some(seal()))));
        assert_ne!(
            sealed.data_sha256, plain.data_sha256,
            "the sealed envelope carries the signing member"
        );
        assert_eq!(sealed.document_id, "receipt");
        assert_eq!(sealed.document_version, plain.document_version);
        assert_eq!(sealed.bundle_hash, plain.bundle_hash);
        let first_revision = sealed_receipt(seal());
        assert_eq!(crate::hash::sha256_hex(&first_revision), sealed.pdf_sha256);
        for marker in [&b"/ByteRange"[..], b"/AcroForm", b"/DocMDP"] {
            assert!(
                !first_revision
                    .windows(marker.len())
                    .any(|window| window == marker),
                "the first revision holds {}",
                String::from_utf8_lossy(marker)
            );
        }
        let field = crate::pdf_signature::SignatureField {
            signing_time: chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time"),
            contents_capacity: 16 * 1024,
            field_name: "RegistrySeal".to_owned(),
            test_only: false,
        };
        crate::pdf_signature::prepare(&first_revision, &field)
            .expect("the parent can prepare a single revision");
        assert_eq!(
            sealed_receipt(seal()),
            first_revision,
            "the same request renders the same bytes"
        );
    }

    #[test]
    fn a_plain_request_frame_carries_no_seal_member() {
        let value = serde_json::to_value(receipt_request(None)).unwrap();
        assert!(value.get("seal").is_none(), "{value}");
    }
}

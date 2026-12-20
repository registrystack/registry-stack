// SPDX-License-Identifier: Apache-2.0

//! `adapterctl job check`: the offline validation of one ingestion job
//! over the same compile the page run uses; and
//! `adapterctl job lock`, the rewrite of the job's digest pins from the
//! bytes of the files beside it.
//!
//! The command compiles the job exactly as the engine's page entry
//! would: the pinned pack, the `AdapterJob` definition, the operator
//! runtime config through the shared loader, the authoring checks the
//! runtime stands on, the source endpoints, the scripts and routes the
//! source route reaches. It is validation only: no listener, no
//! database, no OIDC issuer, no send, no read. A refusal carries its
//! closed code, the same diagnostics a page run's compile raises.

use clap::{Args, Subcommand};
use registry_adapter_core::{AdapterJob, JobDestination};
use registry_platform_yaml::{Diagnostic, Digest, Report, Source};
use std::io;
use std::path::{Path, PathBuf};

use crate::check::{digest_of, read, CheckFailure, JOB_FORMAT, PACK_FORMAT};
use crate::project::{is_bare_sha256_uri, LockFailure, PinStatus};

/// The `job` command group.
#[derive(Debug, Args)]
pub struct JobArgs {
    #[command(subcommand)]
    pub command: JobCommand,
}

/// The subcommands of `job`.
#[derive(Debug, Subcommand)]
pub enum JobCommand {
    /// Compile one ingestion job offline, exactly as the page run
    /// would, and print the findings.
    Check(JobCheckArgs),
    /// Compute and write the job's digest pins from the files beside the
    /// job document.
    Lock(JobLockArgs),
    /// Provision the PostgreSQL database and login roles for the job store.
    /// Use --print-sql to print the provisioning SQL without connecting to PostgreSQL.
    Provision(registry_platform_provision::ProvisionArgs),
}

/// The arguments of `job lock`.
#[derive(Debug, Args)]
pub struct JobLockArgs {
    /// The job definition whose pins are rewritten.
    #[arg(value_name = "JOB")]
    pub job: PathBuf,

    /// The pack document the job pins; when given, the job's pack digest is
    /// rewritten from its bytes too.
    #[arg(long, value_name = "FILE")]
    pub pack: Option<PathBuf>,
}

/// The arguments of `job check`.
#[derive(Debug, Args)]
pub struct JobCheckArgs {
    /// Declared posture: development or production. Unset means production.
    #[arg(long, value_name = "POSTURE")]
    pub posture: Option<String>,

    /// The pack document the job pins.
    #[arg(value_name = "PACK")]
    pub pack: PathBuf,

    /// The job definition.
    #[arg(value_name = "JOB")]
    pub job: PathBuf,

    /// Runtime configuration file supplied by the operator. Defaults to
    /// `job-runtime.yaml` beside the pack.
    #[arg(long = "runtime-config", value_name = "FILE")]
    pub runtime: Option<PathBuf>,
    /// The facade profile the workspace checks run over; defaults to
    /// `profile.yaml` beside the pack.
    #[arg(long, value_name = "FILE", requires = "project")]
    pub profile: Option<PathBuf>,
    /// The project whose workspace checks the runtime stands on;
    /// defaults to `project.yaml` beside the pack.
    #[arg(long = "project-file", value_name = "FILE", requires = "profile")]
    pub project: Option<PathBuf>,

    /// Exit 1 when a warning is reported.
    /// Development posture listings do not count.
    #[arg(long)]
    pub deny_warnings: bool,
}

/// One completed job check: the artifacts as written.
pub(crate) struct JobCheckRun {
    pub(crate) pack: String,
    pub(crate) job: String,
    pub(crate) runtime: String,
    pub(crate) files_checked: usize,
    /// The reader's warnings over the authored artifacts.
    pub(crate) warnings: Vec<registry_platform_yaml::Diagnostic>,
    /// Report members added to some of the warnings, by position.
    pub(crate) annotations: Vec<crate::mapping::Annotation>,
}

/// Why the job check could not run to a verdict.
#[derive(Debug)]
pub(crate) enum JobCheckFailure {
    /// A required file could not be read: the environment is broken,
    /// not the authoring.
    Io {
        path: String,
        source: std::io::Error,
    },
    /// The compile refused the job: the diagnostics carry their closed
    /// codes.
    Refused {
        diagnostics: Vec<registry_platform_yaml::Diagnostic>,
    },
}

/// Count the artifacts the check itself opened, for the report: the
/// pack, the job, the runtime config, and the profile and project the
/// compile reads (beside the pack unless passed). The scripts and query
/// files the pack inventories are the compile's own accounting.
fn files_checked() -> usize {
    5
}

/// Run the job check: compile the job offline, or refuse with the
/// compile's own diagnostics.
pub(crate) fn run(
    args: &JobCheckArgs,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<JobCheckRun, JobCheckFailure> {
    let pack_directory = args
        .pack
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_default();
    let runtime = match &args.runtime {
        Some(runtime) => runtime.clone(),
        None => pack_directory.join("job-runtime.yaml"),
    };
    // Both compile forms canonicalize the runtime path. Check the operator's
    // spelling first, before a symlink or `..` component can disappear.
    let absolute =
        crate::check::absolute_runtime_path(&runtime).map_err(|source| JobCheckFailure::Io {
            path: runtime.display().to_string(),
            source,
        })?;
    if let Err(error) =
        registry_platform_config::require_trusted_runtime_path(&absolute, declared.posture)
    {
        let mut diagnostics = error.diagnostics().to_vec();
        for diagnostic in &mut diagnostics {
            diagnostic.artifact = Some(registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND.to_owned());
        }
        crate::check::restore_runtime_path(&mut diagnostics, &absolute, &runtime);
        return Err(JobCheckFailure::Refused { diagnostics });
    }
    let outcome = match (&args.profile, &args.project) {
        (Some(profile), Some(project)) => {
            registry_adapter::engine::job::compile_job_with_in_posture(
                &args.pack, &args.job, &absolute, profile, project, declared,
            )
        }
        (None, None) => registry_adapter::engine::job::compile_job_in_posture(
            &args.pack, &args.job, &absolute, declared,
        ),
        // The parser requires the two together; a caller that builds the
        // arguments by hand still gets a refusal, never a guess.
        _ => {
            return Err(JobCheckFailure::Io {
                path: "--profile --project-file".to_owned(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--profile and --project-file stand together; pass both or neither",
                ),
            })
        }
    };
    match outcome {
        Ok(program) => {
            let diagnostics: Vec<_> = program
                .postgres_source_bindings()
                .filter_map(|binding| {
                    binding.check_host().err().map(|mut diagnostic| {
                        diagnostic.artifact =
                            Some(registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND.to_owned());
                        diagnostic.source = Some(registry_platform_yaml::Source {
                            file: runtime.display().to_string(),
                            line: None,
                            column: None,
                        });
                        *diagnostic
                    })
                })
                .collect();
            if !diagnostics.is_empty() {
                return Err(JobCheckFailure::Refused { diagnostics });
            }
            let mut warnings = program.warnings;
            crate::check::restore_runtime_path(&mut warnings, &absolute, &runtime);
            warnings.extend(mapping_drift(&program.job, &args.job));
            let mut annotations = Vec::new();
            for (warning, target) in mapping_unprojected(&program.job, &args.job) {
                annotations.push(crate::mapping::Annotation {
                    index: warnings.len(),
                    member: "target",
                    value: serde_json::json!(target),
                });
                warnings.push(warning);
            }
            warnings.extend(pack_mapping_drift(&args.pack)?);
            Ok(JobCheckRun {
                pack: args.pack.display().to_string(),
                job: args.job.display().to_string(),
                runtime: runtime.display().to_string(),
                files_checked: files_checked(),
                warnings,
                annotations,
            })
        }
        Err(mut error) => {
            crate::check::restore_runtime_path(&mut error.diagnostics, &absolute, &runtime);
            Err(JobCheckFailure::Refused {
                diagnostics: error.diagnostics,
            })
        }
    }
}

/// The drift warning for the job's direct-breg destination mapping script,
/// when it is a generated script that no longer matches its model. The
/// mapping file is relative to the job document's directory, and its model
/// must lie inside that directory.
fn mapping_drift(
    job: &registry_adapter_core::AdapterJob,
    job_path: &std::path::Path,
) -> Option<registry_platform_yaml::Diagnostic> {
    let registry_adapter_core::JobDestination::DirectBreg { mapping, .. } = &job.destination else {
        return None;
    };
    // A bound script has already passed an exact check against the captured
    // model and schema. Do not read a second, possibly different snapshot.
    if mapping.model.is_some() {
        return None;
    }
    let directory = job_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""));
    crate::mapping::script_drift(
        &directory.join(&mapping.file),
        directory,
        "/destination/mapping",
    )
}

/// The warnings for the source keys the destination mapping reads that the
/// job's projection does not hand over, each with its assignment's target.
fn mapping_unprojected(
    job: &registry_adapter_core::AdapterJob,
    job_path: &std::path::Path,
) -> Vec<(Diagnostic, String)> {
    let registry_adapter_core::JobDestination::DirectBreg { mapping, .. } = &job.destination else {
        return Vec::new();
    };
    if mapping.model.is_some() {
        return Vec::new();
    }
    let directory = job_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""));
    crate::mapping::unprojected_sources(
        &directory.join(&mapping.file),
        directory,
        &job.projection.fields,
    )
}

/// The drift warnings for the generated scripts the pack inventories. The
/// compile has already read the pack and reported its findings, so this
/// second read feeds the drift check alone.
fn pack_mapping_drift(pack: &Path) -> Result<Vec<Diagnostic>, JobCheckFailure> {
    let mut scratch = Report::new(Vec::new());
    let mut files = 0usize;
    let decoded =
        read::<registry_adapter_core::AdapterPack>(pack, &PACK_FORMAT, &mut scratch, &mut files)
            .map_err(|CheckFailure::Io { path, source }| JobCheckFailure::Io { path, source })?;
    let mut report = Report::new(Vec::new());
    if let Some((decoded, _)) = decoded {
        crate::check::verify_pack_mapping_drift(&decoded.value, pack, &mut report);
    }
    Ok(report.into_diagnostics())
}

/// One lock run's verdict: whether each requested pin was rewritten (`None`
/// when the job has no such pin or none was asked for), the findings
/// collected, how many files were read, and the job path as given.
pub(crate) struct JobLockRun {
    pub mapping: Option<PinStatus>,
    pub pack: Option<PinStatus>,
    pub diagnostics: Vec<Diagnostic>,
    pub files_checked: usize,
    pub job: String,
}

/// The digest lines the rewriter edits, by their position in the job
/// document.
const MAPPING_POINTER: &str = "/destination/mapping/digest";
const PACK_POINTER: &str = "/source/pack/digest";
const MODEL_POINTER: &str = "/destination/mapping/model/digest";
const SCHEMA_POINTER: &str = "/destination/mapping/schema/digest";
const POINTERS: [&str; 4] = [MAPPING_POINTER, PACK_POINTER, MODEL_POINTER, SCHEMA_POINTER];

/// Lock one job. The job is read with the same format and reader as
/// `job check`: a job the reader refuses is reported and nothing is
/// written. The pins are byte digests, so the mapping script (and the pack,
/// when passed) contribute their bytes only; whether either is a good
/// artifact is `job check`'s business. Every digest is computed from the
/// bytes as read before any text is rewritten, and the rewritten document
/// replaces the job atomically, so a refusal leaves it byte for byte as it
/// was.
pub(crate) fn run_lock(args: &JobLockArgs) -> Result<JobLockRun, LockFailure> {
    let mut report = Report::new(Vec::new());
    let mut files = 0usize;
    let run = |report: Report, files, mapping, pack| JobLockRun {
        mapping,
        pack,
        diagnostics: report.into_diagnostics(),
        files_checked: files,
        job: args.job.display().to_string(),
    };

    let decoded = read::<AdapterJob>(&args.job, &JOB_FORMAT, &mut report, &mut files)
        .map_err(|CheckFailure::Io { path, source }| LockFailure::Io { path, source })?;
    let Some((decoded, job_bytes)) = decoded else {
        return Ok(run(report, files, None, None));
    };
    let job_directory = args.job.parent().unwrap_or_else(|| Path::new(""));

    let mut digests = [None, None, None, None];
    if let JobDestination::DirectBreg { mapping, .. } = &decoded.value.destination {
        if mapping.model.is_some() != mapping.schema.is_some() {
            report.push(job_finding(
                "adapter.job.destination-shape",
                "/destination/mapping",
                &args.job,
                &mapping.file,
                "the reviewed mapping is missing a pin",
                "Declare both model and schema pins before locking the job.",
            ));
            return Ok(run(report, files, None, None));
        }
        for (slot, file) in [
            (0, Some(&mapping.file)),
            (2, mapping.model.as_ref().map(|pin| &pin.file)),
            (3, mapping.schema.as_ref().map(|pin| &pin.file)),
        ] {
            if let Some(file) = file {
                let scope = mapping
                    .model
                    .as_ref()
                    .filter(|_| slot != 2)
                    .and_then(|model| Path::new(&model.file).parent())
                    .unwrap_or_else(|| Path::new(""));
                digests[slot] = pinned_digest(
                    &job_directory.join(file),
                    file,
                    POINTERS[slot],
                    Some(scope),
                    &args.job,
                    &mut report,
                    &mut files,
                )?;
            }
        }
    }
    let pack_digest = match &args.pack {
        // A missing pack gets the same refusal as a missing mapping.
        Some(pack) if !pack.exists() => Some(pinned_digest(
            pack,
            &pack.display().to_string(),
            PACK_POINTER,
            None,
            &args.job,
            &mut report,
            &mut files,
        )?),
        Some(pack) => Some(pack_pin_digest(
            pack,
            &decoded.value.source.pack,
            &args.job,
            &mut report,
            &mut files,
        )?),
        None => None,
    };
    if report.has_errors() {
        return Ok(run(report, files, None, None));
    }
    digests[1] = pack_digest.flatten();

    let text = std::str::from_utf8(&job_bytes).map_err(|source| LockFailure::Io {
        path: args.job.display().to_string(),
        source: io::Error::new(io::ErrorKind::InvalidData, source),
    })?;
    let rewritten = match rewrite_pins(text, digests.each_ref().map(Option::as_ref)) {
        Ok(rewritten) => rewritten,
        Err(pointers) => {
            for pointer in pointers {
                report.push(layout_finding(&args.job, pointer));
            }
            return Ok(run(report, files, None, None));
        }
    };
    if rewritten.text != text {
        crate::mapping::write_atomically(&args.job, job_directory, rewritten.text.as_bytes())
            .map_err(|failure| match failure {
                crate::mapping::MappingFailure::Io { path, source } => {
                    LockFailure::Io { path, source }
                }
                crate::mapping::MappingFailure::Refused { .. } => LockFailure::Io {
                    path: args.job.display().to_string(),
                    source: io::Error::other("the job could not be written"),
                },
            })?;
    }
    Ok(run(report, files, rewritten.mapping, rewritten.pack))
}

/// Read one pinned file and digest its bytes. `None` means a finding was
/// reported instead: the path leaves the job's directory, or the file does
/// not exist. `scope` anchors a script or schema under its model. The
/// pack path has no scope, because the operator passes it on the
/// command line.
fn pinned_digest(
    path: &Path,
    shown: &str,
    pointer: &str,
    scope: Option<&Path>,
    job: &Path,
    report: &mut Report,
    files: &mut usize,
) -> Result<Option<Digest>, LockFailure> {
    let resolved = scope
        .map(|scope| {
            let directory = job
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            registry_adapter::engine::artifacts::reviewed_path(directory, shown, scope)
        })
        .transpose();
    let path = match &resolved {
        Ok(Some(resolved)) => resolved.as_path(),
        Ok(None) => path,
        Err(e) if e.kind() == io::ErrorKind::NotFound => path,
        Err(_) => {
            report.push(job_finding(
                "adapterctl.job-lock-path-invalid",
                pointer,
                job,
                shown,
                "the pinned file is not a clean relative path inside the job's directory",
                "Name the file by a relative path without `..` beside the job document.",
            ));
            return Ok(None);
        }
    };
    let limit = match pointer {
        MAPPING_POINTER => registry_adapter_core::MAXIMUM_GENERATED_SCRIPT_BYTES,
        SCHEMA_POINTER => crate::check::MAXIMUM_PROJECT_SCHEMA_BYTES,
        _ => registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES,
    };
    match crate::check::read_bounded_file(path, limit) {
        Ok(crate::check::BoundedRead::TooLarge) => {
            report.push(job_finding(
                "adapterctl.job-lock-pinned-file-too-large", pointer, job, shown,
                "the pinned file is over its authoring bound",
                "Reduce the reviewed file to the supported bound, then run adapterctl job lock again.",
            ));
            Ok(None)
        }
        Ok(crate::check::BoundedRead::Bytes(bytes)) => {
            *files += 1;
            Ok(Some(digest_of(&bytes)))
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            report.push(job_finding(
                "adapterctl.job-lock-pinned-file-missing",
                pointer,
                job,
                shown,
                "the pinned file is missing",
                "Restore or regenerate the file, then run adapterctl job lock again.",
            ));
            Ok(None)
        }
        Err(source) => Err(LockFailure::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// An error finding on the job document naming the pinned file. Value-free
/// (CFG-SEC-3): the message names the rule, never the job's contents.
/// The digest of the pack passed to `job lock`, read as a pack so its id
/// and version are compared with the job's pin: locking a job to another
/// pack's bytes would leave a pin whose id and digest disagree.
fn pack_pin_digest(
    pack: &Path,
    pin: &registry_adapter_core::PinnedRef,
    job: &Path,
    report: &mut Report,
    files: &mut usize,
) -> Result<Option<Digest>, LockFailure> {
    let decoded = read::<registry_adapter_core::AdapterPack>(pack, &PACK_FORMAT, report, files)
        .map_err(|CheckFailure::Io { path, source }| LockFailure::Io { path, source })?;
    let Some((decoded, bytes)) = decoded else {
        return Ok(None);
    };
    if decoded.value.id != pin.id || decoded.value.version != pin.version {
        report.push(job_finding(
            "adapterctl.job-lock-pack-mismatch",
            PACK_POINTER,
            job,
            &pack.display().to_string(),
            "the pack's id or version differs from the pack the job pins",
            "Pass the pack the job pins, or change the job's source.pack id and version first.",
        ));
        return Ok(None);
    }
    Ok(Some(digest_of(&bytes)))
}

fn job_finding(
    code: &str,
    pointer: &str,
    job: &Path,
    artifact: &str,
    message: &str,
    action: &str,
) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(code, pointer, message, action);
    diagnostic.source = Some(Source {
        file: format!("{} ({artifact})", job.display()),
        line: None,
        column: None,
    });
    diagnostic
}

/// The refusal for a digest line the rewriter could not find in block form.
fn layout_finding(job: &Path, pointer: &str) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(
        "adapterctl.job-lock-layout",
        pointer,
        "the digest pin is not in the block form the lock rewrites",
        "Write the pinned artifact as a block mapping with one indented, unquoted digest line, or pin its digest by hand.",
    );
    diagnostic.source = Some(Source {
        file: job.display().to_string(),
        line: None,
        column: None,
    });
    diagnostic
}

/// The job text with its pins rewritten and what happened to each.
struct Rewritten {
    text: String,
    mapping: Option<PinStatus>,
    pack: Option<PinStatus>,
}

/// Rewrite the digest lines of the mapping, its model and schema, and source pack
/// (each only when its digest is given). The rewriter is deliberately
/// narrow: it tracks block-mapping keys by indentation, edits an unquoted
/// `sha256:` value, and refuses with the pointers it could not reach
/// (flow, quoted or missing pins) so a rewrite never silently leaves a pin
/// behind. Everything outside the digest values, comments and line endings
/// included, is preserved.
fn rewrite_pins(text: &str, pins: [Option<&Digest>; 4]) -> Result<Rewritten, Vec<&'static str>> {
    let mut stack: Vec<(usize, &str)> = Vec::new();
    let mut seen = [false; 4];
    let mut changed = [false; 4];
    let mut faults: Vec<&'static str> = Vec::new();
    let mut out = String::with_capacity(text.len());
    for raw in text.split_inclusive('\n') {
        let body = raw.trim_end_matches(['\n', '\r']);
        let terminator = &raw[body.len()..];
        let trimmed = body.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(raw);
            continue;
        }
        let indent = body.len() - trimmed.len();
        while stack.last().is_some_and(|(open, _)| *open >= indent) {
            stack.pop();
        }
        let Some((key, rest)) = trimmed.split_once(':') else {
            out.push_str(raw);
            continue;
        };
        let path: Vec<&str> = stack.iter().map(|(_, key)| *key).collect();
        let slot = match (key, path.as_slice()) {
            ("digest", ["destination", "mapping"]) => Some(0),
            ("digest", ["source", "pack"]) => Some(1),
            ("digest", ["destination", "mapping", "model"]) => Some(2),
            ("digest", ["destination", "mapping", "schema"]) => Some(3),
            _ => None,
        };
        let target = slot.and_then(|i| pins[i].map(|digest| (i, POINTERS[i], digest)));
        let Some((slot, pointer, digest)) = target else {
            // A key with no value opens a nested block, and so does one
            // whose value is only a comment (`mapping: # note`, CFG-YAML-7).
            let value = rest.trim_start();
            let opens_block =
                value.is_empty() || (value.starts_with('#') && value.len() < rest.len());
            if opens_block {
                stack.push((indent, key));
            }
            out.push_str(raw);
            continue;
        };
        seen[slot] = true;
        let value = rest.trim_start();
        // The digest token must be the whole unquoted value; a trailing
        // comment survives the rewrite.
        let (current, comment) = match value.split_once(" #") {
            Some((value, comment)) => (value.trim_end(), Some(comment)),
            None => (value.trim_end(), None),
        };
        if !is_bare_sha256_uri(current) {
            faults.push(pointer);
            out.push_str(raw);
            continue;
        }
        if current == digest.as_str() {
            out.push_str(raw);
            continue;
        }
        changed[slot] = true;
        out.push_str(&body[..indent]);
        out.push_str("digest: ");
        out.push_str(digest.as_str());
        if let Some(comment) = comment {
            out.push_str(" #");
            out.push_str(comment);
        }
        out.push_str(terminator);
    }
    for (slot, pin) in pins.iter().enumerate() {
        if pin.is_some() && !seen[slot] {
            faults.push(POINTERS[slot]);
        }
    }
    if !faults.is_empty() {
        return Err(faults);
    }
    let status = |wanted: bool, updated: bool| {
        wanted.then_some(if updated {
            PinStatus::Updated
        } else {
            PinStatus::Unchanged
        })
    };
    Ok(Rewritten {
        text: out,
        mapping: status(pins[0].is_some(), changed[0] || changed[2] || changed[3]),
        pack: status(pins[1].is_some(), changed[1]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct Harness {
        #[command(flatten)]
        args: JobCheckArgs,
    }

    fn parse(extra: &[&str]) -> Result<Harness, clap::Error> {
        let mut argv = vec!["job-check", "pack.yaml", "job.yaml"];
        argv.extend_from_slice(extra);
        Harness::try_parse_from(argv)
    }

    /// The profile and the project file stand together: one without the
    /// other is a usage error at the parser, never a missing-file failure,
    /// and the retired `--runtime` and `--project` flags are refused.
    #[test]
    fn the_profile_and_the_project_are_passed_together() {
        assert!(parse(&[]).is_ok(), "neither reads both beside the pack");
        let parsed = parse(&[
            "--runtime-config",
            "r.yaml",
            "--profile",
            "p.yaml",
            "--project-file",
            "q.yaml",
        ])
        .expect("paired flags and --runtime-config parse");
        assert_eq!(parsed.args.runtime, Some(PathBuf::from("r.yaml")));
        assert_eq!(parsed.args.profile, Some(PathBuf::from("p.yaml")));
        assert_eq!(parsed.args.project, Some(PathBuf::from("q.yaml")));

        for (extra, kind, message) in [
            (
                &["--profile", "p.yaml"][..],
                clap::error::ErrorKind::MissingRequiredArgument,
                "missing required argument --project-file",
            ),
            (
                &["--project-file", "q.yaml"][..],
                clap::error::ErrorKind::MissingRequiredArgument,
                "missing required argument --profile",
            ),
            (
                &["--runtime", "r.yaml"][..],
                clap::error::ErrorKind::UnknownArgument,
                "unexpected argument --runtime",
            ),
            (
                &["--profile", "p.yaml", "--project", "q.yaml"][..],
                clap::error::ErrorKind::UnknownArgument,
                "unexpected argument --project",
            ),
        ] {
            let err = parse(extra).expect_err("invalid or retired flags must refuse");
            assert_eq!(err.kind(), kind);
            assert_eq!(crate::report::usage_message(&err), message);
        }
    }

    /// A missing `profile.yaml` or `project.yaml` beside the pack refuses
    /// through the engine without leaking paths or suggesting `--project`.
    #[test]
    fn missing_profile_or_project_beside_pack_points_at_paired_flags() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/fixtures/corpus/base-job");
        let files = [
            "pack.yaml",
            "job.yaml",
            "job-runtime.yaml",
            "profile.yaml",
            "project.yaml",
        ];
        for missing in ["profile.yaml", "project.yaml"] {
            let dir = tempfile::tempdir().unwrap();
            for file in files {
                if file != missing {
                    std::fs::copy(base.join(file), dir.path().join(file)).unwrap();
                }
            }
            let args = JobCheckArgs {
                posture: None,
                pack: dir.path().join("pack.yaml"),
                job: dir.path().join("job.yaml"),
                runtime: Some(dir.path().join("job-runtime.yaml")),
                profile: None,
                project: None,
                deny_warnings: false,
            };
            let Err(JobCheckFailure::Refused { diagnostics }) = run(
                &args,
                crate::check_posture(Some("production"), false).unwrap(),
            ) else {
                panic!("expected refusal for missing implicit artifact beside pack");
            };
            assert_eq!(diagnostics.len(), 1);
            let diagnostic = &diagnostics[0];
            assert_eq!(diagnostic.code, "adapter.artifact.refused");
            assert_eq!(
                diagnostic.artifact.as_deref(),
                Some(registry_adapter_core::ADAPTER_JOB_KIND)
            );
            assert!(diagnostic.message.contains(missing));
            assert!(!diagnostic.message.contains("--project "));
            assert!(diagnostic.suggested_action.contains("--profile"));
            assert!(diagnostic.suggested_action.contains("--project-file"));
            assert!(!diagnostic.suggested_action.contains("--project "));
            let dir_str = dir.path().to_str().unwrap();
            assert!(
                !diagnostic.message.contains(dir_str)
                    && !diagnostic.suggested_action.contains(dir_str),
                "diagnostic must not leak raw filesystem paths"
            );
        }

        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            base.join("job-runtime.yaml"),
            dir.path().join("job-runtime.yaml"),
        )
        .unwrap();
        let args = JobCheckArgs {
            posture: None,
            pack: dir.path().join("missing-pack.yaml"),
            job: dir.path().join("job.yaml"),
            runtime: Some(dir.path().join("job-runtime.yaml")),
            profile: None,
            project: None,
            deny_warnings: false,
        };
        let Err(JobCheckFailure::Refused { diagnostics }) = run(
            &args,
            crate::check_posture(Some("production"), false).unwrap(),
        ) else {
            panic!("expected refusal for missing pack");
        };
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "adapter.artifact.unreadable");
    }

    /// The report counts every file the check opened: the pack, the job,
    /// the runtime config, the profile, and the project.
    #[test]
    fn the_report_counts_the_five_files_the_check_opens() {
        // Production posture refuses a runtime path with `..` components.
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/fixtures/corpus/base-job")
            .canonicalize()
            .unwrap();
        let args = JobCheckArgs {
            posture: None,
            pack: base.join("pack.yaml"),
            job: base.join("job.yaml"),
            runtime: Some(base.join("job-runtime.yaml")),
            profile: Some(base.join("profile.yaml")),
            project: Some(base.join("project.yaml")),
            deny_warnings: false,
        };
        let run = match run(
            &args,
            crate::check_posture(Some("production"), false).unwrap(),
        ) {
            Ok(run) => run,
            Err(JobCheckFailure::Io { path, source }) => panic!("{path}: {source}"),
            Err(JobCheckFailure::Refused { diagnostics }) => panic!("{diagnostics:?}"),
        };
        assert_eq!(run.files_checked, 5);
    }

    const OLD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const NEW: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    fn rewrite(text: &str, pack: bool) -> Result<Rewritten, Vec<&'static str>> {
        let digest = Digest::new(NEW).expect("digest");
        rewrite_pins(text, [Some(&digest), pack.then_some(&digest), None, None])
    }

    /// CRLF line endings and a trailing comment survive the rewrite.
    #[test]
    fn the_rewriter_keeps_crlf_and_trailing_comments() {
        let text = format!(
            "destination:\r\n  mapping:\r\n    digest: {OLD} # pinned\r\n    script: m.rhai\r\n"
        );
        let rewritten = rewrite(&text, false).expect("rewrites");
        assert_eq!(rewritten.text, text.replace(OLD, NEW));
        assert_eq!(rewritten.mapping, Some(PinStatus::Updated));
    }

    /// Indentation width is not assumed.
    #[test]
    fn the_rewriter_follows_four_space_indentation() {
        let text = format!(
            "source:\n    pack:\n        id: p\n        digest: {OLD}\ndestination:\n    mapping:\n        digest: {OLD}\n"
        );
        let rewritten = rewrite(&text, true).expect("rewrites");
        assert_eq!(rewritten.text, text.replace(OLD, NEW));
        assert_eq!(rewritten.pack, Some(PinStatus::Updated));
    }

    /// Indentless sequences elsewhere in the job do not close the sections
    /// that hold the pins.
    #[test]
    fn the_rewriter_is_not_confused_by_indentless_sequences() {
        let text = format!(
            "projection:\n  fields:\n  - a\n  - b\ntriggers:\n- kind: schedule\n  every: 1h\ndestination:\n  mapping:\n    digest: {OLD}\n"
        );
        let rewritten = rewrite(&text, false).expect("rewrites");
        assert_eq!(rewritten.text, text.replace(OLD, NEW));
    }

    /// A flow-form pin is refused rather than left behind.
    #[test]
    fn the_rewriter_refuses_a_flow_form_pin() {
        let text = format!(
            "source:\n  pack: {{id: p, digest: {OLD}}}\ndestination:\n  mapping:\n    digest: {OLD}\n"
        );
        assert_eq!(rewrite(&text, true).err(), Some(vec![PACK_POINTER]));
    }

    /// Text inside a block scalar that looks like a pin is not a pin.
    #[test]
    fn the_rewriter_ignores_pin_lookalikes_in_block_scalars() {
        let text = format!(
            "job:\n  notes: |\n    destination:\n      mapping:\n        digest: {OLD}\ndestination:\n  mapping:\n    digest: {OLD}\n"
        );
        let rewritten = rewrite(&text, false).expect("rewrites");
        let expected = format!(
            "job:\n  notes: |\n    destination:\n      mapping:\n        digest: {OLD}\ndestination:\n  mapping:\n    digest: {NEW}\n"
        );
        assert_eq!(rewritten.text, expected);
    }

    /// Trailing spaces after the digest are valid YAML and do not block
    /// the lock.
    #[test]
    fn the_rewriter_accepts_trailing_spaces_after_the_digest() {
        let text = format!("destination:\n  mapping:\n    digest: {OLD}   \n");
        let rewritten = rewrite(&text, false).expect("rewrites");
        assert_eq!(
            rewritten.text,
            format!("destination:\n  mapping:\n    digest: {NEW}\n")
        );
    }
}

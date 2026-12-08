//! Fixture-run driver. Shells out to the `evidence` binary for every
//! semantic decision and only aggregates results.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::Value as JsonValue;

use registry_platform_yaml::{
    ApiVersion, Diagnostic, EnvelopeRule, Expect, FormatSpec, Reader, RemovedKey, Report, Severity,
};

use crate::{build, evidence_binary, source_import::ProjectLock};

#[derive(Debug, Subcommand)]
pub enum FixturesCommand {
    /// Run `evidence check` and every bundle fixture through `evidence evaluate`.
    Run(RunArgs),
    /// Record final offline Adapter facts into one maintained fixture.
    RecordFacts(crate::fixture_record::RecordFactsArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    pub(crate) posture: Option<String>,
    /// Evidence project directory; defaults to the current directory.
    ///
    /// This command accepts either shape: an editable project holding
    /// evidence.yaml, or a deployment project holding runtime.yaml
    /// beside bundle/.
    #[arg(value_name = "PROJECT", default_value = ".")]
    pub project: PathBuf,

    /// Path to the evidence binary; defaults to the `EVIDENCE_BIN` variable, then the
    /// `evidence` installed beside evidencectl, then `evidence` on PATH.
    #[arg(long)]
    pub evidence_bin: Option<PathBuf>,

    /// Complete deployment target to use when compiling an editable project.
    #[arg(long)]
    pub target: Option<PathBuf>,

    /// Run only the exact bundle-relative fixture path named here.
    #[arg(long)]
    pub fixture: Option<String>,

    /// Run only the exact case identifier in the selected fixture.
    #[arg(long, requires = "fixture")]
    pub case: Option<String>,

    /// Emit one machine-readable JSON report on standard output.
    #[arg(long)]
    pub json: bool,

    /// Write a JUnit XML report on standard output and the human summary on
    /// standard error. Selected with the global `--format junit`.
    #[arg(skip)]
    pub junit: bool,

    /// The command path the JSON report names.
    #[arg(skip = "fixtures run")]
    pub command: &'static str,

    /// Ask `evidence` for each structured value-free evaluation diagnostic and
    /// relay it without interpreting Evidence semantics.
    #[arg(long)]
    pub explain: bool,

    /// Exit 1 when a warning is reported.
    #[arg(long)]
    pub deny_warnings: bool,
}

/// The Evidence fixture format, as the `evidence` runtime reads it.
pub(crate) const FIXTURE_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "EvidenceFixture",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/evidence/fixture/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[RemovedKey {
        pointer: "/fixture",
        replacement: "The fixture identifier is replaced by the envelope: remove `fixture` and declare `apiVersion: id.registrystack.org/formats/evidence/fixture/v1alpha1` and `kind: EvidenceFixture`.",
    }],
};

/// The result of one `evidence` invocation: whether it exited zero, when it
/// failed its captured stderr for the operator to read, and, for a fixture run,
/// how many cases that fixture evaluated.
struct StepOutcome {
    passed: bool,
    diagnostics: Vec<Diagnostic>,
    stderr: Option<String>,
    evaluated_cases: Option<usize>,
    trace: Option<JsonValue>,
    failing_case: Option<FailingCase>,
    /// Each case the structured trace named, kept for the JUnit report after
    /// the trace itself is dropped from a run that did not ask to see it.
    cases: Vec<crate::junit::CaseResult>,
}

/// The structured failing-case line `evidence` prints on stderr when a run
/// fails, carried into the report it names.
///
/// `absent` classes stay absent: a side of the comparison that reached no
/// value is reported as exactly that, and no count is invented beside it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FailingCase {
    pub(crate) id: String,
    pub(crate) cause: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed_class: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CheckReport {
    pub(crate) passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) stderr: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FixtureReport {
    pub(crate) path: String,
    pub(crate) passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) stderr: Option<String>,
    /// Absent only when `evidence` itself reported no count, whether or not
    /// the fixture passed.
    #[serde(skip_serializing_if = "Option::is_none")]
    evaluated_cases: Option<usize>,
    /// The case the binary named on stderr when this fixture failed, parsed
    /// from the structured line it promises and never invented here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) failing_case: Option<FailingCase>,
    /// What `evidence evaluate --explain` printed, verbatim, and only when a
    /// trace was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    trace: Option<JsonValue>,
    /// The cases the structured trace named, for the JUnit report.
    #[serde(skip)]
    pub(crate) cases: Vec<crate::junit::CaseResult>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RunReport {
    proof_boundary: &'static str,
    pub(crate) check: CheckReport,
    pub(crate) fixtures: Vec<FixtureReport>,
    pub(crate) passed: bool,
    /// The cases every fixture in this run evaluated, summed.
    ///
    /// The step counts above measure artifacts, which a reader mistakes for
    /// coverage: a project with four fixture files reports the same `5 passed`
    /// whether those files hold four cases or forty.
    pub(crate) evaluated_cases: usize,
    /// Why a run whose every step passed still failed, with the next step;
    /// empty when the run passed.
    diagnostics: Vec<JsonValue>,
}

/// The refusal for a run that evaluated no case at all.
fn no_case_diagnostic() -> JsonValue {
    serde_json::json!({
        "severity": "error",
        "code": "evidencectl.fixtures.no-case",
        "artifact": "fixtures",
        "path": "$.evaluatedCases",
        "message": "No case was evaluated, so this run proves nothing.",
        "suggestedAction": "Declare at least one case in every fixture the project references, then rerun evidencectl fixtures run <project>.",
    })
}

/// The refusal for an editable project that holds no fixture file, naming
/// the directory where one goes.
fn no_fixture_report() -> Report {
    let mut report = Report::new(vec![crate::authored::file_diagnostic(
        Severity::Error,
        "evidencectl.fixtures.no-fixture",
        Some("EvidenceFixture"),
        "fixtures",
        "",
        "No fixture file was found in the project's fixtures directory.",
        "Add fixtures/<definition-id>.yaml with `apiVersion: id.registrystack.org/formats/evidence/fixture/v1alpha1`, `kind: EvidenceFixture`, `syntheticOnly: true`, a `common` and a `privacyExpectation` mapping, and at least one case, name it in the definition's `fixtures`, then rerun evidencectl test <project>.",
    )]);
    report.set_files_checked(0);
    report
}

/// The refusal for a run whose check or fixture steps failed; each failed
/// step and case carries its own detail.
fn failed_run_diagnostic(command: &str) -> JsonValue {
    serde_json::json!({
        "severity": "error",
        "code": "evidencectl.fixtures.failed",
        "artifact": "fixtures",
        "path": "$.fixtures",
        "message": "At least one check or fixture step failed.",
        "suggestedAction": format!(
            "Correct the failing check or fixture cases this report names, then rerun evidencectl {command} <project>."
        ),
    })
}

/// Identify the fixture project before resolving the runtime helper. Return
/// the deployment runtime path for a deployment project or `None` for an
/// editable project. A refusal already names the file from the supplied path.
pub(crate) fn preflight(project: &Path) -> Result<Option<PathBuf>> {
    let runtime_path = project.join("runtime.yaml");
    if runtime_path.is_file() {
        return Ok(Some(runtime_path));
    }
    if project
        .join(registry_evidence_authoring::project::PROJECT_FILE)
        .is_file()
    {
        return Ok(None);
    }
    Err(crate::project_snapshot::no_project_report(project).into())
}

pub(crate) fn run_fixtures(
    args: RunArgs,
    runtime_path: Option<PathBuf>,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<ExitCode> {
    let evidence_bin = evidence_binary::resolve_matching(args.evidence_bin.as_deref())?;
    let mut editable_lock = None;
    // What the shared reader found in the fixture files, warnings only.
    let reader_warnings;
    let target = if let Some(runtime_path) = runtime_path {
        if args.target.is_some() {
            bail!("--target is only used with editable projects, not deployment projects");
        }
        let bundle_directory = resolve_bundle_directory(&runtime_path, &args.project)?;
        let bundle_config_path = bundle_directory.join("evidence.yaml");
        let fixture_paths = discover_fixtures(&bundle_config_path)?;
        reader_warnings = read_fixture_files(
            &bundle_directory,
            &args.project,
            &fixture_paths,
            args.deny_warnings,
        )?;
        FixtureTarget::Deployment {
            runtime_path,
            fixture_paths,
        }
    } else {
        // The shared reader decides what a fixture file is before the project
        // is compiled or any step is delegated, so a file it refuses is
        // reported with its own diagnostics and nothing runs against it.
        let fixture_paths = project_fixture_paths(&args.project)?;
        if fixture_paths.is_empty()
            || fixture_paths
                .iter()
                .any(|fixture| !args.project.join(fixture).is_file())
        {
            return Err(no_fixture_report().into());
        }
        reader_warnings = read_fixture_files(
            &args.project,
            &args.project,
            &fixture_paths,
            args.deny_warnings,
        )?;
        editable_lock = Some(
            ProjectLock::acquire(&args.project)
                .with_context(|| format!("locking editable project {}", args.project.display()))?,
        );
        let default_target = args.project.join("local-target.yaml");
        let selected_target = args.target.as_deref().unwrap_or(&default_target);
        let compilation =
            build::compile_target_fixture_project(&args.project, selected_target, &evidence_bin)
                .context("compiling normalized project with complete target authority")?;
        FixtureTarget::TargetedEditable { compilation }
    };
    let _editable_lock = editable_lock;
    let fixture_paths = select_fixture_paths(target.fixture_paths(), args.fixture.as_deref())?;

    let check_outcome = target.check(&evidence_bin, &args.project, declared);
    let check_passed = check_outcome.passed;

    // A broken bundle makes per-fixture results meaningless, so a failing
    // check short-circuits before any fixture is evaluated.
    let mut fixtures = Vec::new();
    if check_passed {
        for fixture_path in fixture_paths {
            let outcome = target.evaluate(
                &evidence_bin,
                fixture_path,
                args.case.as_deref(),
                args.explain,
                declared,
            );
            fixtures.push(FixtureReport {
                path: fixture_path.to_owned(),
                passed: outcome.passed,
                stderr: outcome.stderr,
                evaluated_cases: outcome.evaluated_cases,
                failing_case: outcome.failing_case,
                trace: outcome.trace,
                cases: outcome.cases,
            });
        }
    }

    let evaluated_cases: usize = fixtures
        .iter()
        .filter_map(|fixture| fixture.evaluated_cases)
        .sum();
    // A run that evaluated nothing has proven nothing. Every step passing is
    // exactly how such a run reads as one that exercised the deployment, so
    // the empty count is a verdict of its own rather than a footnote.
    let steps_passed = check_passed && fixtures.iter().all(|fixture| fixture.passed);
    let overall_passed = steps_passed && evaluated_cases > 0;
    let report = RunReport {
        proof_boundary:
            "offline synthetic fixture evaluation; no live dependency readiness was checked",
        check: CheckReport {
            passed: check_passed,
            stderr: check_outcome.stderr,
        },
        fixtures,
        passed: overall_passed,
        evaluated_cases,
        diagnostics: if steps_passed && evaluated_cases == 0 {
            vec![no_case_diagnostic()]
        } else if !overall_passed && (check_passed || check_outcome.diagnostics.is_empty()) {
            vec![failed_run_diagnostic(args.command)]
        } else {
            Vec::new()
        }
        .into_iter()
        .chain(check_outcome.diagnostics.iter().map(|diagnostic| {
            serde_json::to_value(diagnostic).expect("native diagnostic serializes")
        }))
        .chain(reader_warnings)
        .collect(),
    };

    if args.json {
        let members = serde_json::to_value(&report).context("failed to encode the JSON report")?;
        crate::report::print_with_posture(
            &if overall_passed {
                crate::report::success(args.command, "passed", members)
            } else {
                crate::report::refused(args.command, "failed", members)
            },
            Some(declared),
        )?;
    } else {
        let check_diagnostics = Report::new(check_outcome.diagnostics);
        print_diagnostics(&report, &check_diagnostics, args.junit);
        if args.junit {
            crate::junit::print(args.command, &report)?;
        }
    }

    Ok(if overall_passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(crate::report::DOMAIN_REFUSAL_EXIT)
    })
}

/// The fixture files an editable project holds, as project-relative paths in
/// name order.
pub(crate) fn project_fixture_paths(project: &Path) -> Result<Vec<String>> {
    let bytes = crate::authored::read_authored_file(
        &project.join(registry_evidence_authoring::project::PROJECT_FILE),
        "EvidenceProject",
    )?;
    let project =
        registry_evidence_authoring::project::read_project("evidence.yaml", &bytes)?.value;
    Ok(project
        .assertion_definitions
        .values()
        .filter_map(|definition| definition.fixtures.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect())
}

/// Read every fixture file the project references through the shared
/// reader, gathering what it finds in all of them.
///
/// `root` is the directory the fixture paths are relative to, and `project`
/// the project as the command was given it, which names each file in a
/// diagnostic. A refused file, or a warning under `--deny-warnings`, stops
/// the run with the reader's report; any other warning is returned for the
/// run's report. A file that is absent is left to the delegated check, which
/// names it. The reader's diagnostics carry no value from the file.
fn read_fixture_files(
    root: &Path,
    project: &Path,
    fixture_paths: &[String],
    deny_warnings: bool,
) -> Result<Vec<JsonValue>> {
    let shown_root = root.strip_prefix(project).unwrap_or(root);
    let mut gathered = crate::authored::Gathered::default();
    for fixture_path in fixture_paths {
        let bytes = match crate::authored::read_authored_file(&root.join(fixture_path), "fixture") {
            Ok(bytes) => bytes,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        gathered.read_one();
        let name = shown_root.join(fixture_path).to_string_lossy().into_owned();
        match Reader::new(&name).read(&bytes, &Expect::one(&FIXTURE_FORMAT)) {
            Ok(document) => gathered.extend(document.warnings()),
            Err(report) => gathered.extend(report),
        }
    }
    let report: Report = gathered.report();
    if report.has_errors() || crate::check::refuses_warnings(&report, deny_warnings) {
        return Err(report.into());
    }
    Ok(report
        .into_diagnostics()
        .iter()
        .map(|diagnostic| {
            serde_json::to_value(diagnostic)
                .expect("a diagnostic has only string and integer members")
        })
        .collect())
}

/// Preserve the bundle's declared order for a full run, or select one exact
/// referenced path. The rejected value is deliberately absent from the error:
/// fixture selectors are operator input and diagnostics stay value-free.
pub(crate) fn select_fixture_paths<'a>(
    fixture_paths: &'a [String],
    selected: Option<&str>,
) -> Result<Vec<&'a str>> {
    match selected {
        None => Ok(fixture_paths.iter().map(String::as_str).collect()),
        Some(selected) => fixture_paths
            .iter()
            .find(|fixture| fixture.as_str() == selected)
            .map(|fixture| vec![fixture.as_str()])
            .ok_or_else(|| anyhow!("selected fixture is not referenced by the project")),
    }
}

/// The two project shapes adopters work with. Deployment projects carry a
/// runtime binding; editable projects compile to a private bundle and use the
/// runtime's bundle-only fixture seam.
enum FixtureTarget {
    Deployment {
        runtime_path: PathBuf,
        fixture_paths: Vec<String>,
    },
    TargetedEditable {
        compilation: build::TargetFixtureProject,
    },
}

impl FixtureTarget {
    fn fixture_paths(&self) -> &[String] {
        match self {
            Self::Deployment { fixture_paths, .. } => fixture_paths,
            Self::TargetedEditable { compilation } => &compilation.fixture_paths,
        }
    }

    fn check(
        &self,
        evidence_bin: &Path,
        project: &Path,
        declared: registry_platform_config::DeclaredPosture,
    ) -> StepOutcome {
        let mut outcome = match self {
            Self::Deployment { runtime_path, .. } => run_evidence_step(
                evidence_bin,
                &["check", "--runtime-config"],
                Some(runtime_path),
                &["--format", "json", "--posture", declared.posture.as_str()],
            ),
            Self::TargetedEditable { compilation } => {
                let runtime = compilation.runtime_path.to_string_lossy();
                run_evidence_step(
                    evidence_bin,
                    &["bundle-check", "--bundle"],
                    Some(&compilation.bundle_path),
                    &[
                        "--runtime-config",
                        runtime.as_ref(),
                        "--json",
                        "--posture",
                        declared.posture.as_str(),
                    ],
                )
            }
        };
        if let Self::TargetedEditable { compilation } = self {
            let report = crate::authored::runtime_target_refusal(
                Report::new(std::mem::take(&mut outcome.diagnostics)),
                &compilation.runtime_path,
                &compilation.bundle_path,
                Some(&compilation.target_path),
            );
            let report = crate::authored::runtime_bundle_refusal(
                report,
                &compilation.bundle_path,
                project,
                &compilation.fixture_paths,
            );
            outcome.diagnostics = report.into_diagnostics();
        }
        outcome
    }

    fn evaluate(
        &self,
        evidence_bin: &Path,
        fixture: &str,
        case: Option<&str>,
        explain: bool,
        declared: registry_platform_config::DeclaredPosture,
    ) -> StepOutcome {
        // The structured trace is always requested, whether or not the caller
        // asked to see it: it is the only shape that still carries an
        // evaluated-case count when the fixture fails, and a passing or
        // failing run's stage-by-stage detail is dropped below rather than
        // left out of the request, so a failed fixture is never reported as
        // having evaluated nothing.
        let mut outcome = match self {
            Self::Deployment { runtime_path, .. } => {
                let mut args = vec!["--fixture", fixture];
                if let Some(case) = case {
                    args.extend(["--case", case]);
                }
                args.extend([
                    "--explain",
                    "--explain-format",
                    "json",
                    "--posture",
                    declared.posture.as_str(),
                ]);
                run_evidence_step(
                    evidence_bin,
                    &["evaluate", "--runtime-config"],
                    Some(runtime_path),
                    &args,
                )
            }
            Self::TargetedEditable { compilation } => {
                let mut args = vec!["--fixture", fixture];
                if let Some(case) = case {
                    args.extend(["--case", case]);
                }
                args.extend([
                    "--explain",
                    "--explain-format",
                    "json",
                    "--posture",
                    declared.posture.as_str(),
                ]);
                run_evidence_step(
                    evidence_bin,
                    &["bundle-evaluate", "--bundle"],
                    Some(&compilation.bundle_path),
                    &args,
                )
            }
        };
        outcome.cases = crate::junit::case_results(outcome.trace.as_ref());
        if !explain {
            outcome.trace = None;
        }
        outcome
    }
}

/// Resolve the bundle directory a project's `runtime.yaml` names. A relative
/// `package.root` is resolved against the runtime file's own directory, an
/// absolute one is used as-is, and `<project>/bundle` is the default only when
/// the key is absent. This is discovery, not validation: `evidence check` is
/// left to reject a runtime configuration that is otherwise malformed.
fn resolve_bundle_directory(runtime_path: &Path, project: &Path) -> Result<PathBuf> {
    let bytes = fs::read(runtime_path).with_context(|| {
        format!(
            "failed to read runtime configuration at {}",
            runtime_path.display()
        )
    })?;
    let document = crate::authored::runtime_document(&runtime_path.to_string_lossy(), &bytes)?;
    match document
        .get("package")
        .and_then(|package| package.get("root"))
    {
        Some(value) => {
            let value = value.as_str().ok_or_else(|| {
                anyhow!("package.root in {} is not a string", runtime_path.display())
            })?;
            let path = Path::new(value);
            if path.is_absolute() {
                Ok(path.to_path_buf())
            } else {
                let base = runtime_path.parent().unwrap_or(project);
                Ok(base.join(path))
            }
        }
        None => Ok(project.join("bundle")),
    }
}

/// Enumerate the bundle-relative fixture paths a project's requirements
/// reference. This is discovery, not validation: unknown fields anywhere in
/// the document are tolerated, and `evidence check` is left to reject a
/// bundle that is otherwise malformed.
fn discover_fixtures(bundle_config_path: &Path) -> Result<Vec<String>> {
    let bytes = fs::read(bundle_config_path).with_context(|| {
        format!(
            "failed to read bundle configuration at {}",
            bundle_config_path.display()
        )
    })?;
    let document =
        crate::authored::runtime_document(&bundle_config_path.to_string_lossy(), &bytes)?;
    let requirements = document
        .get("requirements")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            anyhow!(
                "bundle configuration at {} has no requirements list",
                bundle_config_path.display()
            )
        })?;

    let mut fixture_paths: Vec<String> = Vec::new();
    for requirement in requirements {
        let fixture_path = requirement
            .get("fixtures")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                anyhow!(
                    "a requirement in {} has no fixtures path",
                    bundle_config_path.display()
                )
            })?;
        if !fixture_paths
            .iter()
            .any(|existing| existing == fixture_path)
        {
            fixture_paths.push(fixture_path.to_owned());
        }
    }
    Ok(fixture_paths)
}

/// Run one `evidence <prefix...> <path> <args...>` invocation, such as
/// `evidence check --runtime-config <runtime_path>`.
///
/// Standard output and standard error are captured rather than inherited so
/// steps never interleave, and any failure to even spawn the process is
/// treated the same as a nonzero exit: the step failed.
fn run_evidence_step(
    evidence_bin: &Path,
    prefix: &[&str],
    path: Option<&Path>,
    args: &[&str],
) -> StepOutcome {
    let mut command = Command::new(evidence_bin);
    command.args(prefix).env_remove("REGISTRY_EVIDENCE_RUNTIME");
    if let Some(path) = path {
        command.arg(path);
    }
    command.args(args);
    if prefix.first() == Some(&"bundle-evaluate") {
        if let Some(parent) = path.and_then(Path::parent) {
            let authority = parent.join("compiled-authority.yaml");
            if authority.is_file() {
                command.arg("--authority-document").arg(authority);
            }
        }
    }
    match command.output() {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let trace = structured_trace(&stdout);
            let diagnostics = serde_json::from_str::<JsonValue>(&stdout)
                .ok()
                .and_then(|mut value| value.as_object_mut()?.remove("diagnostics"))
                .map(serde_json::from_value)
                .transpose();
            let (diagnostics, stderr) = match diagnostics {
                Ok(diagnostics) => (diagnostics.unwrap_or_default(), None),
                Err(_) => (
                    Vec::new(),
                    Some("Evidence check returned malformed diagnostics".to_owned()),
                ),
            };
            StepOutcome {
                passed: stderr.is_none(),
                diagnostics,
                evaluated_cases: structured_evaluated_cases(trace.as_ref())
                    .or_else(|| evaluated_cases(&stdout)),
                stderr,
                trace,
                failing_case: None,
                cases: Vec::new(),
            }
        }
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let trace = structured_trace(&stdout);
            StepOutcome {
                passed: false,
                diagnostics: crate::authored::runtime_refusal(stdout.as_bytes())
                    .map_or_else(Vec::new, Report::into_diagnostics),
                evaluated_cases: structured_evaluated_cases(trace.as_ref())
                    .or_else(|| evaluated_cases(&stdout)),
                trace,
                failing_case: stderr.lines().find_map(parse_failing_case),
                stderr: Some(stderr),
                cases: Vec::new(),
            }
        }
        Err(error) => StepOutcome {
            passed: false,
            diagnostics: Vec::new(),
            stderr: Some(format!("failed to run {}: {error}", evidence_bin.display())),
            evaluated_cases: None,
            trace: None,
            failing_case: None,
            cases: Vec::new(),
        },
    }
}

/// Parse one structured failing-case line as `evidence` prints it on stderr.
///
/// The grammar is the runtime's promise, not this driver's choice:
/// `case <id>: <cause>` with the expected-versus-observed classes in
/// parentheses, where `absent` stands for a side that reached no value. The
/// driver makes no semantic decision, so a line that does not match is left
/// alone: the captured stderr beside it still says everything the binary said.
fn parse_failing_case(line: &str) -> Option<FailingCase> {
    let rest = line.strip_prefix("case ")?;
    let (id, rest) = rest.split_once(": ")?;
    if id.is_empty() || id.len() > 128 || id.contains(char::is_control) {
        return None;
    }
    let Some((cause, comparison)) = rest.rsplit_once(" (expected ") else {
        return Some(FailingCase {
            id: id.to_owned(),
            cause: rest.to_owned(),
            expected_class: None,
            observed_class: None,
        });
    };
    let comparison = comparison.strip_suffix(')')?;
    let (expected, observed) = comparison.split_once(", observed ")?;
    Some(FailingCase {
        id: id.to_owned(),
        cause: cause.to_owned(),
        expected_class: comparison_class(expected)?,
        observed_class: comparison_class(observed)?,
    })
}

/// One side of a structured comparison: `class <name>` or `absent`.
///
/// The inner `None` is the declared absence; the outer `None` is a side the
/// grammar does not recognize, which refuses the whole line rather than
/// half-reading it.
fn comparison_class(side: &str) -> Option<Option<String>> {
    if side == "absent" {
        return Some(None);
    }
    side.strip_prefix("class ")
        .filter(|name| !name.is_empty() && name.len() <= 32)
        .filter(|name| !name.chars().any(char::is_whitespace))
        .map(|name| Some(name.to_owned()))
}

fn structured_evaluated_cases(trace: Option<&JsonValue>) -> Option<usize> {
    trace
        .and_then(|trace| trace.get("evaluatedCases"))
        .and_then(JsonValue::as_u64)
        .and_then(|count| usize::try_from(count).ok())
}

fn structured_trace(stdout: &str) -> Option<JsonValue> {
    serde_json::from_str(stdout.trim())
        .ok()
        .filter(|value: &JsonValue| {
            value.get("passed").is_some_and(JsonValue::is_boolean)
                && value.get("cases").is_some_and(JsonValue::is_array)
        })
}

/// Read the case count out of `Evidence fixture passed (N evaluated cases)`.
///
/// This driver makes no semantic decision, so the count is `evidence`'s own
/// figure or nothing at all. An unrecognized line leaves it absent rather than
/// guessed, which keeps a total that is short honest instead of wrong.
fn evaluated_cases(stdout: &str) -> Option<usize> {
    stdout.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Evidence fixture passed (")?
            .strip_suffix(" evaluated cases)")?
            .parse()
            .ok()
    })
}

/// Print one line per step and a summary line.
///
/// With a JUnit report this goes to stderr, keeping stdout reserved for the
/// XML document; in human mode it is the entire report and goes to stdout.
/// Under `--format json` nothing is printed here: the JSON report carries the
/// same steps.
fn print_diagnostics(report: &RunReport, check_diagnostics: &Report, to_stderr: bool) {
    let mut lines = Vec::new();
    lines.push(step_line("check", report.check.passed));
    if !report.check.passed {
        if check_diagnostics.diagnostics().is_empty() {
            lines.extend(indented(report.check.stderr.as_deref()));
        } else {
            lines.extend(indented(Some(&check_diagnostics.render_human())));
        }
    }
    for fixture in &report.fixtures {
        let mut line = step_line(&fixture.path, fixture.passed);
        if let Some(cases) = fixture.evaluated_cases {
            line.push_str(&format!(" ({cases} cases)"));
        }
        lines.push(line);
        // The trace comes before the diagnostic, the order `evidence` itself
        // prints them in: how far the run got, then what stopped it.
        if let Some(trace) = &fixture.trace {
            // The trace was parsed out of `evidence` standard output, so it is
            // already a valid document; rendering it back cannot fail. An empty
            // default here would read as "no trace", which is a different fact.
            let rendered = serde_json::to_string_pretty(trace)
                .expect("a trace parsed from JSON renders back to JSON");
            lines.extend(indented(Some(&rendered)));
        }
        if !fixture.passed {
            lines.extend(indented(fixture.stderr.as_deref()));
        }
    }
    let passed_count =
        usize::from(report.check.passed) + report.fixtures.iter().filter(|f| f.passed).count();
    let failed_count =
        usize::from(!report.check.passed) + report.fixtures.iter().filter(|f| !f.passed).count();
    // The step counts stay, because they are what the exit code is made of.
    // The case total is beside them because it is the number a reader is
    // actually looking for: how much of the deployment this run exercised.
    lines.push(format!(
        "{passed_count} passed, {failed_count} failed ({} cases evaluated)",
        report.evaluated_cases
    ));
    lines.push(format!("Proof: {}", report.proof_boundary));
    // Said only where it is the reason for the verdict: beside a failing step
    // it would read as a second problem rather than the same one.
    if failed_count == 0 && report.evaluated_cases == 0 {
        lines.push(
            "no case was evaluated, so this run proves nothing: every fixture the project references must declare at least one case"
                .to_owned(),
        );
    }

    for line in lines {
        if to_stderr {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
}

fn step_line(name: &str, passed: bool) -> String {
    let status = if passed { "PASS" } else { "FAIL" };
    format!("{status}: {name}")
}

fn indented(stderr: Option<&str>) -> Vec<String> {
    let text = stderr.unwrap_or_default();
    if text.trim().is_empty() {
        return vec!["    (no output captured)".to_owned()];
    }
    text.lines().map(|line| format!("    {line}")).collect()
}

#[cfg(test)]
mod tests {
    use super::parse_failing_case;

    fn parsed(line: &str) -> Option<(String, String, Option<String>, Option<String>)> {
        parse_failing_case(line).map(|failure| {
            (
                failure.id,
                failure.cause,
                failure.expected_class,
                failure.observed_class,
            )
        })
    }

    #[test]
    fn the_grammar_the_runtime_prints_parses_into_its_fields() {
        assert_eq!(
            parsed(
                "case positive: reference scalar value did not match \
                    (expected class string, observed class integer)"
            )
            .as_ref()
            .map(|(id, cause, expected, observed)| {
                (
                    id.as_str(),
                    cause.as_str(),
                    expected.as_deref(),
                    observed.as_deref(),
                )
            }),
            Some((
                "positive",
                "reference scalar value did not match",
                Some("string"),
                Some("integer")
            ))
        );
        assert_eq!(
            parsed(
                "case gone: reference concept value did not match \
                    (expected class string, observed absent)"
            )
            .as_ref()
            .map(|(_, _, expected, observed)| (expected.as_deref(), observed.as_deref())),
            Some((Some("string"), None))
        );
        assert_eq!(
            parsed("case plain: fixture kernel failure did not match its public problem")
                .as_ref()
                .map(|(_, _, expected, observed)| (expected.is_none(), observed.is_none())),
            Some((true, true))
        );
    }

    #[test]
    fn anything_else_on_stderr_stays_unparsed() {
        for line in [
            "evidence: reference scalar value did not match",
            "case positive",
            "case : empty identifier",
            "case ok: cause (expected something, observed else)",
            "case ok: cause (expected class , observed class integer)",
            "a case line that merely mentions the word case",
        ] {
            assert!(
                parse_failing_case(line).is_none(),
                "{line:?} was parsed as a structured failing case"
            );
        }
    }
}

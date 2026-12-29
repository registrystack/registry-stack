// SPDX-License-Identifier: Apache-2.0

//! Project loading and the offline init, check, test, and explain reports.
//!
//! Init dates a new starter from today's UTC date. The other offline commands
//! read the policy, records, and fixtures through the shared reader and pure
//! core without reading the clock. A refused project is the reader's own
//! report, every diagnostic at its position.

use registry_platform_config::DeclaredPosture;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{NaiveDate, Utc};
use registry_booking::config::{
    check_runtime, package_limits, startup_report, RuntimeConfig, RuntimeConfigError,
    PACKAGE_COMMAND,
};
use registry_booking_core::{
    BookingFacts, BookingFixture, BookingPolicy, BookingRecords, CaseStatus, FindingArea,
    FixtureExpectation, ReplayError, AUTHORED_POLICY_FILE, BOOKING_FIXTURE_KIND,
    BOOKING_RECORDS_FILE, PREDECESSOR_POLICY_FILE,
};
use registry_platform_config::package::{plan_package, write_package};
use registry_platform_config::starter::{StarterProduct, AGENT_RULES_FILE};
use registry_platform_config::{sha256_uri, UNAVAILABLE_CODE};
use registry_platform_yaml::{Decoded, Diagnostic, Report, Source};
use serde_json::{json, Value};

use crate::templates;

/// The directory an authored project keeps its replay fixtures in.
const FIXTURES_DIRECTORY: &str = "fixtures";

/// The code `test` refuses a project with when it has no fixture to replay.
const NO_FIXTURES_CODE: &str = "booking.fixture.none";

const STARTER: StarterProduct = StarterProduct {
    tool: "bookingctl",
    name: "Registry Booking",
    manifest: "booking.yaml",
    page: "configure/booking.md",
    check: "bookingctl check .",
    entry: "booking: {path: DIRECTORY}",
};

pub(super) fn init(project: &Path, template: &str) -> Result<Value> {
    init_on(project, template, Utc::now().date_naive())
}

fn init_on(project: &Path, template: &str, today: NaiveDate) -> Result<Value> {
    let Some(files) = templates::template_files(template) else {
        anyhow::bail!(
            "unknown template {template:?}; available templates: standalone-exact-time, standalone-arrival-window, resource-reservations"
        );
    };
    match fs::symlink_metadata(project) {
        Ok(_) => anyhow::bail!(
            "destination already exists; init never overwrites a project{}",
            STARTER
                .join_existing_service(project)
                .map_or_else(String::new, |note| format!("; {note}"))
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("checking the project destination"),
    }
    let parent = project
        .parent()
        .context("project destination has no parent")?;
    fs::create_dir_all(parent).context("creating project parent")?;
    let staging = tempfile::Builder::new()
        .prefix(".booking-init-")
        .tempdir_in(parent)
        .context("creating project staging directory")?;
    fs::create_dir(staging.path().join(FIXTURES_DIRECTORY))?;
    let mut created = Vec::new();
    for (relative, contents) in &files {
        let contents = templates::date_file(template, relative, contents, today)?;
        fs::write(staging.path().join(relative), contents.as_bytes())?;
        created.push((*relative).to_owned());
    }
    fs::write(staging.path().join(AGENT_RULES_FILE), STARTER.agent_rules())?;
    created.push(AGENT_RULES_FILE.to_owned());
    let staging_path = staging.keep();
    fs::rename(&staging_path, project).context("publishing booking project without replacement")?;
    let directory = project.display();
    let mut next = vec![
        "Run bookingctl check PROJECT, then bookingctl test PROJECT.".to_owned(),
        format!("Copy {directory}/runtime.example.yaml to {directory}/runtime.yaml, set its absolute paths, run bookingctl check {directory} --runtime-config {directory}/runtime.yaml, run bookingctl plan --runtime-config {directory}/runtime.yaml then bookingctl apply --runtime-config {directory}/runtime.yaml, apply records.yaml, then run booking serve with it."),
    ];
    next.extend(
        STARTER
            .join_parent_service(project)
            .map(|note| format!("{note}.")),
    );
    Ok(json!({
        "ok": true,
        "command": "init",
        "template": template,
        "project": project,
        "created": created,
        "next": next,
    }))
}

/// What reading a project found: each document that decoded, and one report
/// carrying every diagnostic of every file read.
struct ProjectReading {
    policy: Option<Decoded<BookingPolicy>>,
    facts: Option<BookingFacts>,
    fixtures: Vec<(PathBuf, BookingFixture)>,
    report: Report,
}

/// An old package can still be served, but an author must convert the
/// project explicitly. Never pick a file silently when both are present.
fn authored_policy_path(project: &Path) -> Result<PathBuf> {
    let previous = project.join(PREDECESSOR_POLICY_FILE);
    if previous.try_exists()? {
        let mut diagnostic = Diagnostic::error(
            "booking.project.retired-file",
            "",
            "The project still contains scheduling.yaml.",
            "Keep only booking.yaml with kind: BookingProject and apiVersion: id.registrystack.org/formats/booking/project/v1alpha1. Preserve project.id.",
        );
        diagnostic.artifact = Some(registry_booking_core::BOOKING_POLICY_KIND.to_owned());
        diagnostic.source = Some(Source {
            file: previous.display().to_string(),
            line: None,
            column: None,
        });
        return Err(Report::new(vec![diagnostic]).into());
    }
    Ok(project.join(AUTHORED_POLICY_FILE))
}

/// Read `booking.yaml`, `records.yaml`, and, with `fixtures` set, every
/// fixture under `fixtures/`. A file the reader refuses is reported and the
/// others are still read, so one run names every problem; a file that cannot
/// be read at all is an error. The records and the fixtures are checked
/// against the policy only once the policy passes its own checks, so a
/// broken policy never shows up a second time as findings against them.
fn read_project(
    project: &Path,
    fixtures: bool,
    declared: DeclaredPosture,
) -> Result<ProjectReading> {
    let mut report = Report::new(Vec::new());
    let mut files = 0;

    let policy_path = authored_policy_path(project)?;
    files += 1;
    let policy = match BookingPolicy::read(
        &policy_path.display().to_string(),
        &read_input(&policy_path)?,
    ) {
        Ok(decoded) => Some(decoded),
        Err(refusal) => {
            report.extend(refusal);
            None
        }
    };
    let checked = policy.as_ref().filter(|_| !report.has_errors());
    let mut policy_diagnostics = Vec::new();

    let records_path = project.join(BOOKING_RECORDS_FILE);
    files += 1;
    let facts = match BookingRecords::decode(
        &records_path.display().to_string(),
        &read_input(&records_path)?,
    ) {
        Ok(decoded) => {
            let mut diagnostics = BookingRecords::integrity_diagnostics(&decoded);
            if let Some(policy) = checked {
                let (records, project_findings): (Vec<_>, Vec<_>) = decoded
                    .value
                    .facts()
                    .check(&policy.value)
                    .into_iter()
                    .partition(|finding| finding.area == FindingArea::Records);
                diagnostics.extend(
                    records
                        .iter()
                        .map(|finding| finding.to_diagnostic(&decoded.document)),
                );
                // An offering's reference to a window the records do not
                // carry is a finding against the project file.
                for finding in project_findings {
                    policy_diagnostics.push(finding.to_diagnostic(&policy.document));
                }
            }
            report.extend(decoded.document.report_with(diagnostics));
            Some(decoded.value.into_facts())
        }
        Err(refusal) => {
            report.extend(refusal);
            None
        }
    };
    if let Some(policy) = checked {
        let mut policy_report = policy.document.report_with(policy_diagnostics);
        policy_report.extend(report);
        report = policy_report;
    }

    let mut readings = Vec::new();
    if fixtures {
        for path in fixture_paths(project)? {
            files += 1;
            let relative = path.strip_prefix(project).unwrap_or(&path).to_owned();
            match BookingFixture::decode(&path.display().to_string(), &read_input(&path)?) {
                Ok(decoded) => {
                    let mut diagnostics = BookingFixture::integrity_diagnostics(&decoded);
                    if let Some(policy) = checked {
                        diagnostics.extend(
                            decoded
                                .value
                                .findings(&policy.value)
                                .iter()
                                .map(|finding| finding.to_diagnostic(&decoded.document)),
                        );
                    }
                    report.extend(decoded.document.report_with(diagnostics));
                    readings.push((relative, decoded.value));
                }
                Err(refusal) => report.extend(refusal),
            }
        }
    }
    if fixtures {
        files += read_runtime_example(
            project,
            checked.map(|policy| &policy.value),
            &mut report,
            declared,
        )?;
    }
    report.set_files_checked(files);
    Ok(ProjectReading {
        policy,
        facts,
        fixtures: readings,
        report,
    })
}

/// The runtime configuration example every template ships.
const RUNTIME_EXAMPLE_FILE: &str = "runtime.example.yaml";

/// Check the project's `runtime.example.yaml` as the runtime reads a runtime
/// file, without the environment: an expression is checked by syntax only, so
/// the placeholder paths and deferred secrets an example carries pass. Returns
/// the number of files read, which is 0 for a project that has no example.
fn read_runtime_example(
    project: &Path,
    policy: Option<&BookingPolicy>,
    report: &mut Report,
    declared: DeclaredPosture,
) -> Result<usize> {
    let example = project.join(RUNTIME_EXAMPLE_FILE);
    // The loader refuses a path through a symbolic link, and a project may
    // sit under one.
    let resolved = match fs::canonicalize(&example) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error).with_context(|| format!("reading {}", example.display())),
    };
    let resolved_name = resolved.display().to_string();
    let given = example.display().to_string();
    let runtime = check_runtime(&resolved, policy, false, declared);
    report.extend(Report::new(
        runtime
            .diagnostics
            .into_iter()
            .map(|mut diagnostic| {
                if let Some(source) = &mut diagnostic.source {
                    if source.file == resolved_name {
                        source.file.clone_from(&given);
                    }
                }
                diagnostic
            })
            .collect(),
    ));
    Ok(1)
}

/// Every fixture file under `project/fixtures`, in name order. A project
/// without the directory has no fixtures.
fn fixture_paths(project: &Path) -> Result<Vec<PathBuf>> {
    let directory = project.join(FIXTURES_DIRECTORY);
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    };
    // An entry the directory cannot hand over is a filesystem failure, not a
    // fixture that does not exist: swallowing it here would report a partial
    // replay as a complete, passing one.
    let mut paths = entries
        .map(|entry| {
            entry
                .map(|entry| entry.path())
                .with_context(|| format!("reading an entry of {}", directory.display()))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|path| {
            matches!(
                path.extension().and_then(|value| value.to_str()),
                Some("yaml" | "yml")
            )
        })
        .collect::<Vec<_>>();
    paths.sort();
    Ok(paths)
}

/// The bytes of one project file. The shared reader decides what they may
/// hold, so a file that cannot be read at all is the only failure here.
pub(crate) fn read_input(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("reading {}", path.display()))
}

/// A project whose every file read and checked clean.
struct CheckedProject {
    policy: BookingPolicy,
    facts: BookingFacts,
    fixtures: Vec<(PathBuf, BookingFixture)>,
    report: Report,
}

/// Read and check every file of `project`. A refusal is the report naming
/// every error, or, under `deny_warnings`, every warning too.
fn checked_project(
    project: &Path,
    fixtures: bool,
    deny_warnings: bool,
    declared: DeclaredPosture,
) -> Result<CheckedProject> {
    let ProjectReading {
        policy,
        facts,
        fixtures,
        report,
    } = read_project(project, fixtures, declared)?;
    match (policy, facts) {
        (Some(policy), Some(facts)) if !refuses(&report, deny_warnings) => Ok(CheckedProject {
            policy: policy.value,
            facts,
            fixtures,
            report,
        }),
        _ => Err(report.into()),
    }
}

/// Whether `report` refuses what it describes: any error does, and with
/// `deny_warnings` any warning does too.
fn refuses(report: &Report, deny_warnings: bool) -> bool {
    report.has_errors()
        || (deny_warnings && registry_platform_config::has_denied_warnings(report.diagnostics()))
}

pub(super) fn check(
    project: &Path,
    deny_warnings: bool,
    declared: DeclaredPosture,
) -> Result<Value> {
    let checked = checked_project(project, true, deny_warnings, declared)?;
    Ok(json!({
        "ok": true,
        "command": "check",
        "project": project,
        "filesChecked": checked.report.files_checked(),
        "diagnostics": checked.report.to_json_value(),
        "effective": effective(&checked.policy, &checked.facts),
        "networkAccess": false,
        "databaseAccess": false,
    }))
}

pub(super) fn check_with_acceptances(
    project: &Path,
    deny_warnings: bool,
    declared: DeclaredPosture,
) -> Result<Value> {
    finish_check_with_acceptances(project, deny_warnings, check(project, false, declared))
}

fn finish_check_with_acceptances(
    project: &Path,
    deny_warnings: bool,
    checked: Result<Value>,
) -> Result<Value> {
    let (mut report, mut checked) = match checked {
        Ok(checked) => {
            let mut report = Report::new(serde_json::from_value(checked["diagnostics"].clone())?);
            if let Some(files) = checked["filesChecked"]
                .as_u64()
                .and_then(|files| usize::try_from(files).ok())
            {
                report.set_files_checked(files);
            }
            (report, Some(checked))
        }
        Err(error) => match crate::configuration_report(&error) {
            Some(report) => (report.clone(), None),
            None => return Err(error),
        },
    };
    registry_platform_config::apply_check_acceptances(project, &mut report);
    if refuses(&report, deny_warnings) {
        return Err(report.into());
    }
    let mut checked = checked
        .take()
        .expect("an error-free project has a check report");
    checked["diagnostics"] = report.to_json_value();
    if let Some(files) = report.files_checked() {
        checked["filesChecked"] = json!(files);
    }
    Ok(checked)
}

pub(super) fn test(project: &Path, declared: DeclaredPosture) -> Result<Value> {
    let checked = checked_project(project, true, false, declared)?;
    if checked.fixtures.is_empty() {
        let mut diagnostic = Diagnostic::error(
            NO_FIXTURES_CODE,
            "",
            "test replays the fixtures under fixtures/, and the project has none",
            "Add a BookingFixture YAML file under fixtures/, then rerun bookingctl test PROJECT.",
        );
        diagnostic.artifact = Some(BOOKING_FIXTURE_KIND.to_owned());
        diagnostic.source = Some(Source {
            file: project.join(FIXTURES_DIRECTORY).display().to_string(),
            line: None,
            column: None,
        });
        let mut report = checked.report;
        report.push(diagnostic);
        return Err(report.into());
    }
    let reports = checked
        .fixtures
        .iter()
        .map(|(file, fixture)| run_fixture(file, &checked.policy, fixture))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "ok": true,
        "command": "test",
        "project": project,
        "filesChecked": checked.report.files_checked(),
        "diagnostics": checked.report.to_json_value(),
        "fixtures": reports,
        "proofBoundary": "offline-synthetic",
        "productionClosure": false,
        "networkAccess": false,
        "databaseAccess": false,
    }))
}

pub(super) fn explain(project: &Path) -> Result<Value> {
    let CheckedProject { policy, facts, .. } = checked_project(
        project,
        false,
        false,
        registry_booking::config::DEFAULT_POSTURE,
    )?;
    let offerings = policy
        .offerings
        .iter()
        .map(|offering| {
            let mut report = json!({
                "id": offering.id,
                "service": offering.service,
                "mode": offering.mode,
                "location": offering.location,
            });
            if let Some(exact) = &offering.exact_time {
                report["exactTime"] = serde_json::to_value(exact)?;
            }
            if let Some(arrival) = &offering.arrival {
                report["arrival"] = serde_json::to_value(arrival)?;
            }
            Ok(report)
        })
        .collect::<Result<Vec<_>>>()?;
    // Preserve the authored `windows` list order from `records.yaml`, because
    // `records apply` reserves physical resources for new and revised windows
    // in that order.
    let windows = facts
        .windows
        .into_iter()
        .map(|window| {
            let mut units_policy = serde_json::to_value(&window.units_policy)?;
            units_policy["subquotas"] = json!(policy
                .channels
                .iter()
                .filter_map(|channel| window
                    .subquotas
                    .iter()
                    .find(|quota| quota.channel == *channel))
                .map(|subquota| json!({
                    "channel": subquota.channel.as_str(),
                    "units": subquota.units,
                }))
                .collect::<Vec<_>>());
            Ok(json!({
                "id": window.id,
                "revision": window.revision,
                "start": window.start,
                "end": window.end,
                "units": window.units,
                "unitsPolicy": units_policy,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "ok": true,
        "command": "explain",
        "project": {
            "id": policy.project.id,
            "version": policy.project.version,
        },
        "policyDigest": policy.policy_digest(),
        "offerings": offerings,
        "windows": windows,
        "holdPolicy": {
            "ttlMinutes": policy.hold_policy.ttl_minutes,
            "maximumPerCaller": policy.hold_policy.maximum_per_caller,
            "because": policy.hold_policy.because,
        },
        "networkAccess": false,
        "databaseAccess": false,
    }))
}

/// The project and the exact inputs a package of it carries.
struct PackageContents {
    project: PathBuf,
    inputs: BTreeMap<String, Vec<u8>>,
}

/// Canonicalize the project, check the authored policy, and assemble the one
/// file a package carries. Performs no writes, so both `package` and
/// `package_dry_run` share it. A policy that does not pass its checks is
/// refused with the reader's report, each diagnostic naming the file as the
/// project path was given.
fn compute_package(project: &Path) -> Result<PackageContents> {
    let given = authored_policy_path(project)?;
    let project = fs::canonicalize(project).context("resolving the Booking authoring project")?;
    let bytes = read_input(&project.join(AUTHORED_POLICY_FILE))?;
    BookingPolicy::read(&given.display().to_string(), &bytes)?;
    let inputs = BTreeMap::from([(AUTHORED_POLICY_FILE.to_owned(), bytes)]);
    Ok(PackageContents { project, inputs })
}

fn package_files(inputs: &BTreeMap<String, Vec<u8>>) -> Vec<Value> {
    inputs
        .iter()
        .map(|(path, bytes)| {
            json!({
                "path": path,
                "sha256": sha256_uri(bytes),
                "bytes": bytes.len(),
            })
        })
        .collect()
}

/// Write the checked policy into `output`, a new directory, as the package
/// the runtime verifies at startup. The package is written once: an existing
/// output is refused, so each candidate lands in its own directory.
pub(super) fn package(project: &Path, output: &Path, revision: Option<&str>) -> Result<Value> {
    let PackageContents { project, inputs } = compute_package(project)?;
    let written = write_package(
        output,
        &inputs,
        revision,
        &package_limits(),
        PACKAGE_COMMAND,
    )?;
    Ok(json!({
        "ok": true,
        "command": "package",
        "project": project,
        "output": output,
        "dryRun": false,
        "packageDigest": written.digest(),
        "revision": written.revision(),
        "files": package_files(&inputs),
        "runtimeConfigurationIncluded": false,
        "secretsIncluded": false,
        "networkAccess": false,
        "databaseAccess": false,
    }))
}

/// Report the exact `packageDigest` and `files` a package of this project
/// would carry, without writing anything.
pub(super) fn package_dry_run(project: &Path, revision: Option<&str>) -> Result<Value> {
    let PackageContents { project, inputs } = compute_package(project)?;
    let digest = plan_package(
        &project,
        &inputs,
        revision,
        &package_limits(),
        PACKAGE_COMMAND,
    )?;
    Ok(json!({
        "ok": true,
        "command": "package",
        "project": project,
        "dryRun": true,
        "packageDigest": digest,
        "revision": revision,
        "files": package_files(&inputs),
        "runtimeConfigurationIncluded": false,
        "secretsIncluded": false,
        "networkAccess": false,
        "databaseAccess": false,
    }))
}

fn run_fixture(relative: &Path, policy: &BookingPolicy, fixture: &BookingFixture) -> Result<Value> {
    // A calendar gap or fold the check did not reach is reported the way any
    // other fixture failure is reported, instead of refusing the whole
    // command over one fixture.
    let outcomes = match fixture.replay(policy) {
        Err(ReplayError::Calendar(error)) => {
            return Ok(json!({
                "name": fixture.name,
                "status": "failed",
                "file": relative,
                "cases": [],
                "calendarRefusal": error.to_string(),
            }));
        }
        other => other.with_context(|| format!("replaying fixture {}", relative.display()))?,
    };
    let cases = outcomes
        .iter()
        .zip(fixture.cases.iter())
        .map(|(outcome, case)| {
            // A failing case names what the fixture expected beside what
            // replay actually produced, so a mismatched problem code is
            // legible from the report alone, never only from opening the
            // fixture file.
            let detail = match (outcome.status, &outcome.detail) {
                (CaseStatus::Fail, Some(actual)) => Some(format!(
                    "expected {}, actual {actual}",
                    expected_summary(&case.expect)
                )),
                (_, detail) => detail.clone(),
            };
            json!({
                "name": outcome.name,
                "status": outcome.status.as_str(),
                "detail": detail,
            })
        })
        .collect::<Vec<_>>();
    let status = if outcomes
        .iter()
        .all(|outcome| outcome.status == CaseStatus::Pass)
    {
        "passed"
    } else {
        "failed"
    };
    Ok(json!({
        "name": fixture.name,
        "status": status,
        "file": relative,
        "cases": cases,
    }))
}

/// Render a fixture case's expectation the same way replay renders what
/// actually happened, so the two read side by side.
fn expected_summary(expect: &FixtureExpectation) -> String {
    match expect {
        FixtureExpectation::Admitted { units, resource } => format!(
            "admitted onto {} for {units} unit(s)",
            resource.as_deref().unwrap_or("the window")
        ),
        FixtureExpectation::Refused { code } => format!("refused {}", code.code()),
    }
}

/// The effective policy a check saw: identity, digest, collection sizes and
/// identifiers, and the hold policy.
fn effective(policy: &BookingPolicy, facts: &BookingFacts) -> Value {
    fn summary<'a>(ids: impl Iterator<Item = &'a str>) -> Value {
        let all: Vec<&str> = ids.collect();
        json!({"count": all.len(), "ids": all})
    }
    json!({
        "projectId": policy.project.id,
        "projectVersion": policy.project.version,
        "policyDigest": policy.policy_digest(),
        "services": summary(policy.services.iter().map(|service| service.id.as_str())),
        "offerings": summary(policy.offerings.iter().map(|offering| offering.id.as_str())),
        "openings": summary(policy.openings.iter().map(|opening| opening.id.as_str())),
        "windows": summary(facts.windows.iter().map(|window| window.id.as_str())),
        "holdPolicy": {
            "ttlMinutes": policy.hold_policy.ttl_minutes,
            "maximumPerCaller": policy.hold_policy.maximum_per_caller,
        },
    })
}

/// A refused runtime file, with every diagnostic its check reported, and
/// for `check --runtime-config` those of the project beside them.
#[derive(Debug)]
pub(crate) struct RuntimeConfigRefusal {
    pub report: Report,
    /// The runtime file could not be read at all.
    pub unavailable: bool,
    /// The explicit production settings a runtime file that loaded states,
    /// listed beside its refusal. A file that did not load reports none.
    pub explicit_settings: Option<Vec<registry_cli_report::ExplicitSettingLine>>,
}

impl std::fmt::Display for RuntimeConfigRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "the Booking runtime configuration was refused")
    }
}

impl std::error::Error for RuntimeConfigRefusal {}

/// Add to `checked`, the project check's outcome, the check of the runtime
/// file at `runtime_config` as `booking serve` reads it: offline, with no
/// package, database, network, or secret material, and against the
/// project's policy when that passes its checks. Diagnostics name the file
/// as it was given, and `deny_warnings` refuses on a warning here as it does
/// in the project.
pub(super) fn check_runtime_config(
    project: &Path,
    runtime_config: &Path,
    environment: bool,
    deny_warnings: bool,
    checked: Result<Value>,
    declared: DeclaredPosture,
) -> Result<Value> {
    let policy_path = project.join(AUTHORED_POLICY_FILE);
    let policy = fs::read(&policy_path)
        .ok()
        .and_then(|bytes| BookingPolicy::read(&policy_path.display().to_string(), &bytes).ok())
        .map(|decoded| decoded.value);
    let given = runtime_config.display().to_string();
    let absolute = absolute_lexical(runtime_config)
        .context("resolving the --runtime-config path against the working directory")?;
    let runtime = check_runtime(&absolute, policy.as_ref(), environment, declared);
    let absolute = absolute.display().to_string();
    let named = |mut diagnostic: Diagnostic| {
        if let Some(source) = &mut diagnostic.source {
            if source.file == absolute {
                source.file.clone_from(&given);
            }
        }
        for related in &mut diagnostic.related {
            if related.file == absolute {
                related.file.clone_from(&given);
            }
        }
        diagnostic
    };
    // The settings the operator stated on purpose are facts for a reviewer,
    // not findings, so they never change the verdict. An empty list says none
    // were stated.
    let explicit_settings = runtime.explicit_settings.as_ref().map(|settings| {
        settings
            .iter()
            .map(|found| registry_cli_report::ExplicitSettingLine::from_found(found, Some(&given)))
            .collect::<Vec<_>>()
    });
    let mut runtime_report = Report::new(runtime.diagnostics.into_iter().map(named).collect());
    runtime_report.set_files_checked(1);
    let (mut combined, mut checked) = match checked {
        Ok(checked) => {
            let mut project = Report::new(
                serde_json::from_value(checked["diagnostics"].clone())
                    .context("reading the project check's diagnostics")?,
            );
            if let Some(files) = checked["filesChecked"]
                .as_u64()
                .and_then(|files| usize::try_from(files).ok())
            {
                project.set_files_checked(files);
            }
            (project, Some(checked))
        }
        Err(error) => match crate::configuration_report(&error) {
            Some(project) => {
                let mut project = project.clone();
                if project.files_checked().is_none() {
                    project.set_files_checked(1);
                }
                (project, None)
            }
            None => return Err(error),
        },
    };
    let reported = combined.diagnostics().to_vec();
    combined.extend(unreported(runtime_report, &reported));
    registry_platform_config::apply_check_acceptances(project, &mut combined);
    if refuses(&combined, deny_warnings) {
        return Err(RuntimeConfigRefusal {
            report: combined,
            unavailable: runtime.unavailable,
            explicit_settings,
        }
        .into());
    }
    let mut checked = checked
        .take()
        .expect("an error-free project has a check report");
    checked["runtimeConfig"] = json!(given);
    if let Some(settings) = explicit_settings {
        checked["explicitProductionSettings"] = json!(settings);
    }
    checked["diagnostics"] = combined.to_json_value();
    if let Some(files) = combined.files_checked() {
        checked["filesChecked"] = json!(files);
    }
    Ok(checked)
}

/// `report` without the diagnostics the project check already reported, so a
/// runtime file that is the project's own example is not reported twice. The
/// file count is kept.
fn unreported(report: Report, reported: &[Diagnostic]) -> Report {
    let files = report.files_checked();
    let mut kept = Report::new(
        report
            .into_diagnostics()
            .into_iter()
            .filter(|diagnostic| !reported.contains(diagnostic))
            .collect(),
    );
    if let Some(files) = files {
        kept.set_files_checked(files);
    }
    kept
}

/// Read the runtime file at `path` as `booking serve` does. A refusal of
/// the file itself carries every rule it breaks, each at its position,
/// exactly as the runtime prints them at startup.
pub(crate) fn load_runtime_config(path: &Path, declared: DeclaredPosture) -> Result<RuntimeConfig> {
    RuntimeConfig::load(path, declared).map_err(|error| runtime_refusal(path, error, declared))
}

/// `error`, a refusal of the runtime file at `path` or of the policy it
/// binds, as the report the runtime prints at startup. The runtime file
/// that cannot be read at all keeps its message.
pub(crate) fn runtime_refusal(
    path: &Path,
    error: RuntimeConfigError,
    declared: DeclaredPosture,
) -> anyhow::Error {
    let unavailable = matches!(
        &error,
        RuntimeConfigError::Load(load)
            if load.diagnostics().iter().any(|diagnostic| diagnostic.code == UNAVAILABLE_CODE)
    );
    match startup_report(path, &error, declared) {
        Some(report) => RuntimeConfigRefusal {
            report,
            unavailable,
            explicit_settings: None,
        }
        .into(),
        None => anyhow::Error::new(error).context("loading the Booking runtime configuration"),
    }
}

/// `path` made absolute against the working directory, with `.` and `..`
/// resolved by name, as the runtime loader requires.
fn absolute_lexical(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut normal = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    Ok(normal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_booking::config::RuntimeConfig;
    use registry_booking_core::location_open_intervals;

    #[test]
    fn fresh_starters_publish_supply_after_the_original_example_dates() {
        let root = tempfile::tempdir().unwrap();
        let posture = registry_booking::config::DEFAULT_POSTURE;
        for day in ["2027-01-01", "2028-02-29", "2037-11-02"] {
            let today = day.parse::<chrono::NaiveDate>().unwrap();
            let now = today.and_hms_opt(0, 0, 0).unwrap().and_utc();
            for (template, expected_cases) in [
                ("standalone-exact-time", 8),
                ("standalone-arrival-window", 6),
                ("resource-reservations", 11),
            ] {
                let project = root.path().join(day).join(template);
                init_on(&project, template, today).unwrap();
                let context = format!("{day} {template}");
                let checked = check(&project, false, posture).unwrap();
                assert_eq!(checked["diagnostics"], json!([]), "{context}");
                let replay = test(&project, posture).unwrap();
                let mut case_count = 0;
                for fixture in replay["fixtures"].as_array().unwrap() {
                    assert_eq!(fixture["status"], "passed", "{context}: {fixture}");
                    for case in fixture["cases"].as_array().unwrap() {
                        assert_eq!(case["status"], "pass", "{context}: {case}");
                        case_count += 1;
                    }
                }
                assert_eq!(case_count, expected_cases, "{context}");

                let authored = read_project(&project, true, posture).unwrap();
                let policy = authored.policy.unwrap().value;
                let facts = authored.facts.unwrap();
                for offering in &policy.offerings {
                    let location = facts.location(&offering.location).unwrap();
                    let intervals =
                        location_open_intervals(&policy, &location.id, &location.timezone, &[])
                            .unwrap();
                    assert!(
                        intervals.iter().any(|open| open.end > now),
                        "{context}: {}",
                        offering.id
                    );
                    if let Some(arrival) = &offering.arrival {
                        let window = offering.served_windows(&facts.windows).next().unwrap();
                        assert!(window.start > now + chrono::TimeDelta::days(1), "{context}");
                        assert!(
                            window.start
                                < now + chrono::TimeDelta::days(i64::from(arrival.horizon_days)),
                            "{context}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn init_reproduces_the_committed_examples_on_their_reference_date() {
        let root = tempfile::tempdir().unwrap();
        for template in [
            "standalone-exact-time",
            "standalone-arrival-window",
            "resource-reservations",
        ] {
            let project = root.path().join(template);
            init_on(&project, template, templates::EXAMPLE_DATE).unwrap();
            for (relative, bytes) in templates::template_files(template).unwrap() {
                assert_eq!(
                    fs::read(project.join(relative)).unwrap(),
                    bytes.as_bytes(),
                    "{template}/{relative}"
                );
            }
        }
    }

    #[test]
    fn init_does_not_publish_a_starter_for_a_fold_missing_from_the_timezone_data() {
        let root = tempfile::tempdir().unwrap();
        let before_fold = "2026-10-31".parse().unwrap();
        // In 2006 the fold had already happened in October. This also tests
        // the refusal without depending on where the installed data ends.
        let before_regular_sunday = "2006-10-31".parse().unwrap();
        for template in ["standalone-exact-time", "resource-reservations"] {
            let supported = root.path().join("supported").join(template);
            init_on(&supported, template, before_fold).unwrap();

            let refused = root.path().join("refused").join(template);
            let error = init_on(&refused, template, before_regular_sunday).unwrap_err();
            assert!(error
                .to_string()
                .contains("America/New_York fold on 2006-11-05"));
            assert!(!refused.exists());
        }

        let arrival = root.path().join("standalone-arrival-window");
        init_on(&arrival, "standalone-arrival-window", before_regular_sunday).unwrap();
        assert!(arrival.is_dir());
    }

    /// A tempdir holding one freshly initialized template project, plus the
    /// paths the tempdir keeps alive.
    fn initialized(template: &str) -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        init_on(&project, template, templates::EXAMPLE_DATE).unwrap();
        (root, project)
    }

    /// Replace the first `from` in the project file at `relative`.
    fn edit(project: &Path, relative: &str, from: &str, to: &str) {
        let path = project.join(relative);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(from), "{relative} carries {from}");
        fs::write(&path, text.replacen(from, to, 1)).unwrap();
    }

    /// The report a refused command carries, as `file:line pointer code`
    /// with the file relative to `project`.
    fn refusals(project: &Path, error: &anyhow::Error) -> Vec<String> {
        let report = crate::configuration_report(error)
            .unwrap_or_else(|| panic!("a positioned refusal, not {error:#}"));
        report
            .diagnostics()
            .iter()
            .map(|diagnostic| {
                let place = diagnostic
                    .source
                    .as_ref()
                    .map_or_else(String::new, |source| {
                        let file = Path::new(&source.file).strip_prefix(project).map_or_else(
                            |_| source.file.clone(),
                            |file| file.display().to_string(),
                        );
                        match source.line {
                            Some(line) => format!("{file}:{line}"),
                            None => file,
                        }
                    });
                format!("{place} {} {}", diagnostic.path, diagnostic.code)
            })
            .collect()
    }

    #[test]
    fn init_writes_every_template_file_without_overwriting() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let report = init(&project, "standalone-arrival-window").unwrap();
        assert_eq!(report["command"], "init");
        assert_eq!(report["template"], "standalone-arrival-window");
        assert_eq!(
            report["created"],
            json!([
                "booking.yaml",
                "runtime.example.yaml",
                "records.yaml",
                "fixtures/household-morning.yaml",
                "fixtures/household-afternoon.yaml",
                "service.yaml",
                "dev.yaml",
                "dev-journeys.yaml",
                "AGENTS.md"
            ])
        );
        // The printed sequence names the runtime file by a path that is
        // valid from the working directory, beside the example it is copied
        // from.
        let runtime = project.join("runtime.yaml").display().to_string();
        let next = report["next"][1].as_str().unwrap();
        for command in [
            format!(
                "Copy {}/runtime.example.yaml to {runtime}",
                project.display()
            ),
            format!("--runtime-config {runtime}"),
        ] {
            assert!(next.contains(&command), "{command:?} not in {next:?}");
        }
        assert!(!next.contains("--runtime-config runtime.yaml"), "{next:?}");
        assert!(project.join(AUTHORED_POLICY_FILE).is_file());
        assert!(project.join("runtime.example.yaml").is_file());
        assert!(project.join("records.yaml").is_file());
        assert!(project.join("fixtures/household-morning.yaml").is_file());
        assert!(project.join("fixtures/household-afternoon.yaml").is_file());
        let error = init(&project, "standalone-arrival-window").unwrap_err();
        assert!(error.to_string().contains("never overwrites"));
        let error = init(&root.path().join("other"), "no-such-template").unwrap_err();
        assert!(error.to_string().contains("standalone-arrival-window"));
    }

    /// The example's placeholder roots, replaced with real absolute paths so
    /// the emitted document can be loaded and checked as it stands.
    const EXAMPLE_PACKAGE_ROOT: &str = "/srv/registry-booking/package";
    const EXAMPLE_STATE_ROOT: &str = "/var/lib/registry-booking";

    #[test]
    fn init_writes_a_runtime_example_beside_the_authored_project() {
        let mut examples = Vec::new();
        for template in ["standalone-exact-time", "standalone-arrival-window"] {
            let root = tempfile::tempdir().unwrap();
            let project = root.path().join("project");
            let report = init(&project, template).unwrap();
            assert!(
                report["created"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry == "runtime.example.yaml"),
                "{template}: {report}"
            );
            let text = fs::read_to_string(project.join("runtime.example.yaml")).unwrap();
            // Nothing in the document names the directory it was written
            // beside, so the committed example can never drift from what an
            // adopter initializes.
            assert!(!text.contains(root.path().to_str().unwrap()));
            examples.push(text);
        }
        // One document serves both templates.
        assert_eq!(examples[0], examples[1]);

        let root = tempfile::tempdir().unwrap();
        // The loader refuses a path through a symbolic link, and the system
        // temporary directory is one on some hosts.
        let base = root.path().canonicalize().unwrap();
        let project = base.join("project");
        init(&project, "standalone-exact-time").unwrap();
        let output = base.join("package");
        package(&project, &output, None).unwrap();
        let text = fs::read_to_string(project.join("runtime.example.yaml"))
            .unwrap()
            .replace(
                EXAMPLE_PACKAGE_ROOT,
                output.to_str().expect("utf-8 package path"),
            )
            .replace(EXAMPLE_STATE_ROOT, base.to_str().expect("utf-8 root path"));
        let runtime = base.join("runtime.yaml");
        fs::write(&runtime, &text).unwrap();
        let config = RuntimeConfig::load(&runtime, registry_booking::config::DEFAULT_POSTURE)
            .expect("the emitted example loads");
        assert_eq!(
            config.policy_path(),
            output.join(AUTHORED_POLICY_FILE),
            "the example selects the package it names"
        );
        assert_eq!(config.retention.receipt_retention_days, 7);
        assert!(config.destinations.reminders.is_none());
    }

    #[test]
    fn check_reads_every_project_file_and_reports_the_effective_policy() {
        let (_root, project) = initialized("standalone-exact-time");
        let report = check(&project, false, registry_booking::config::DEFAULT_POSTURE).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["command"], "check");
        assert_eq!(report["diagnostics"], json!([]));
        // The policy, the records, both fixtures, and the runtime example.
        assert_eq!(report["filesChecked"], 5);
        assert_eq!(report["networkAccess"], false);
        assert_eq!(report["databaseAccess"], false);
        let effective = &report["effective"];
        assert_eq!(effective["projectId"], "registry-updates");
        assert_eq!(effective["projectVersion"], "1");
        assert!(effective["policyDigest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"));
        assert_eq!(
            effective["services"],
            json!({"count": 1, "ids": ["registry-update"]})
        );
        assert_eq!(effective["offerings"]["count"], 2);
        assert_eq!(effective["openings"]["count"], 2);
        assert_eq!(effective["windows"], json!({"count": 0, "ids": []}));
        assert_eq!(effective["holdPolicy"]["ttlMinutes"], 5);
        assert_eq!(effective["holdPolicy"]["maximumPerCaller"], 3);
    }

    #[test]
    fn the_starter_rename_changes_the_manifest_pin_and_preserves_the_policy_digest() {
        let (_root, project) = initialized("standalone-exact-time");
        let current = fs::read_to_string(project.join(AUTHORED_POLICY_FILE)).unwrap();
        let previous = current
            .replacen("schemas/booking/project/", "schemas/scheduling/project/", 1)
            .replacen("formats/booking/project/", "formats/scheduling/project/", 1)
            .replacen("kind: BookingProject", "kind: SchedulingProject", 1);
        let retained =
            BookingPolicy::read_predecessor_package(PREDECESSOR_POLICY_FILE, previous.as_bytes())
                .unwrap();
        let policy = BookingPolicy::read(AUTHORED_POLICY_FILE, current.as_bytes())
            .unwrap()
            .value;
        assert_eq!(policy.policy_digest(), retained.policy_digest());
        let old_files =
            BTreeMap::from([(PREDECESSOR_POLICY_FILE.to_owned(), previous.into_bytes())]);
        let old_pin = plan_package(
            &project,
            &old_files,
            None,
            &package_limits(),
            PACKAGE_COMMAND,
        )
        .unwrap();
        assert_eq!(
            old_pin,
            "sha256:34defb399cf2fbe97cfb901eb53414be1bace31a835f898bbbf9a7e7b7e52d6e"
        );
        let candidate = package_dry_run(&project, None).unwrap();
        assert_eq!(
            candidate["packageDigest"],
            "sha256:dd10452c0307c269f6e5ec6c4529c302e44a1098158d3d72f7bd3b8982f2658a"
        );
        assert_eq!(candidate["files"].as_array().unwrap().len(), 1);
        assert_eq!(candidate["files"][0]["path"], AUTHORED_POLICY_FILE);
    }

    #[test]
    fn check_refuses_records_id_collisions_at_the_authored_members() {
        let (_root, project) = initialized("standalone-exact-time");
        edit(
            &project,
            BOOKING_RECORDS_FILE,
            "new-york-hall:",
            "bangkok_counter:",
        );
        edit(&project, BOOKING_RECORDS_FILE, "station-2:", "station_1:");

        let error = check(&project, false, registry_booking::config::DEFAULT_POSTURE)
            .expect_err("records collisions refuse project check");
        let report = crate::configuration_report(&error).expect("structured records diagnostics");
        for (code, path, related) in [
            (
                "booking.records.location-id-collision",
                "/locations/bangkok_counter",
                "/locations/bangkok-counter",
            ),
            (
                "booking.records.pool-member-id-collision",
                "/pools/update-stations/members/station_1",
                "/pools/update-stations/members/station-1",
            ),
        ] {
            let diagnostic = report
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.code == code)
                .unwrap_or_else(|| panic!("missing {code}: {report:#?}"));
            assert_eq!(diagnostic.path, path);
            assert_eq!(diagnostic.related[0].path, related);
            assert!(diagnostic
                .source
                .as_ref()
                .is_some_and(|source| source.file.ends_with(BOOKING_RECORDS_FILE)));
            assert!(diagnostic.related[0].file.ends_with(BOOKING_RECORDS_FILE));
        }
        assert!(report.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "booking.records.unknown-location"
                && diagnostic.path == "/exceptions/hall-prep/location"
        }));
    }

    #[test]
    fn check_refuses_fixture_id_collisions_at_the_authored_values() {
        let (_root, project) = initialized("standalone-exact-time");
        let fixture = "fixtures/counter-stations.yaml";
        edit(&project, fixture, "station-2:", "station_1:");
        edit(
            &project,
            fixture,
            "name: same-key-retry-is-refused",
            "name: first_caller_takes_a_station",
        );

        let error = check(&project, false, registry_booking::config::DEFAULT_POSTURE)
            .expect_err("fixture collisions refuse project check");
        let report = crate::configuration_report(&error).expect("structured fixture diagnostics");
        for (code, path, related, line, column, related_line, related_column) in [
            (
                "booking.fixture.case-name-collision",
                "/cases/1/name",
                "/cases/0/name",
                31,
                11,
                18,
                11,
            ),
            (
                "booking.fixture.pool-member-id-collision",
                "/facts/pools/update-stations/members/station_1",
                "/facts/pools/update-stations/members/station-1",
                15,
                9,
                13,
                9,
            ),
        ] {
            let diagnostic = report
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.code == code)
                .unwrap_or_else(|| panic!("missing {code}: {report:#?}"));
            assert_eq!(diagnostic.path, path);
            assert_eq!(diagnostic.related[0].path, related);
            let source = diagnostic.source.as_ref().expect("primary source position");
            assert!(source.file.ends_with(fixture));
            assert_eq!((source.line, source.column), (Some(line), Some(column)));
            assert!(diagnostic.related[0].file.ends_with(fixture));
            assert_eq!(
                (diagnostic.related[0].line, diagnostic.related[0].column),
                (Some(related_line), Some(related_column))
            );
        }
    }

    /// Every file is read and every refusal is reported at its position in
    /// one run; a policy that fails its own checks is never checked again
    /// through the records or the fixtures that rely on it.
    #[test]
    fn check_reports_every_refusal_in_every_file_at_its_position() {
        let (_root, project) = initialized("standalone-arrival-window");
        edit(
            &project,
            AUTHORED_POLICY_FILE,
            "because: The hall opens on Saturday mornings.",
            "because: \"  \"",
        );
        edit(
            &project,
            BOOKING_RECORDS_FILE,
            "locations:",
            "stray: true\nlocations:",
        );
        edit(
            &project,
            "fixtures/household-morning.yaml",
            "now: 2026-10-09T20:00:00Z",
            "now: 2026-10-09T20:00:00Z\nstray: true",
        );
        let error = check(&project, false, registry_booking::config::DEFAULT_POSTURE).unwrap_err();
        assert_eq!(
            refusals(&project, &error),
            [
                "booking.yaml:46 /openings/hall-hours/because booking.project.invalid-because",
                "records.yaml:4 /stray config.unknown-key",
                "fixtures/household-morning.yaml:6 /stray config.unknown-key",
            ]
        );
        let report = crate::configuration_report(&error).unwrap();
        assert_eq!(report.files_checked(), Some(5));
    }

    /// The runtime example ships in the project, so a check reads it as the
    /// runtime reads a runtime file, and a pristine one passes with its
    /// placeholder paths and deferred secrets.
    #[test]
    fn check_refuses_a_runtime_example_the_runtime_would_refuse() {
        let (_root, project) = initialized("standalone-exact-time");
        assert_eq!(
            check(&project, false, registry_booking::config::DEFAULT_POSTURE).unwrap()
                ["filesChecked"],
            5
        );
        edit(
            &project,
            "runtime.example.yaml",
            "retention:\n",
            "retention:\n  stray: 1\n",
        );
        let error = check(&project, false, registry_booking::config::DEFAULT_POSTURE).unwrap_err();
        let refused = refusals(&project, &error);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with("runtime.example.yaml:")
                && refused[0].ends_with(" /retention/stray config.unknown-key"),
            "{refused:?}"
        );
        let report = crate::configuration_report(&error).unwrap();
        assert_eq!(report.files_checked(), Some(5));
    }

    #[test]
    fn deny_warnings_refuses_a_report_with_a_warning_only_when_asked() {
        let mut report = Report::new(Vec::new());
        assert!(!refuses(&report, true));
        report.push(Diagnostic::warning(
            "config.deprecated-api-version",
            "/apiVersion",
            "the apiVersion is deprecated",
            "Write the current apiVersion.",
        ));
        assert!(!refuses(&report, false));
        assert!(refuses(&report, true));
        report.push(Diagnostic::error(
            "config.unknown-key",
            "/stray",
            "the key is not part of the format",
            "Remove the key.",
        ));
        assert!(refuses(&report, false));
    }

    #[test]
    fn check_reports_duplicate_display_text_and_deny_warnings_refuses_it() {
        let (_root, project) = initialized("standalone-exact-time");
        edit(
            &project,
            AUTHORED_POLICY_FILE,
            "  registry-update:\n    label: Registry record update\n",
            "  registry-update:\n    label: Registry record update\n  registry-copy:\n    label: registry record update\n",
        );
        let report =
            check_with_acceptances(&project, false, registry_booking::config::DEFAULT_POSTURE)
                .expect("warnings do not normally refuse check");
        let warning = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["code"] == "booking.project.duplicate-service-label")
            .unwrap_or_else(|| panic!("the product check reports the duplicate label: {report}"));
        assert_eq!(warning["path"], "/services/registry-update/label");
        let files_without_acceptances = report["filesChecked"].as_u64().unwrap();

        let error =
            check_with_acceptances(&project, true, registry_booking::config::DEFAULT_POSTURE)
                .expect_err("--deny-warnings refuses the warning");
        let report = crate::configuration_report(&error).expect("a structured warning report");
        assert_eq!(report.error_count(), 0);
        assert_eq!(report.warning_count(), 1);
        assert_eq!(
            report.diagnostics()[0].code,
            "booking.project.duplicate-service-label"
        );

        let scope = warning["scope"]
            .as_object()
            .expect("a stable warning scope");
        fs::write(
            project.join("check-acceptances.yaml"),
            format!(
                "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: booking.project.duplicate-service-label\n    scope:\n      file: {}\n      path: {}\n    reason: These two pilot services intentionally use the same public label.\n",
                scope["file"].as_str().unwrap(),
                scope["path"].as_str().unwrap(),
            ),
        )
        .unwrap();
        let accepted =
            check_with_acceptances(&project, true, registry_booking::config::DEFAULT_POSTURE)
                .expect("an accepted warning does not make --deny-warnings fail");
        assert_eq!(
            accepted["filesChecked"],
            files_without_acceptances + 1,
            "the present acceptance file is counted once"
        );
        let warning = accepted["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["code"] == "booking.project.duplicate-service-label")
            .unwrap();
        assert_eq!(
            warning["acceptedReason"],
            "These two pilot services intentionally use the same public label."
        );

        edit(
            &project,
            BOOKING_RECORDS_FILE,
            "kind: BookingRecords\n",
            "kind: BookingRecords\nstray: true\n",
        );
        let error =
            check_with_acceptances(&project, true, registry_booking::config::DEFAULT_POSTURE)
                .expect_err("an unrelated records error still refuses the project");
        let report = crate::configuration_report(&error).unwrap();
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 0);
        assert_eq!(report.accepted_warning_count(), 1);
        let accepted = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "booking.project.duplicate-service-label")
            .unwrap();
        assert_eq!(
            accepted.accepted_reason.as_deref(),
            Some("These two pilot services intentionally use the same public label.")
        );
    }

    #[test]
    fn project_warning_flood_and_later_record_findings_share_the_policy_budget() {
        let (_root, project) = initialized("standalone-arrival-window");
        let original = "  household-day:\n    label: Household registration day\n";
        let mut services = original.to_owned();
        for index in 0..120 {
            services.push_str(&format!(
                "  service-{index}:\n    label: Household registration day\n"
            ));
        }
        edit(&project, AUTHORED_POLICY_FILE, original, &services);
        edit(
            &project,
            AUTHORED_POLICY_FILE,
            "window: household-morning-window",
            "window: missing-window",
        );
        let report = read_project(&project, false, registry_booking::config::DEFAULT_POSTURE)
            .unwrap()
            .report;
        assert_eq!(report.files_checked(), Some(2));
        let (policy_findings, record_findings): (Vec<_>, Vec<_>) =
            report.diagnostics().iter().partition(|diagnostic| {
                diagnostic
                    .source
                    .as_ref()
                    .is_some_and(|source| source.file.ends_with(AUTHORED_POLICY_FILE))
            });
        assert_eq!(policy_findings.len(), 101);
        assert_eq!(policy_findings[0].path, "/services/service-0/label");
        assert!(report.has_errors());
        let marker = policy_findings.last().unwrap();
        assert_eq!(marker.code, "config.too-many-problems");
        assert_eq!(marker.severity, registry_platform_yaml::Severity::Error);
        assert_eq!(
            marker.message,
            "21 more problems in this file are not shown"
        );
        assert_eq!(record_findings.len(), 1);
        assert_eq!(record_findings[0].code, "booking.records.wrong-mode-field");
        assert_eq!(record_findings[0].path, "/windows/0/offering");
        assert!(record_findings[0]
            .source
            .as_ref()
            .is_some_and(|source| source.file.ends_with(BOOKING_RECORDS_FILE)));
    }

    #[test]
    fn test_reports_per_fixture_and_per_case_outcomes_with_the_proof_boundary() {
        let (_root, project) = initialized("standalone-exact-time");
        let report = test(&project, registry_booking::config::DEFAULT_POSTURE).unwrap();
        assert_eq!(report["command"], "test");
        assert_eq!(report["diagnostics"], json!([]));
        assert_eq!(report["filesChecked"], 5);
        assert_eq!(report["proofBoundary"], "offline-synthetic");
        assert_eq!(report["productionClosure"], false);
        assert_eq!(report["networkAccess"], false);
        assert_eq!(report["databaseAccess"], false);
        let fixtures = report["fixtures"].as_array().unwrap();
        let names: Vec<&str> = fixtures
            .iter()
            .map(|fixture| fixture["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["counter-stations", "fold-day-rebooking"]);
        let counter = &fixtures[0];
        assert_eq!(counter["status"], "passed");
        assert_eq!(counter["file"], "fixtures/counter-stations.yaml");
        let cases = counter["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        assert!(cases.iter().all(|case| case["status"] == "pass"));
        // A refused case reports the public code it was refused with.
        let refused = cases
            .iter()
            .find(|case| case["name"] == "same-key-retry-is-refused")
            .unwrap();
        assert!(refused["detail"]
            .as_str()
            .unwrap()
            .contains("booking.duplicate-active"));
        // The fold fixture replays too, including its reschedule case.
        let fold = &fixtures[1];
        assert_eq!(fold["status"], "passed");
        let fold_cases = fold["cases"].as_array().unwrap();
        let rescheduled = fold_cases
            .iter()
            .find(|case| case["name"] == "reschedule-into-the-later-morning")
            .unwrap();
        assert_eq!(rescheduled["status"], "pass");
    }

    #[test]
    fn a_refused_policy_runs_no_fixture() {
        let (_root, project) = initialized("standalone-arrival-window");
        edit(
            &project,
            AUTHORED_POLICY_FILE,
            "because: The hall opens on Saturday mornings.",
            "because: \"  \"",
        );
        let error = test(&project, registry_booking::config::DEFAULT_POSTURE).unwrap_err();
        assert_eq!(
            refusals(&project, &error),
            ["booking.yaml:46 /openings/hall-hours/because booking.project.invalid-because"]
        );
    }

    #[test]
    fn a_daylight_saving_gap_check_cannot_see_is_a_fixture_failure_not_a_command_refusal() {
        // Openings carry no timezone; only a fixture's location record does.
        // `check` never resolves a calendar, so it cannot see that an
        // opening's local wall-clock hours fall inside a real spring-forward
        // gap. Move `standalone-arrival-window`'s Saturday opening onto the
        // Sunday of 2026-03-08, 02:00-03:00 America/New_York: a nonexistent
        // local time, per registry-platform-calendar's own pinned case.
        let (_root, project) = initialized("standalone-arrival-window");
        for (from, to) in [
            ("weekdays: [sat]", "weekdays: [sun]"),
            ("startTime: \"08:00\"", "startTime: \"02:00\""),
            ("endTime: \"12:00\"", "endTime: \"03:00\""),
            (
                "effectiveFrom: \"2026-10-01\"",
                "effectiveFrom: \"2026-03-08\"",
            ),
            (
                "effectiveUntil: \"2026-12-31\"",
                "effectiveUntil: \"2026-03-08\"",
            ),
        ] {
            edit(&project, AUTHORED_POLICY_FILE, from, to);
        }
        edit(
            &project,
            "fixtures/household-morning.yaml",
            "timezone: Asia/Bangkok",
            "timezone: America/New_York",
        );

        // check() has no calendar to resolve, so it reports clean.
        let checked = check(&project, false, registry_booking::config::DEFAULT_POSTURE).unwrap();
        assert_eq!(checked["diagnostics"], json!([]));

        // test() replays the calendar and must not let one fixture's
        // calendar refusal abort the whole command: it reports that
        // fixture as failed and names the calendar problem, the same way
        // any other fixture failure is reported.
        let tested = test(&project, registry_booking::config::DEFAULT_POSTURE).unwrap();
        let fixture = tested["fixtures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|fixture| fixture["name"] == "household-morning")
            .unwrap();
        assert_eq!(fixture["status"], "failed");
        assert_eq!(fixture["cases"], json!([]));
        let detail = fixture["calendarRefusal"].as_str().unwrap();
        assert!(detail.contains("does not exist"), "{detail}");
    }

    #[test]
    fn explain_publishes_offerings_windows_hold_policy_and_digest() {
        let (_root, project) = initialized("standalone-arrival-window");
        let report = explain(&project).unwrap();
        assert_eq!(report["command"], "explain");
        assert_eq!(
            report["project"],
            json!({"id": "household-days", "version": "3"})
        );
        assert!(report["policyDigest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"));
        let offerings = report["offerings"].as_array().unwrap();
        let offering_ids: Vec<&str> = offerings
            .iter()
            .map(|offering| offering["id"].as_str().unwrap())
            .collect();
        let mut sorted_ids = offering_ids.clone();
        sorted_ids.sort_unstable();
        assert_eq!(offering_ids, sorted_ids, "offerings are listed in id order");
        assert!(offering_ids.len() > 1, "the order is checked over several");
        let morning = offerings
            .iter()
            .find(|offering| offering["id"] == "household-morning")
            .unwrap();
        assert_eq!(morning["mode"], "arrival-window");
        assert_eq!(morning["location"], "civic-hall");
        assert_eq!(
            morning["arrival"],
            json!({"window": "household-morning-window", "leadTimeMinutes": 60, "horizonDays": 45})
        );
        let windows = report["windows"].as_array().unwrap();
        assert_eq!(windows[0]["id"], "household-morning-window");
        assert_eq!(windows[0]["revision"], 2);
        assert_eq!(windows[0]["start"], "2026-10-10T01:00:00Z");
        assert_eq!(windows[0]["end"], "2026-10-10T03:00:00Z");
        assert_eq!(windows[0]["units"], 3);
        assert_eq!(windows[0]["unitsPolicy"]["type"], "per-recipient");
        assert_eq!(
            windows[0]["unitsPolicy"]["subquotas"],
            json!([{"channel": "public", "units": 2}, {"channel": "assisted", "units": 1}])
        );
        assert_eq!(report["holdPolicy"]["ttlMinutes"], 10);
        assert_eq!(report["holdPolicy"]["maximumPerCaller"], 2);
        assert_eq!(report["networkAccess"], false);
        assert_eq!(report["databaseAccess"], false);

        // The exact-time template explains its fold-day offering's block.
        let (_root, project) = initialized("standalone-exact-time");
        let report = explain(&project).unwrap();
        let offerings = report["offerings"].as_array().unwrap();
        let fold = offerings
            .iter()
            .find(|offering| offering["id"] == "fold-day-update-30")
            .unwrap();
        assert_eq!(fold["exactTime"]["durationMinutes"], 30);
        assert_eq!(fold["exactTime"]["startIncrementMinutes"], 30);
        assert!(fold["arrival"].is_null());
    }

    #[test]
    fn explain_preserves_authored_window_order_when_starts_differ() {
        let (_root, project) = initialized("standalone-arrival-window");
        let records_path = project.join(BOOKING_RECORDS_FILE);
        let original = fs::read_to_string(&records_path).unwrap();
        let (header, rest) = original
            .split_once("  - id: household-morning-window\n")
            .unwrap();
        let (morning_body, afternoon_body) = rest
            .split_once("  - id: household-afternoon-window\n")
            .unwrap();
        let reordered = format!(
            "{header}  - id: household-afternoon-window\n{afternoon_body}\n  - id: household-morning-window\n{morning_body}"
        );
        fs::write(&records_path, reordered).unwrap();

        let report = explain(&project).unwrap();
        let window_ids: Vec<&str> = report["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|window| window["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            window_ids,
            ["household-afternoon-window", "household-morning-window"]
        );
    }

    #[test]
    fn explain_refuses_a_policy_that_fails_its_check() {
        let (_root, project) = initialized("standalone-arrival-window");
        edit(
            &project,
            AUTHORED_POLICY_FILE,
            "because: The hall opens on Saturday mornings.",
            "because: \"  \"",
        );
        let error = explain(&project).unwrap_err();
        assert_eq!(
            refusals(&project, &error),
            ["booking.yaml:46 /openings/hall-hours/because booking.project.invalid-because"]
        );
    }

    #[test]
    fn a_project_without_fixtures_cannot_test() {
        let (_root, project) = initialized("standalone-exact-time");
        let fixtures = project.join(FIXTURES_DIRECTORY);
        for entry in fs::read_dir(&fixtures).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        // An empty directory and a missing one are the same authoring gap.
        for _ in 0..2 {
            let error = test(&project, registry_booking::config::DEFAULT_POSTURE).unwrap_err();
            assert_eq!(
                refusals(&project, &error),
                ["fixtures  booking.fixture.none"]
            );
            // A check has nothing to replay, so it passes.
            assert_eq!(
                check(&project, false, registry_booking::config::DEFAULT_POSTURE).unwrap()
                    ["filesChecked"],
                3
            );
            fs::remove_dir(&fixtures).unwrap_or(());
        }
    }

    #[test]
    fn a_missing_policy_is_a_reading_failure_naming_the_file() {
        let root = tempfile::tempdir().unwrap();
        let error = check(
            &root.path().join("nowhere"),
            false,
            registry_booking::config::DEFAULT_POSTURE,
        )
        .unwrap_err();
        assert!(crate::configuration_report(&error).is_none());
        let message = format!("{error:#}");
        assert!(message.contains("nowhere"), "{message}");
        assert!(message.contains(AUTHORED_POLICY_FILE), "{message}");
        assert!(error
            .chain()
            .any(|cause| cause.downcast_ref::<std::io::Error>().is_some()));
    }

    /// A runtime file that is the project's own example is read by the
    /// project check too, and its diagnostics are reported once.
    #[test]
    fn check_runtime_config_reports_the_project_example_once() {
        // The loader refuses a path through a symbolic link, and the system
        // temporary directory is one on some hosts.
        let (_root, project) = initialized("standalone-exact-time");
        let project = project.canonicalize().unwrap();
        edit(
            &project,
            "runtime.example.yaml",
            "retention:\n",
            "retention:\n  stray: 1\n",
        );
        let example = project.join("runtime.example.yaml");
        let error = check_runtime_config(
            &project,
            &example,
            false,
            false,
            check(&project, false, registry_booking::config::DEFAULT_POSTURE),
            registry_booking::config::DEFAULT_POSTURE,
        )
        .unwrap_err();
        let refused = refusals(&project, &error);
        assert_eq!(refused.len(), 1, "{refused:?}");
    }

    #[test]
    fn check_runtime_config_names_the_runtime_file_as_given() {
        // The loader refuses a path through a symbolic link, and the system
        // temporary directory is one on some hosts.
        let tempdir = tempfile::tempdir().unwrap();
        let root = tempdir.path().canonicalize().unwrap();
        let project = root.join("project");
        init(&project, "standalone-exact-time").unwrap();
        let runtime = root.join("runtime.yaml");
        let example = fs::read_to_string(project.join("runtime.example.yaml")).unwrap();
        fs::write(&runtime, &example).unwrap();
        let checked = check_runtime_config(
            &project,
            &runtime,
            false,
            false,
            check(&project, false, registry_booking::config::DEFAULT_POSTURE),
            registry_booking::config::DEFAULT_POSTURE,
        )
        .unwrap();
        assert_eq!(checked["runtimeConfig"], runtime.display().to_string());
        assert_eq!(checked["filesChecked"], 6);

        fs::write(
            &runtime,
            example.replacen("retention:\n", "retention:\n  stray: 1\n", 1),
        )
        .unwrap();
        let error = check_runtime_config(
            &project,
            &runtime,
            false,
            false,
            check(&project, false, registry_booking::config::DEFAULT_POSTURE),
            registry_booking::config::DEFAULT_POSTURE,
        )
        .unwrap_err();
        let refused = refusals(&root, &error);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with("runtime.yaml:")
                && refused[0].ends_with(" /retention/stray config.unknown-key"),
            "{refused:?}"
        );
        // The refusal still counts the project files the check read.
        let report = crate::configuration_report(&error).unwrap();
        assert_eq!(report.files_checked(), Some(6));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Offline checks of the projects a service names, by their owning tools.
//!
//! Each owner decides whether its project is valid. This module only starts
//! the owner's check, says which project was refused, and compares facts that
//! two owners state about each other. Flow also checks the roles in the service file.

use crate::has_denied_warnings;
use crate::service_authoring::{
    check_reviews, owner_report, review_policies_elsewhere, ReviewToolFailure, ReviewToolOutput,
};
use crate::service_compiler::{role_key, shell_word, DevelopmentFlows, Product, SERVICE_FORMAT};
use crate::service_roles::{RoleDocument, OUTSIDE_SYSTEM};
use registry_platform_yaml::{
    escape_pointer_segment, Diagnostic, Document, LocalId, Report, Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;

mod flow_contracts;
use flow_contracts::{FlowContracts, Owner};
mod templates;

// Flow owns the role comparison. Keep the two author-facing findings and
// their actions. Other project diagnostics stay with their owning tools.
fn checked_project(
    inventory: &Document,
    product: &Product,
    run: &impl Fn(&str, &[&OsStr]) -> ToolResult,
) -> (Result<Value, ReviewToolFailure>, Vec<Diagnostic>) {
    // Projects declared directly in dev.yaml do not belong to a service.
    if product.product != "flow" || inventory.envelope().kind != SERVICE_FORMAT.kind {
        return (
            owner_report(run, product.product, &check_arguments(product)),
            vec![],
        );
    }
    let args = [
        "check".as_ref(),
        "--service".as_ref(),
        OsStr::new(inventory.file()),
        product.project.as_os_str(),
    ];
    let answer = crate::service_authoring::owner_answer(run, "flow", &args);
    let Ok(report) = answer else {
        return (answer, vec![]);
    };
    if report["ok"] == true {
        return (Ok(report), vec![]);
    }
    let roles = report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| {
            item["severity"] == "error"
                && matches!(
                    item["code"].as_str(),
                    Some("flow.callers.role-unknown" | "flow.callers.role-kind")
                )
        })
        .map(|item| {
            inventory.diagnostic_at_value(
                Severity::Error,
                item["code"].as_str().expect("checked code"),
                product.source_pointer(),
                item["message"].as_str().expect("checked message"),
                item["suggestedAction"].as_str().expect("checked action"),
            )
        })
        .collect();
    (Err(ReviewToolFailure::Refused), roles)
}

/// Page roles from the checked plans of all the service's Flow projects.
/// None means no page callers. An empty set means open pages only.
pub fn flow_page_roles(
    service: &Document,
    run: &impl Fn(&str, &[&OsStr]) -> ToolResult,
) -> Result<Option<BTreeSet<LocalId>>, Report> {
    let mut pages = None;
    let mut errors = Vec::new();
    let projects = crate::service_compiler::flow_projects(service)?;
    // Report a malformed role at its declaration before the Flow tool
    // can refuse the whole project for an unreadable service file.
    if !projects.is_empty() && service.root().get("roles").is_some() {
        crate::service_roles::roles_from_document(service)?;
    }
    for product in projects {
        let (check, roles) = checked_project(service, &product, run);
        match check {
            Ok(report) => {
                if read_pages(&report, &mut pages).is_err() {
                    errors.push(project_finding(
                        service,
                        &product,
                        ReviewToolFailure::Failed,
                    ));
                }
            }
            Err(_) if !roles.is_empty() => errors.extend(roles),
            Err(failure) => {
                let mut finding = project_finding(service, &product, failure);
                // No permission can be generated without the checked plan.
                finding.severity = Severity::Error;
                errors.push(finding);
            }
        }
    }
    if errors.is_empty() {
        Ok(pages)
    } else {
        Err(service.report_with(errors))
    }
}

fn read_pages(report: &Value, pages: &mut Option<BTreeSet<LocalId>>) -> Result<(), ()> {
    let processes = report["plan"]["processes"].as_object().ok_or(())?;
    for process in processes.values() {
        let definition = process["definition"].as_object().ok_or(())?;
        let Some(callers) = definition.get("callers").filter(|value| !value.is_null()) else {
            continue;
        };
        let Some(page) = callers
            .as_object()
            .ok_or(())?
            .get("page")
            .filter(|value| !value.is_null())
        else {
            continue;
        };
        let page = page.as_object().ok_or(())?;
        let names = pages.get_or_insert_with(BTreeSet::new);
        if let Some(roles) = page.get("roles") {
            let roles = roles.as_array().ok_or(())?;
            if roles.is_empty() {
                return Err(());
            }
            for role in roles {
                names.insert(
                    LocalId::new(role.as_str().ok_or(())?).map_err(|_invalid_page_role| ())?,
                );
            }
        }
    }
    Ok(())
}

/// How many owning tools run at once.
const CONCURRENT_TOOLS: usize = 4;

const PROJECT_REFUSED: &str = "rstack.service.project-refused";
const PROJECT_WARNINGS: &str = "rstack.service.project-warnings";
const PROJECT_NOT_CHECKED: &str = "rstack.service.project-not-checked";
pub(crate) const PROJECT_CHECK_FAILED: &str = "rstack.service.project-check-failed";
pub(crate) const PROJECT_CHECK_INTERRUPTED: &str = "rstack.service.project-check-interrupted";
const FLOW_TEST_FAILED: &str = "rstack.service.flow-test-failed";
const PROFILES_NOT_COMPARED: &str = "rstack.service.profiles-not-compared";

type ToolResult = Result<ReviewToolOutput, ReviewToolFailure>;

/// The authoring tool that owns a product's projects.
struct Tool {
    binary: &'static str,
    variable: &'static str,
}

fn tool(product: &str) -> Tool {
    let (binary, variable) = match product {
        "adapter" => ("adapterctl", "RSTACK_ADAPTERCTL_BIN"),
        "booking" => ("bookingctl", "RSTACK_BOOKINGCTL_BIN"),
        "breg" => ("bregctl", "RSTACK_BREGCTL_BIN"),
        "casework" => ("caseworkctl", "RSTACK_CASEWORKCTL_BIN"),
        "discovery" => ("discoveryctl", "RSTACK_DISCOVERYCTL_BIN"),
        "document-generation" => (
            "registry-document-generation",
            "RSTACK_DOCUMENT_GENERATION_BIN",
        ),
        "documents" => ("documentsctl", "RSTACK_DOCUMENTSCTL_BIN"),
        "evidence" => ("evidencectl", "RSTACK_EVIDENCECTL_BIN"),
        "flow" => ("flow", "RSTACK_FLOW_BIN"),
        "notifications" => ("notificationsctl", "RSTACK_NOTIFICATIONSCTL_BIN"),
        other => unreachable!("the service compiler accepts no {other} project"),
    };
    Tool { binary, variable }
}

/// The reports of owning tools, so that one command never runs the same
/// inspection twice.
pub struct OwnerReports<F> {
    run: F,
    finished: Mutex<BTreeMap<(String, Vec<OsString>), ToolResult>>,
}

impl<F: Fn(&str, &[&OsStr]) -> ToolResult> OwnerReports<F> {
    pub fn new(run: F) -> Self {
        Self {
            run,
            finished: Mutex::default(),
        }
    }

    pub fn report(&self, product: &str, args: &[&OsStr]) -> ToolResult {
        let key = (
            product.to_owned(),
            args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>(),
        );
        if let Some(report) = self.finished().get(&key) {
            return report.clone();
        }
        // The tool runs without the lock, so other projects are not held up.
        let report = (self.run)(product, args);
        self.finished().insert(key, report.clone());
        report
    }

    fn finished(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, Vec<OsString>), ToolResult>> {
        self.finished
            .lock()
            .expect("no thread panics while it holds the reports")
    }
}

/// What the owning tools say about the projects of one service.
#[derive(Default)]
pub struct ProjectChecks {
    /// Errors refuse the service. A project that was not checked or not
    /// compared is a warning, and so is one that its own tool warns about.
    pub findings: Report,
    /// Products and projects whose access profiles the project check does not
    /// state, under the names the roles use. Their identity facts settle the
    /// roles before deployment.
    pub profiles_not_stated: BTreeSet<String>,
}

/// Whether the caller inspected the review connections of the service itself,
/// as planning does. Their contracts are then not generated a second time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewInspection {
    Needed,
    Done,
}

/// Run the offline check of every project the service names, then compare the
/// access profiles of its roles, its review connections, the contracts of its
/// Flow projects and the values they send to templates with what the owning
/// projects declare.
pub fn check_projects(
    service: &Document,
    products: &[Product],
    reviews: ReviewInspection,
    run: &(impl Fn(&str, &[&OsStr]) -> ToolResult + Sync),
) -> Result<ProjectChecks, Report> {
    let roles = service
        .root()
        .get("roles")
        .map(|_| RoleDocument::from_document(service.clone()))
        .transpose()?;
    let (checks, role_findings): (Vec<_>, Vec<_>) =
        concurrently(products, |product| checked_project(service, product, run))
            .into_iter()
            .unzip();
    if checks
        .iter()
        .any(|check| matches!(check, Err(ReviewToolFailure::Interrupted)))
    {
        return Err(interrupted());
    }
    let mut contracts = Vec::new();
    for (product, check) in products.iter().zip(&checks) {
        if let (true, Ok(report)) = (product.product == "flow", check) {
            contracts.push((product, FlowContracts::read(report)));
        }
    }
    let referenced = |product: &Product| {
        roles.as_ref().is_some_and(|document| {
            document.roles.values().any(|role| {
                role.access_profiles
                    .contains_key(role_key(product, products))
            })
        })
    };
    let pinned = |product: &Product| {
        contracts.iter().any(|(_, contracts)| {
            contracts
                .as_ref()
                .is_ok_and(|contracts| contracts.pin(product.product))
        })
    };
    let jobs = products.iter().zip(&checks).collect::<Vec<_>>();
    let facts = concurrently(&jobs, |(product, check)| {
        let report = check.as_ref().ok()?;
        (referenced(product) || pinned(product))
            .then(|| ProjectFacts::read(run, product, report))
            .flatten()
    });

    if facts
        .iter()
        .any(|facts| matches!(facts, Some(Err(ReviewToolFailure::Interrupted))))
    {
        return Err(interrupted());
    }

    let mut findings = Vec::new();
    let mut projects = Vec::new();
    for (((product, check), facts), roles) in
        products.iter().zip(&checks).zip(facts).zip(role_findings)
    {
        let failure = match (check, facts) {
            (Err(failure), _) => Some(*failure),
            (_, Some(Err(failure))) => Some(failure),
            (_, Some(Ok(facts))) => {
                projects.push((product, facts));
                None
            }
            (Ok(_), None) => None,
        };
        if !roles.is_empty() {
            findings.extend(roles);
        } else if let Some(failure) = failure {
            findings.push(project_finding(service, product, failure));
        }
        if let Ok(report) = check {
            findings.extend(owner_warnings(service, product, report));
        }
    }
    let unread = |product: &str| {
        products.iter().any(|entry| {
            entry.product == product
                && !projects
                    .iter()
                    .any(|(project, _)| std::ptr::eq(*project, entry))
        })
    };

    // The names of these connections are unknown while a Flow project could
    // not be read, which is already reported.
    let all_flows_read = products
        .iter()
        .zip(&checks)
        .all(|(product, check)| product.product != "flow" || check.is_ok())
        && contracts.iter().all(|(_, contracts)| contracts.is_ok());
    let outside = |key: &str| {
        key == OUTSIDE_SYSTEM
            || !all_flows_read
            || contracts
                .iter()
                .filter_map(|(_, contracts)| contracts.as_ref().ok())
                .any(|contracts| contracts.outside.contains(key))
    };
    let mut profiles_not_stated = BTreeSet::new();
    if let Some(roles) = &roles {
        profiles_not_stated = compare_profiles(
            service,
            products,
            roles,
            &projects,
            &checks,
            outside,
            &mut findings,
        );
    }
    // An owner that refuses its project or is missing is already reported.
    if products
        .iter()
        .zip(&checks)
        .all(|(product, check)| check.is_ok() || !matches!(product.product, "breg" | "casework"))
    {
        let policies = review_policies_elsewhere(service, products, run)?;
        // The other findings name a project that could not be explained.
        let explained = policies.iter().all(Diagnostic::is_advisory);
        findings.extend(policies);
        if explained && reviews == ReviewInspection::Needed {
            findings.extend(check_reviews(service, products, run)?);
        }
    }
    templates::compare(service, products, &checks, &contracts, run, &mut findings)?;
    for (flow, contracts) in contracts {
        match contracts {
            Ok(contracts) => contracts.compare(service, flow, &projects, unread, &mut findings),
            Err(failure) => findings.push(project_finding(service, flow, failure)),
        }
    }
    Ok(ProjectChecks {
        findings: Report::new(findings),
        profiles_not_stated,
    })
}

/// Whether the owning tool accepts a Flow project that a run does not start.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowCheck {
    Passed,
    Refused,
    /// The tool is not installed, or gave no answer.
    NotChecked,
}

/// A Flow project beside a development run, as the run's report shows it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnstartedFlow {
    pub project: LocalId,
    pub check: FlowCheck,
    /// What happened and what to do about it, in one line.
    pub message: String,
}

/// Check the Flow projects beside a run that starts the other products. A
/// project that is refused or not checked does not hold up those products.
pub fn check_unstarted_flows(
    flows: &DevelopmentFlows,
    run: &(impl Fn(&str, &[&OsStr]) -> ToolResult + Sync),
) -> Vec<UnstartedFlow> {
    flow_checks(flows, run)
        .into_iter()
        .map(|(check, _)| check)
        .collect()
}

/// Flow can be checked separately while other projects run. A caller that
/// contradicts the service roles is an invalid binding for the entire run.
pub fn check_run_flows(
    flows: &DevelopmentFlows,
    run: &(impl Fn(&str, &[&OsStr]) -> ToolResult + Sync),
) -> Result<Vec<UnstartedFlow>, Report> {
    let mut roles = Vec::new();
    let checked = flow_checks(flows, run)
        .into_iter()
        .map(|(check, findings)| {
            roles.extend(findings);
            check
        })
        .collect();
    if roles.is_empty() {
        Ok(checked)
    } else {
        Err(Report::new(roles))
    }
}

fn flow_checks(
    flows: &DevelopmentFlows,
    run: &(impl Fn(&str, &[&OsStr]) -> ToolResult + Sync),
) -> Vec<(UnstartedFlow, Vec<Diagnostic>)> {
    concurrently(&flows.projects, |flow| {
        let project = flow.id.as_str();
        let command = || {
            let mut command = check_command("flow", &flow.project);
            if flows.inventory.envelope().kind == SERVICE_FORMAT.kind {
                command.push_str(" --service ");
                command.push_str(&shell_word(flows.inventory.file()));
            }
            command
        };
        let (result, roles) = checked_project(&flows.inventory, flow, run);
        let (check, message) = match result {
            Ok(_) => (
                FlowCheck::Passed,
                format!("Flow project {project} is checked, not started."),
            ),
            Err(ReviewToolFailure::Refused) => (
                FlowCheck::Refused,
                format!(
                    "Flow project {project} is not started, and flow refuses it. Run {} and correct what it reports.",
                    command()
                ),
            ),
            Err(ReviewToolFailure::Unavailable) => (
                FlowCheck::NotChecked,
                format!(
                    "Flow project {project} is not started and was not checked, because flow is not installed. {}",
                    missing_tool_action("flow")
                ),
            ),
            Err(ReviewToolFailure::OverrideNotFound) => (
                FlowCheck::NotChecked,
                format!(
                    "Flow project {project} is not started and was not checked, because {}. {}",
                    override_not_found("flow"),
                    override_action("flow")
                ),
            ),
            Err(ReviewToolFailure::TimedOut) => (
                FlowCheck::NotChecked,
                format!(
                    "Flow project {project} is not started, and its check did not finish in time. Run {} to see how long it takes.",
                    command()
                ),
            ),
            Err(ReviewToolFailure::Failed | ReviewToolFailure::Interrupted) => (
                FlowCheck::NotChecked,
                format!(
                    "Flow project {project} is not started, and its check did not complete. Run {} to see why.",
                    command()
                ),
            ),
        };
        (
            UnstartedFlow {
                project: flow.id.clone(),
                check,
                message,
            },
            roles,
        )
    })
}

/// Check the Flow projects of a development plan and run their examples. The
/// examples of a project that its tool refuses are not run.
pub fn test_flows(
    flows: &DevelopmentFlows,
    run: &(impl Fn(&str, &[&OsStr]) -> ToolResult + Sync),
) -> Result<Report, Report> {
    let results = concurrently(&flows.projects, |flow| {
        let (check, roles) = checked_project(&flows.inventory, flow, run);
        let result =
            check.map(|_| owner_report(run, "flow", &["test".as_ref(), flow.project.as_os_str()]));
        (result, roles)
    });
    let mut findings = Vec::new();
    for (flow, (result, roles)) in flows.projects.iter().zip(results) {
        if !roles.is_empty() {
            findings.extend(roles);
            continue;
        }
        match result {
            Ok(Ok(_)) => {}
            Err(ReviewToolFailure::Interrupted) | Ok(Err(ReviewToolFailure::Interrupted)) => {
                return Err(interrupted());
            }
            Ok(Err(ReviewToolFailure::Refused)) => {
                findings.push(flows.inventory.diagnostic_at_value(
                    Severity::Error,
                    FLOW_TEST_FAILED,
                    flow.source_pointer(),
                    &format!(
                        "The examples of Flow project {} do not pass.",
                        flow.id.as_str()
                    ),
                    &format!(
                        "Run flow test {} and correct what it reports.",
                        shell_word(&flow.project.display().to_string())
                    ),
                ));
            }
            Err(failure) | Ok(Err(failure)) => {
                findings.push(project_finding(&flows.inventory, flow, failure));
            }
        }
    }
    Ok(Report::new(findings))
}

/// Call `work` once for every item, a few at a time, and keep the order.
fn concurrently<T: Sync, R: Send + Sync>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let results = items.iter().map(|_| OnceLock::new()).collect::<Vec<_>>();
    thread::scope(|scope| {
        for _ in 0..CONCURRENT_TOOLS.min(items.len()) {
            scope.spawn(|| {
                while let Some((item, result)) = {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    items.get(index).zip(results.get(index))
                } {
                    if result.set(work(item)).is_err() {
                        unreachable!("every item is taken once");
                    }
                }
            });
        }
    });
    results
        .into_iter()
        .map(|result| result.into_inner().expect("every item was worked on"))
        .collect()
}

fn check_arguments(product: &Product) -> Vec<&OsStr> {
    let project = product.project.as_os_str();
    // These two tools take the report format after the command name.
    let json = ["check", "--format", "json"].map(OsStr::new);
    match product.product {
        "discovery" => [&json[..], &[project]].concat(),
        "document-generation" => [&json[..], &["--bundle".as_ref(), project]].concat(),
        _ => vec!["check".as_ref(), project],
    }
}

/// The command a person runs to read the owner's own findings.
pub fn check_command(product: &str, project: &Path) -> String {
    let option = if product == "document-generation" {
        " --bundle"
    } else {
        ""
    };
    format!(
        "{} check{option} {}",
        tool(product).binary,
        shell_word(&project.display().to_string())
    )
}

/// What to do about a tool that is not installed.
pub fn missing_tool_action(product: &str) -> String {
    let Tool { binary, variable } = tool(product);
    format!("Run rstack install {product}, or set {variable} to a matching {binary}. Then run the command again.")
}

fn override_not_found(product: &str) -> String {
    format!(
        "{} names a file that does not exist",
        tool(product).variable
    )
}

fn override_action(product: &str) -> String {
    let Tool { binary, variable } = tool(product);
    format!("Correct {variable}, or unset it to use the installed {binary}. Then run the command again.")
}

fn interrupted() -> Report {
    Report::new(vec![Diagnostic::error(
        PROJECT_CHECK_INTERRUPTED,
        "",
        "The check of the service's projects was interrupted.",
        "Run the command again when ready to complete the check.",
    )])
}

fn project_finding(
    service: &Document,
    product: &Product,
    failure: ReviewToolFailure,
) -> Diagnostic {
    let name = product.id.as_str();
    let binary = tool(product.product).binary;
    let command = check_command(product.product, &product.project);
    let (severity, code, message, action) = match failure {
        ReviewToolFailure::Unavailable => (
            Severity::Warning,
            PROJECT_NOT_CHECKED,
            format!("Project {name} was not checked, because {binary} is not installed."),
            missing_tool_action(product.product),
        ),
        ReviewToolFailure::OverrideNotFound => (
            Severity::Warning,
            PROJECT_NOT_CHECKED,
            format!(
                "Project {name} was not checked, because {}.",
                override_not_found(product.product)
            ),
            override_action(product.product),
        ),
        ReviewToolFailure::Refused => (
            Severity::Error,
            PROJECT_REFUSED,
            format!("{binary} refuses project {name}."),
            format!("Run {command} and correct what it reports."),
        ),
        ReviewToolFailure::TimedOut => (
            Severity::Error,
            PROJECT_CHECK_FAILED,
            format!("{binary} did not finish the check of project {name} in time."),
            format!("Run {command} to see how long it takes, then run this command again."),
        ),
        ReviewToolFailure::Failed | ReviewToolFailure::Interrupted => (
            Severity::Error,
            PROJECT_CHECK_FAILED,
            format!(
                "{binary} did not complete the check of project {name}, or its report is not one that rstack reads."
            ),
            format!(
                "Run {command} to see why. If it completes, check that {binary} and rstack are from the same release."
            ),
        ),
    };
    service.diagnostic_at_value(severity, code, product.source_pointer(), &message, &action)
}

/// One finding for the warnings of an accepted project that the owner's own
/// check would refuse with `--deny-warnings`.
fn owner_warnings(service: &Document, product: &Product, report: &Value) -> Option<Diagnostic> {
    let count = report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| {
            serde_json::from_value::<Diagnostic>((*entry).clone())
                .map_or(entry["severity"] == "warning", |warning| {
                    has_denied_warnings(&[warning])
                })
        })
        .count();
    let warnings = match count {
        0 => return None,
        1 => "1 warning".to_owned(),
        _ => format!("{count} warnings"),
    };
    Some(service.diagnostic_at_value(
        Severity::Warning,
        PROJECT_WARNINGS,
        product.source_pointer(),
        &format!(
            "{} has {warnings} about project {}.",
            tool(product.product).binary,
            product.id.as_str()
        ),
        &format!(
            "Run {} to read them.",
            check_command(product.product, &product.project)
        ),
    ))
}

/// What one project declares about itself that other files refer to.
enum ProjectFacts {
    Breg {
        id: String,
        revision: String,
        actions: BTreeMap<String, String>,
        profiles: BTreeSet<String>,
    },
    Casework {
        id: String,
        policies: BTreeMap<String, PolicyBinding>,
        profiles: BTreeSet<String>,
    },
    Notifications {
        profiles: BTreeSet<String>,
    },
}

impl ProjectFacts {
    /// `None` for a product whose tool does not state its access profiles.
    fn read(
        run: &impl Fn(&str, &[&OsStr]) -> ToolResult,
        product: &Product,
        check: &Value,
    ) -> Option<Result<Self, ReviewToolFailure>> {
        let project = product.project.as_os_str();
        Some(match product.product {
            "breg" => decode(owner_report(
                run,
                "breg",
                &["explain".as_ref(), "actions".as_ref(), project],
            ))
            .map(|report: BregReport| Self::Breg {
                id: report.explanation.registry_id,
                revision: report.revision,
                actions: report
                    .explanation
                    .actions
                    .into_iter()
                    .map(|action| (action.id, action.revision))
                    .collect(),
                profiles: ids(report.explanation.access_profiles),
            }),
            "casework" => decode(owner_report(
                run,
                "casework",
                &["explain".as_ref(), project],
            ))
            .map(|report: CaseworkReport| Self::Casework {
                id: report.project.id,
                policies: report
                    .review_policies
                    .into_iter()
                    .map(|policy| (policy.binding.id.clone(), policy.binding))
                    .collect(),
                profiles: ids(report.access_profiles),
            }),
            "notifications" => {
                decode(Ok(check.clone())).map(|report: NotificationsReport| Self::Notifications {
                    profiles: ids(report.access_profiles),
                })
            }
            _ => return None,
        })
    }

    fn profiles(&self) -> &BTreeSet<String> {
        match self {
            Self::Breg { profiles, .. }
            | Self::Casework { profiles, .. }
            | Self::Notifications { profiles } => profiles,
        }
    }

    /// The product and native project ID that a Flow contract pins.
    fn owner(&self) -> Option<(Owner, &str)> {
        match self {
            Self::Breg { id, .. } => Some((Owner::Breg, id)),
            Self::Casework { id, .. } => Some((Owner::Casework, id)),
            Self::Notifications { .. } => None,
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(
    report: Result<Value, ReviewToolFailure>,
) -> Result<T, ReviewToolFailure> {
    serde_json::from_value(report?).map_err(|_may_quote_input| ReviewToolFailure::Failed)
}

fn ids(named: Vec<Named>) -> BTreeSet<String> {
    named.into_iter().map(|entry| entry.id).collect()
}

#[derive(Deserialize)]
struct Named {
    id: String,
}

#[derive(Deserialize)]
struct BregReport {
    revision: String,
    explanation: BregExplanation,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BregExplanation {
    registry_id: String,
    access_profiles: Vec<Named>,
    actions: Vec<BregAction>,
}

#[derive(Deserialize)]
struct BregAction {
    id: String,
    revision: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaseworkReport {
    project: Named,
    access_profiles: Vec<Named>,
    review_policies: Vec<CaseworkPolicy>,
}

#[derive(Deserialize)]
struct CaseworkPolicy {
    binding: PolicyBinding,
}

#[derive(Deserialize)]
struct PolicyBinding {
    id: String,
    digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationsReport {
    access_profiles: Vec<Named>,
}

/// Compare the roles with the profiles the projects declare.
fn compare_profiles(
    service: &Document,
    products: &[Product],
    roles: &RoleDocument,
    projects: &[(&Product, ProjectFacts)],
    checks: &[Result<Value, ReviewToolFailure>],
    outside: impl Fn(&str) -> bool,
    findings: &mut Vec<Diagnostic>,
) -> BTreeSet<String> {
    let named = |key: &str| {
        products
            .iter()
            .zip(checks)
            .filter(|(product, _)| match product.product {
                // The deployment states Flow profiles under either name.
                "flow" => key == "flow" || product.id.as_str() == key,
                _ => role_key(product, products) == key,
            })
            .collect::<Vec<_>>()
    };
    let facts = |product: &Product| {
        projects
            .iter()
            .find(|(project, _)| std::ptr::eq(*project, product))
            .map(|(_, facts)| facts)
    };
    let mut page_roles = None;
    let complete = products
        .iter()
        .zip(checks)
        .filter(|(p, _)| p.product == "flow")
        .all(|(_, check)| {
            check
                .as_ref()
                .is_ok_and(|plan| read_pages(plan, &mut page_roles).is_ok())
        });
    if complete {
        let names = page_roles.iter().flatten().map(LocalId::as_str).collect();
        if let Err(report) = roles.validate_page_role_uses(&names) {
            findings.extend(report.into_diagnostics());
        }
    }
    let compared = roles.validate_references(&BTreeSet::new(), |key, profile| {
        if roles.product_of_only_project(key).is_some() {
            return None;
        }
        let candidates = named(key);
        // A profile is missing only when every project it could belong to
        // was read. The other cases are reported below or by the project.
        Some(
            candidates.is_empty()
                || candidates.iter().any(|(product, _)| {
                    facts(product).is_none_or(|facts| facts.profiles().contains(profile))
                }),
        )
    });
    if let Err(report) = compared {
        findings.extend(
            report
                .into_diagnostics()
                .into_iter()
                .filter(|finding| finding.severity == Severity::Error),
        );
    }

    let mut not_stated = BTreeSet::new();
    for (role, entry) in &roles.roles {
        for key in entry.access_profiles.keys() {
            let candidates = named(key);
            if candidates.iter().any(|(product, check)| {
                check.is_ok() && facts(product).is_none() && !states_profiles(product.product)
            }) {
                not_stated.insert(key.clone());
            }
            // The MCP gateway has no project of its own.
            if key == "mcp" {
                not_stated.insert(key.clone());
                continue;
            }
            // Without an inventory the development or deployment file names
            // the projects.
            if candidates.is_empty()
                && !products.is_empty()
                && roles.product_of_only_project(key).is_none()
                && !outside(key)
            {
                findings.push(service.diagnostic_at_key(
                    Severity::Warning,
                    PROFILES_NOT_COMPARED,
                    &format!(
                        "/roles/{}/accessProfiles/{}",
                        escape_pointer_segment(role),
                        escape_pointer_segment(key)
                    ),
                    &format!("The service names no project {key}, so the access profiles of this role were not compared."),
                    "Correct the name, or add the project under products in service.yaml. For a system outside the service, use partner or the name of its connection in the Flow project.",
                ));
            }
        }
    }
    not_stated
}

/// Whether the owning tool states the access profiles of a project offline.
/// Other products take them from the deployment, or state them only in their
/// identity facts.
fn states_profiles(product: &str) -> bool {
    matches!(product, "breg" | "casework" | "notifications")
}

#[cfg(test)]
mod tests;

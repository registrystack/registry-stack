// SPDX-License-Identifier: Apache-2.0

//! The values that Flow steps send against the templates that receive them.
//!
//! Flow makes the comparison. This module gives it the template exports of the
//! service's own projects, which are written to a private directory and
//! removed after the check.

use super::flow_contracts::FlowContracts;
use super::{
    check_command, concurrently, interrupted, project_finding, shell_word, tool, ToolResult,
};
use crate::service_authoring::{owner_report, ReviewToolFailure};
use crate::service_compiler::Product;
use registry_platform_yaml::{Diagnostic, Document, Report, Severity};
use serde_json::Value;
use std::ffi::OsStr;
use std::path::PathBuf;

pub(super) const TEMPLATE_VALUES_REFUSED: &str = "rstack.service.template-values-refused";
pub(super) const TEMPLATE_NAMES_DIFFER: &str = "rstack.service.template-names-differ";
pub(super) const TEMPLATES_NOT_COMPARED: &str = "rstack.service.templates-not-compared";

/// Flow's own code for names that only an installation can connect.
const RENAMED: &str = "flow.template.renamed";

/// The product whose templates receive the values of a Flow activity.
pub(super) fn owner(activity: &str) -> Option<&'static str> {
    match activity {
        "render-document" => Some("document-generation"),
        "send-message" => Some("notifications"),
        _ => None,
    }
}

fn label(owner: &str) -> &'static str {
    if owner == "notifications" {
        "Notifications"
    } else {
        "Document Generation"
    }
}

/// Compare every checked Flow project that sends values to a template. Only an
/// interruption is an error. Every other failure is a finding.
pub(super) fn compare(
    service: &Document,
    products: &[Product],
    checks: &[Result<Value, ReviewToolFailure>],
    flows: &[(&Product, Result<FlowContracts, ReviewToolFailure>)],
    run: &(impl Fn(&str, &[&OsStr]) -> ToolResult + Sync),
    findings: &mut Vec<Diagnostic>,
) -> Result<(), Report> {
    let flows = flows
        .iter()
        .filter_map(|(flow, contracts)| Some((*flow, &contracts.as_ref().ok()?.template_owners)))
        .filter(|(_, owners)| !owners.is_empty())
        .collect::<Vec<_>>();
    if flows.is_empty() {
        return Ok(());
    }
    for (flow, owners) in &flows {
        for owner in *owners {
            if !products.iter().any(|entry| entry.product == *owner) {
                let label = label(owner);
                findings.push(service.diagnostic_at_value(
                    Severity::Warning,
                    TEMPLATES_NOT_COMPARED,
                    flow.source_pointer(),
                    &format!("Flow project {} sends values to a template of {label}, and this service names no {label} project. The values were not compared with the template.", flow.id.as_str()),
                    &format!("Add the project under products in service.yaml, or compare them with flow check --template-contracts and an export of {}.", tool(owner).binary),
                ));
            }
        }
    }

    let Ok(scratch) = tempfile::tempdir() else {
        findings.extend(
            flows
                .iter()
                .map(|(flow, _)| project_finding(service, flow, ReviewToolFailure::Failed)),
        );
        return Ok(());
    };
    // A project that failed its own check is reported already.
    let owners = products
        .iter()
        .zip(checks)
        .filter(|(product, check)| {
            check.is_ok()
                && flows
                    .iter()
                    .any(|(_, owners)| owners.contains(product.product))
        })
        .enumerate()
        .map(|(index, (product, _))| (product, scratch.path().join(format!("{index}.json"))))
        .collect::<Vec<_>>();
    let exports = concurrently(&owners, |(product, output)| {
        owner_report(
            run,
            product.product,
            &export_arguments(product, output.as_os_str()),
        )
    });
    let mut written: Vec<&(&Product, PathBuf)> = Vec::new();
    for (owner, export) in owners.iter().zip(exports) {
        match export {
            Ok(_) => written.push(owner),
            Err(ReviewToolFailure::Interrupted) => return Err(interrupted()),
            // The tool accepted this project a moment ago.
            Err(_reason) => {
                findings.push(project_finding(service, owner.0, ReviewToolFailure::Failed))
            }
        }
    }

    let jobs = flows
        .iter()
        .map(|(flow, owners)| {
            let exports = written
                .iter()
                .copied()
                .filter(|(product, _)| owners.contains(product.product))
                .collect::<Vec<_>>();
            (*flow, exports)
        })
        .filter(|(_, exports)| !exports.is_empty())
        .collect::<Vec<_>>();
    let results = concurrently(&jobs, |(flow, exports)| {
        let mut args = vec![OsStr::new("check")];
        for (_, export) in exports {
            args.extend([OsStr::new("--template-contracts"), export.as_os_str()]);
        }
        args.push(flow.project.as_os_str());
        owner_report(run, "flow", &args)
    });
    for ((flow, exports), result) in jobs.iter().zip(results) {
        let name = flow.id.as_str();
        let (severity, code, message) = match result {
            Ok(report) if names_differ(&report) => (
                Severity::Warning,
                TEMPLATE_NAMES_DIFFER,
                format!("Flow project {name} sends values under other names than the template of this service has."),
            ),
            Ok(_) => continue,
            Err(ReviewToolFailure::Refused) => (
                Severity::Error,
                TEMPLATE_VALUES_REFUSED,
                format!("Flow project {name} sends values that a template of this service does not accept."),
            ),
            Err(ReviewToolFailure::Interrupted) => return Err(interrupted()),
            Err(failure) => {
                findings.push(project_finding(service, flow, failure));
                continue;
            }
        };
        findings.push(service.diagnostic_at_value(
            severity,
            code,
            flow.source_pointer(),
            &message,
            &action(flow, exports),
        ));
    }
    Ok(())
}

fn names_differ(report: &Value) -> bool {
    report["diagnostics"]
        .as_array()
        .is_some_and(|all| all.iter().any(|finding| finding["code"] == RENAMED))
}

fn export_arguments<'a>(product: &'a Product, output: &'a OsStr) -> Vec<&'a OsStr> {
    let mut args = ["generate", "templates"].map(OsStr::new).to_vec();
    // This tool takes the report format after the command name.
    if product.product == "document-generation" {
        args.extend(["--format", "json"].map(OsStr::new));
    }
    args.extend([OsStr::new("--output"), output, product.project.as_os_str()]);
    args
}

/// The commands that show Flow's own findings.
fn action(flow: &Product, exports: &[&(&Product, PathBuf)]) -> String {
    let mut commands = Vec::new();
    let mut check = check_command("flow", &flow.project);
    for (product, _) in exports {
        let file = format!("{}.json", product.id.as_str());
        commands.push(format!(
            "{} generate templates {} --output {file}",
            tool(product.product).binary,
            shell_word(&product.project.display().to_string()),
        ));
        check.push_str(&format!(" --template-contracts {file}"));
    }
    format!(
        "Run {}, then {check}. Correct what it reports in the contract and the process, or in the template.",
        commands.join(" and ")
    )
}

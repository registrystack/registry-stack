// SPDX-License-Identifier: Apache-2.0
//! Compare the roles of the flows with service.yaml while the author writes.
use registry_flow_core::{Errors, Plan};
use registry_platform_config::service_roles::{read_service_roles, ReadRolesError};
use registry_platform_yaml::{Diagnostic, Source};
use serde_json::{json, Value};
use std::path::Path;

pub(super) fn check(
    plan: Option<&Plan>,
    service: Option<&Path>,
    root: &Path,
    body: &mut Value,
) -> Errors {
    let mut errors = Errors::new();
    let known = service.and_then(|path| match read_service_roles(path) {
        Ok(known) => Some(known),
        Err(ReadRolesError::Invalid(report)) => {
            errors.extend(report.into_diagnostics().into_iter().map(Into::into));
            None
        }
        Err(ReadRolesError::Io(error)) => {
            let mut finding = Diagnostic::error(
                "flow.io.service",
                "",
                format!("Cannot read the service file ({}).", error.kind()),
                "Check the path after --service and that you can read the file.",
            );
            finding.source = Some(Source {
                file: path.display().to_string(),
                line: None,
                column: None,
            });
            errors.push(finding.into());
            None
        }
    });
    let Some(plan) = plan.filter(|p| p.names_roles()) else {
        return errors;
    };
    // Say so when nobody compared the names. The installation still will.
    body["rolesCompared"] = json!(known.is_some());
    let manifest = if root.file_name().is_some_and(|name| name == "flow.yaml") {
        root.to_path_buf()
    } else {
        root.join("flow.yaml")
    };
    for mut finding in known.iter().flat_map(|known| plan.role_findings(known)) {
        if let Some(source) = &mut finding.finding.source {
            source.file = manifest.display().to_string();
        }
        errors.push(finding);
    }
    errors
}

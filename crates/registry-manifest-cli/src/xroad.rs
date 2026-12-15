// SPDX-License-Identifier: Apache-2.0
//! A plan is output only. Every command derives the requests from the same
//! reviewed local documents. Even apply never executes a supplied request.
mod admin;
mod state;

use super::{match_value, print_json, read_bounded_local_file, Failure};
use clap::ArgMatches;
use registry_manifest_core::{
    canonicalize_json,
    dcat_reader::{parse_dcat_catalog, MAX_DCAT_INPUT_BYTES},
    openapi::{extract_public_openapi, MAX_OPENAPI_BYTES},
    sha256_uri,
};
use registry_platform_yaml::{Diagnostic, Report};
use reqwest::Url;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

type Result<T> = std::result::Result<T, Failure>;

fn refuse(message: &str) -> Failure {
    Failure::Refused(message.to_owned())
}

// A POST may have taken effect even if no response reached us. Keep this
// distinct from a refusal before any writes and never advise a blind retry.
fn write_failure(reason: &str) -> Failure {
    Failure::Diagnostics {
        report: Report::new(vec![Diagnostic::error(
            "manifest.xroad.write-unverified",
            "",
            reason,
            "Inspect the Connector service, endpoints and grants. Review a fresh diff before applying again.",
        )]),
        exit: 4,
        sentence: "X-Road registration may be incomplete.",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Plan {
    document_url: String,
    catalog_digest: String,
    service_id: String,
    contract_url: String,
    openapi_digest: String,
    subsystem: String,
    service_code: String,
    backend: String,
    routes: Vec<Route>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Route {
    operation_id: String,
    method: String,
    path: String,
}

fn identifier(s: &str) -> bool {
    (1..=255).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

// X-Road interprets '*' and '**' as globs. Never widen a template or
// reinterpret a percent-encoded path, even if the OpenAPI reader accepts it.
fn literal(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|rest| {
        rest.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._~-".contains(&c))
        })
    })
}

fn https(value: &str) -> Result<Url> {
    let invalid = || {
        refuse("Use a canonical absolute HTTPS URL without credentials, query, fragment or dot segments.")
    };
    let url = Url::parse(value).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
        || (url.as_str() != value && url.as_str() != format!("{value}/"))
    {
        return Err(invalid());
    }
    Ok(url)
}

impl Plan {
    fn read(args: &ArgMatches) -> Result<Self> {
        let arg = |name| match_value(args, name);
        let subsystem = arg("subsystem")?;
        let service_code = arg("service-code")?;
        if subsystem.len() > 255
            || subsystem.split(':').count() != 4
            || !subsystem.split(':').all(identifier)
        {
            return Err(refuse("Supply instance:memberClass:memberCode:subsystem with letters, digits and hyphens."));
        }
        if !identifier(service_code)
            || [
                "listClients",
                "listMethods",
                "allowedMethods",
                "getWsdl",
                "getOpenAPI",
                "getSecurityServerMetrics",
                "getSecurityServerOperationalData",
                "getSecurityServerHealthData",
            ]
            .iter()
            .any(|reserved| service_code.eq_ignore_ascii_case(reserved))
        {
            return Err(refuse(
                "Choose an unreserved REST service code with letters, digits and hyphens.",
            ));
        }
        let document_url = arg("document-url")?;
        https(document_url)?;
        let bytes = read_bounded_local_file(arg("catalog")?, MAX_DCAT_INPUT_BYTES, "xroad")?;
        let catalog =
            parse_dcat_catalog(&bytes, document_url).map_err(|e| refuse(&e.to_string()))?;
        let service_id = arg("service-id")?;
        let service = catalog
            .services
            .iter()
            .find(|s| s.id == service_id)
            .ok_or_else(|| {
                refuse("Select a service IRI linked directly from the public DCAT catalog.")
            })?;
        if service
            .conforms_to
            .iter()
            .any(|p| p == "https://w3id.org/dspace/2025/1")
        {
            return Err(refuse(
                "Choose an ordinary REST service. A DSP connector is not a REST backend.",
            ));
        }
        let backend = service
            .endpoint_url
            .as_deref()
            .ok_or_else(|| refuse("Supply dcat:endpointURL for the service."))?;
        let endpoint = https(backend)?;
        // Connector FormatUtils accepts DNS labels and IPv4 for service URLs.
        let valid_host = endpoint.host_str().is_some_and(|host| {
            host.split('.').all(|label| {
                label.len() <= 63
                    && identifier(label)
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
        });
        if !valid_host
            || backend.len() > 255
            || (endpoint.path() != "/" && !literal(endpoint.path().trim_end_matches('/')))
            || backend.ends_with("//")
        {
            return Err(refuse(
                "Use a literal HTTPS backend URL with a DNS name or IPv4 address, at most 255 bytes.",
            ));
        }
        let contract = service
            .endpoint_description
            .as_deref()
            .ok_or_else(|| refuse("Supply dcat:endpointDescription for the service."))?;
        https(contract)?;
        let api = read_bounded_local_file(arg("openapi")?, MAX_OPENAPI_BYTES, "xroad")?;
        let extracted = extract_public_openapi(&api, contract, Some(backend))
            .map_err(|e| refuse(&e.to_string()))?;
        let mut selected = BTreeSet::new();
        for op in args.get_many::<String>("operation").into_iter().flatten() {
            if !selected.insert(op.as_str()) {
                return Err(refuse("Select each operation ID only once."));
            }
        }
        let mut routes = Vec::new();
        for op in extracted.operations {
            let Some(id) = op.operation_id else { continue };
            if !selected.remove(id.as_str()) {
                continue;
            }
            // X-Road refuses even embedded double dots during ACL matching.
            if op.path.contains("..") || !literal(&op.path) {
                return Err(refuse("Select literal operation paths only. Exclude templates, wildcards and double dots."));
            }
            routes.push(Route {
                operation_id: id,
                method: op.method,
                path: op.path,
            });
        }
        if !selected.is_empty() || routes.is_empty() {
            return Err(refuse(
                "Supply operation IDs present in the reviewed OpenAPI file.",
            ));
        }
        Ok(Self {
            document_url: document_url.to_owned(),
            catalog_digest: sha256_uri(&bytes),
            service_id: service_id.to_owned(),
            contract_url: contract.to_owned(),
            openapi_digest: extracted.openapi_digest,
            subsystem: subsystem.to_owned(),
            service_code: service_code.to_owned(),
            backend: backend.to_owned(),
            routes,
        })
    }

    fn descriptions(&self) -> String {
        format!("/api/v1/clients/{}/service-descriptions", self.subsystem)
    }
    fn asset(&self) -> String {
        format!("{}:{}", self.subsystem, self.service_code)
    }

    fn changes(&self, state: &state::State) -> Vec<Value> {
        let mut changes = Vec::new();
        if state.description.is_none() {
            changes.push(json!({
                "method": "POST",
                "path": self.descriptions(),
                "body": {
                    "type": "REST", "url": self.backend,
                    "rest_service_code": self.service_code, "ignore_warnings": false
                }
            }));
        }
        for route in &self.routes {
            if !state.endpoints.contains_key(&route.operation_id) {
                changes.push(json!({
                    "operationId": route.operation_id,
                    "method": "POST",
                    "path": format!("/api/v1/services/{}/endpoints",self.asset()),
                    "body": {
                        "service_code":self.service_code, "method":route.method, "path":route.path
                    }
                }));
            }
        }
        changes
    }
}

fn digest(value: &Value) -> Result<String> {
    Ok(sha256_uri(
        &canonicalize_json(value).map_err(|_| Failure::Internal)?,
    ))
}

pub(super) fn run(matches: &ArgMatches) -> Result<()> {
    let (mode, args) = matches
        .subcommand()
        .ok_or(Failure::Usage("Choose plan, diff or apply."))?;
    let plan = Plan::read(args)?;
    let mut output = json!({
        "plan": plan,
        "warning": "REST registration creates a disabled service with a wildcard endpoint. Keep it ungranted. No access or activation is requested."
    });
    if mode == "plan" {
        output["changes"] = json!(plan.changes(&state::State::default()));
        return print_json(&output);
    }
    let admin = admin::Admin::connect(args)?;
    let mut current = state::read(&admin, &plan)?;
    let changes = plan.changes(&current);
    output["adminUrl"] = json!(admin.origin);
    output["adminTrust"] = json!(admin.trust);
    output["current"] = json!(current);
    output["changes"] = json!(changes);
    let approval = digest(&output)?;
    if mode == "diff" {
        output["approvalDigest"] = json!(approval);
        return print_json(&output);
    }
    if mode != "apply" || match_value(args, "approve")? != approval {
        return Err(refuse(
            "Approval does not match the current diff. Review a fresh diff before applying.",
        ));
    }
    for change in &changes {
        admin.create(change)?;
        let verified = state::read(&admin, &plan).map_err(|failure| match failure {
            Failure::Refused(reason) => write_failure(&reason),
            _ => write_failure("Cannot verify the write."),
        })?;
        if !current.advanced_by(change, &verified) {
            return Err(write_failure("The Connector state changed unexpectedly."));
        }
        current = verified;
    }
    print_json(&json!({
        "adminUrl": admin.origin,
        "subsystem": plan.subsystem,
        "serviceCode": plan.service_code,
        "approvedDigest": approval,
        "applied": true,
        "changesApplied": changes.len(),
        "verified": current,
        "changes": plan.changes(&current)
    }))
}

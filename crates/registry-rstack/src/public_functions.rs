// SPDX-License-Identifier: Apache-2.0

use registry_platform_config::identity_facts::{self, IdentityFacts};
use registry_platform_config::public_function_access::{
    check_breg_profiles, scheduling_availability_scope,
};
use registry_platform_config::service_authoring::{
    breg_access_explanation, ReviewToolFailure, ReviewToolOutput,
};
use registry_platform_config::service_compiler::{CompiledFunction, ProductKind, ServicePlan};
use registry_platform_config::service_roles::roles_from_document;
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{Document, LocalId, Report, Severity, MAXIMUM_DOCUMENT_BYTES};
use registry_thunderid_tooling::identity_generate::session_receipt::{
    ServiceRoleBinding, SessionIdentityReceipt,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::cli::{write_stdout, CliFailure};

#[derive(Serialize)]
pub(super) struct PublicFunction {
    function: LocalId,
    role: LocalId,
    products: Vec<PublicProduct>,
}

#[derive(Serialize)]
struct PublicProduct {
    product: LocalId,
    profiles: Vec<String>,
}

pub(super) fn check_report(warnings: &Report, functions: &[PublicFunction]) -> Value {
    let mut report = json!({"ok": true, "diagnostics": warnings.to_json_value()});
    if !functions.is_empty() {
        report["publicFunctions"] = json!(functions);
    }
    report
}

pub(super) fn print_functions(functions: &[PublicFunction]) -> Result<(), CliFailure> {
    for function in functions {
        let products = function
            .products
            .iter()
            .map(|product| {
                format!(
                    "{} profiles {}",
                    product.product,
                    product.profiles.join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join(" and ");
        write_stdout(format_args!(
            "Public function {} uses role {} with {}.",
            function.function, function.role, products
        ))?;
    }
    Ok(())
}

pub(super) fn check(
    plan: &ServicePlan,
    scheduling_facts: Option<&Path>,
    identity: Option<(&SessionIdentityReceipt, &Document)>,
    run: impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<Vec<PublicFunction>, Report> {
    let public = plan
        .compiled_functions
        .iter()
        .filter(|function| function.callers.public);
    if public.clone().next().is_none() {
        return Ok(Vec::new());
    }
    let document = plan.document();
    let roles = roles_from_document(document)?;
    let service_id = plan
        .service_id()
        .expect("checked functions have a service id");
    let mut breg = BTreeMap::new();
    let mut scheduling = None;
    let mut listing = Vec::new();
    for function in public {
        let authority = function
            .as_service
            .as_ref()
            .expect("checked public functions have a role");
        let client_id = format!("{service_id}-functions-{}", authority.role);
        let binding = identity
            .map(|(receipt, receipt_doc)| {
                public_binding(receipt, receipt_doc, &authority.role, &client_id)
            })
            .transpose()?;
        let role = &roles[authority.role.as_str()];
        let mut products = Vec::new();
        for product in &authority.products {
            let profiles = &role.access_profiles[product.kind.as_str()];
            let (scopes, audience) = match product.kind {
                ProductKind::Breg => {
                    let project = product
                        .project
                        .as_ref()
                        .expect("checked BReg references carry a project id");
                    let explanation = match breg.entry(project) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(entry) => {
                            let product = plan
                                .products
                                .iter()
                                .find(|candidate| {
                                    candidate.product == "breg" && candidate.id == *project
                                })
                                .expect(
                                    "checked function products belong to the service inventory",
                                );
                            let explanation =
                                breg_access_explanation(product, &run).map_err(|failure| {
                                    breg_tool_failure(document, function, failure)
                                })?;
                            entry.insert(explanation)
                        }
                    };
                    let scopes = check_breg_profiles(explanation, profiles, &client_id)
                        .map_err(|error| authority_error(document, function, &error.to_string()))?;
                    (scopes, None)
                }
                ProductKind::Scheduling => {
                    if scheduling.is_none() {
                        scheduling = Some(read_scheduling_facts(
                            document,
                            function,
                            scheduling_facts,
                            identity,
                        )?);
                    }
                    let facts = scheduling
                        .as_ref()
                        .expect("checked Scheduling facts were loaded");
                    let scope = scheduling_availability_scope(facts, profiles, &client_id)
                        .map_err(|error| authority_error(document, function, &error.to_string()))?;
                    (
                        BTreeSet::from([scope.to_owned()]),
                        Some(facts.audience.as_str()),
                    )
                }
                _ => {
                    return Err(authority_error(
                        document,
                        function,
                        "Only BReg and Scheduling support public reads.",
                    ))
                }
            };
            if let Some((binding, receipt_doc)) = binding {
                let at = format!(
                    "/functionBindings/serviceRoles/{}/products/{}",
                    authority.role, product.name
                );
                let grant = &binding.products[&product.name];
                if audience.is_some_and(|expected| grant.audience != expected) {
                    return Err(problem(
                        receipt_doc,
                        "function-public-audience",
                        &format!("{at}/audience"),
                        "The Scheduling audience differs from the checked identity facts.",
                        "Regenerate the deployment identity with these Scheduling facts.",
                    ));
                }
                if grant.scopes.iter().collect::<BTreeSet<_>>() != scopes.iter().collect() {
                    return Err(problem(receipt_doc, "function-public-scopes", &format!("{at}/scopes"),
                        "The identity receipt scopes differ from the checked public profile scopes.",
                        "Regenerate the deployment identity with the current product facts and service role."));
                }
            }
            products.push(PublicProduct {
                product: product.name.clone(),
                profiles: profiles.clone(),
            });
        }
        listing.push(PublicFunction {
            function: function.id.clone(),
            role: authority.role.clone(),
            products,
        });
    }
    Ok(listing)
}

fn read_scheduling_facts(
    document: &Document,
    function: &CompiledFunction,
    path: Option<&Path>,
    identity: Option<(&SessionIdentityReceipt, &Document)>,
) -> Result<IdentityFacts, Report> {
    let refusal = || {
        problem(document, "function-public-facts", &role_pointer(function),
        "Public Scheduling functions require the owning product's identity facts.",
        "Pass the Scheduling identity facts file generated from this deployment with --facts FILE.")
    };
    let path = path.filter(|path| path.is_file()).ok_or_else(refusal)?;
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(MAXIMUM_DOCUMENT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .ok()
        .filter(|&size| size <= MAXIMUM_DOCUMENT_BYTES)
        .ok_or_else(refusal)?;
    let facts = identity_facts::read(&path.display().to_string(), &bytes)?;
    if let Some((receipt, receipt_doc)) = identity {
        let digest = sha256_uri(&bytes);
        let recorded = receipt
            .inputs
            .facts
            .iter()
            .find(|(kind, _)| kind.as_str() == "scheduling");
        if recorded.is_none_or(|(_, entry)| entry.digest.as_str() != digest)
            || facts.issuer != receipt.issuer.as_str()
        {
            return Err(problem(receipt_doc, "function-public-facts-digest", "/inputs/facts/scheduling/digest",
                "The Scheduling facts do not match the issuer and exact input bytes recorded in the identity receipt.",
                "Use the Scheduling facts passed to identity generation, or regenerate the deployment identity."));
        }
    }
    Ok(facts)
}

fn public_binding<'a>(
    receipt: &'a SessionIdentityReceipt,
    document: &'a Document,
    role: &LocalId,
    client_id: &str,
) -> Result<(&'a ServiceRoleBinding, &'a Document), Report> {
    // The full Session projection has checked that this binding exists and
    // names the generated client and every declared product.
    let bindings = receipt
        .function_bindings
        .as_ref()
        .expect("checked receipt function bindings");
    let binding = &bindings.service_roles[role];
    let mut audiences = BTreeSet::new();
    if binding
        .products
        .values()
        .any(|grant| !audiences.insert(&grant.audience))
    {
        return Err(problem(
            document,
            "function-public-audience",
            &format!("/functionBindings/serviceRoles/{role}/products"),
            "The public service client uses the same audience for different products.",
            "Give its products distinct audiences so the issuer cannot combine their grants.",
        ));
    }
    if receipt.clients.iter().any(|(id, client)| {
        id.as_str() != client_id
            && client
                .roles
                .as_ref()
                .is_some_and(|roles| roles.iter().any(|other| other == role))
    }) || receipt.session_apps.values().any(|app| {
        app.roles
            .as_ref()
            .is_some_and(|roles| roles.iter().any(|other| other == role))
    }) {
        return Err(problem(
            document,
            "function-public-client",
            &format!("/functionBindings/serviceRoles/{role}/clientId"),
            "Another identity in the receipt holds the public function's dedicated role.",
            "Remove this role from other identities and regenerate the deployment identity.",
        ));
    }
    Ok((binding, document))
}

fn breg_tool_failure(
    document: &Document,
    function: &CompiledFunction,
    failure: ReviewToolFailure,
) -> Report {
    let message = match failure {
        ReviewToolFailure::Unavailable => {
            "The BReg authoring tool is unavailable to inspect public access."
        }
        ReviewToolFailure::Refused => {
            "The BReg authoring tool refused the project during public access inspection."
        }
        ReviewToolFailure::Failed => {
            "The BReg authoring tool did not produce compatible public access metadata."
        }
        ReviewToolFailure::Interrupted => "Public access inspection was interrupted.",
    };
    problem(
        document,
        "function-public-authority",
        &role_pointer(function),
        message,
        "Select bregctl from this build and run bregctl explain access on the referenced project.",
    )
}

fn authority_error(document: &Document, function: &CompiledFunction, message: &str) -> Report {
    problem(document, "function-public-authority", &role_pointer(function), message,
        "Use a dedicated public role limited to the supported read profiles in the owning products.")
}

fn role_pointer(function: &CompiledFunction) -> String {
    format!("/functions/{}/asService/role", function.id)
}

fn problem(document: &Document, code: &str, at: &str, message: &str, action: &str) -> Report {
    document.report_with([document.diagnostic_at_value(
        Severity::Error,
        &format!("rstack.service.{code}"),
        at,
        message,
        action,
    )])
}

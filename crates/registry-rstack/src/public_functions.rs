// SPDX-License-Identifier: Apache-2.0

use registry_platform_config::identity_facts::{self, IdentityFacts};
use registry_platform_config::public_function_access::{
    check_breg_profiles, check_public_browse, scheduling_availability_scope, BregPublicList,
    BregPublicListMode, BregPublicRequiredFilter, PublicAuthorityError,
};
use registry_platform_config::service_authoring::{
    breg_access_explanation, ReviewToolFailure, ReviewToolOutput,
};
use registry_platform_config::service_compiler::{
    CompiledFunction, ProductKind, PublicBrowseApproval, ServicePlan,
};
use registry_platform_config::service_roles::roles_from_document;
use registry_platform_config::session_functions::{
    PageMatch, PublicPage, PublicPageReachability, PublicPageShadow,
};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{
    Diagnostic, Document, LocalId, Report, Severity, MAXIMUM_DOCUMENT_BYTES,
};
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

use crate::cli::{session_functions, write_stdout, CliFailure};

#[derive(Serialize)]
pub(super) struct PublicFunction {
    function: LocalId,
    role: LocalId,
    #[serde(skip_serializing_if = "Option::is_none")]
    browse: Option<PublicBrowseApproval>,
    products: Vec<PublicProduct>,
}

#[derive(Serialize)]
struct PublicProduct {
    product: LocalId,
    profiles: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    lists: Vec<BregPublicList>,
}

pub(super) fn check_report(
    warnings: &Report,
    functions: &[PublicFunction],
    pages: Option<&[PublicPage]>,
) -> Value {
    let mut report = json!({"ok": true, "diagnostics": warnings.to_json_value()});
    if !functions.is_empty() {
        report["publicFunctions"] = json!(functions);
    }
    if let Some(pages) = pages {
        report["publicPages"] = json!(pages);
    }
    report
}

pub(super) fn check_pages(plan: &ServicePlan) -> Result<Option<Vec<PublicPage>>, Report> {
    let Some(session_path) = plan.session.as_deref() else {
        return Ok(None);
    };
    let Some(bytes) = session_functions::read_bounded(session_path) else {
        return Err(Report::new(vec![plan.document().diagnostic_at_value(
            Severity::Error,
            "rstack.service.session-input",
            "/session",
            "Cannot read the Session runtime file named in service.yaml, or it exceeds 1 MiB.",
            "Name a readable Session runtime file of at most 1 MiB.",
        )]));
    };
    let (document, view) = session_functions::read_session_view_bytes(session_path, &bytes)?;
    let session_json = document.to_json_value();
    // Session's development preview root (`cookieNamespace`) unconditionally
    // carves out `/session`, `/api/functions`, `/api/machine/functions`, and
    // `/registry-call-pass` even without declared functions. Refuse overlapping
    // pages so `publicPages` never emits `reachable: "full"` for carved paths.
    let preview_root = session_json
        .get("cookieNamespace")
        .is_some_and(|value| !value.is_null());
    let session_entries = session_json
        .pointer("/functions/entries")
        .and_then(Value::as_object);
    // Check both `service.yaml` and any existing `functions.entries` in the
    // Session file so a stale Session block still guards reserved paths.
    let has_functions = preview_root
        || !plan.compiled_functions.is_empty()
        || session_entries.is_some_and(|entries| !entries.is_empty());
    let non_empty_caller = |entry: &Value, pointer: &str| {
        entry.pointer(pointer).is_some_and(|value| {
            !value.is_null() && value.as_array().is_none_or(|items| !items.is_empty())
        })
    };
    let machine_enabled = preview_root
        || plan
            .compiled_functions
            .iter()
            .any(|function| function.callers.machine.is_some() || function.callers.coordinator)
        || session_entries.is_some_and(|entries| {
            entries.values().any(|entry| {
                non_empty_caller(entry, "/callers/machine")
                    || non_empty_caller(entry, "/callers/coordinator")
            })
        });
    let webhook_enabled = preview_root
        || plan
            .compiled_functions
            .iter()
            .any(|function| function.callers.webhook.is_some())
        || session_entries.is_some_and(|entries| {
            entries
                .values()
                .any(|entry| non_empty_caller(entry, "/callers/webhook"))
        });
    session_functions::check_route_prefixes(
        &view,
        &document,
        has_functions,
        machine_enabled,
        webhook_enabled,
        preview_root,
    )?;
    Ok(Some(view.public_pages()))
}

pub(super) fn print_pages(pages: &[PublicPage]) -> Result<(), CliFailure> {
    for page in pages {
        let mode = match page.match_mode {
            PageMatch::Prefix => "prefix",
            PageMatch::Exact => "exact",
        };
        match page.reachable {
            PublicPageReachability::Full => write_stdout(format_args!(
                "Public page {} ({mode}) is reachable without sign-in.",
                page.prefix,
            ))?,
            PublicPageReachability::Partial => {
                let items: Vec<String> = page
                    .shadowed_by
                    .iter()
                    .map(|shadow| match shadow {
                        PublicPageShadow::Module { id, prefix } => {
                            format!("module {id} at {prefix}")
                        }
                        PublicPageShadow::Page {
                            prefix,
                            sign_in: Some(kind),
                        } => format!("signed page {prefix} (sign-in {kind})"),
                        PublicPageShadow::Page {
                            prefix,
                            sign_in: None,
                        } => format!("signed page {prefix}"),
                    })
                    .collect();
                let shadows = join_prose_list(&items);
                write_stdout(format_args!(
                    "Public page {} ({mode}) is partially reachable without sign-in (shadowed by {shadows}).",
                    page.prefix,
                ))?;
            }
        }
    }
    Ok(())
}

fn join_prose_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [first, second] => format!("{first} and {second}"),
        [head @ .., last] => format!("{}, and {last}", head.join(", ")),
    }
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
        for product in &function.products {
            for list in &product.lists {
                match list.mode {
                    BregPublicListMode::Search => write_stdout(format_args!(
                        "  {} {} lists {} only by search: {}.",
                        product.product,
                        list.profile,
                        list.record_type,
                        format_required_filters(&list.required_filters),
                    ))?,
                    BregPublicListMode::Browse => write_stdout(format_args!(
                        "  {} {} lists {} as a browse list: every admitted row can be paged and copied. Approved by the owner (callers.public.browse).",
                        product.product, list.profile, list.record_type,
                    ))?,
                }
            }
        }
    }
    Ok(())
}

fn format_required_filters(alternatives: &[BregPublicRequiredFilter]) -> String {
    alternatives
        .iter()
        .map(|alternative| {
            let fields = alternative
                .fields
                .iter()
                .map(LocalId::as_str)
                .collect::<Vec<_>>()
                .join(" and ");
            match alternative.minimum_length {
                Some(minimum) => {
                    let unit = if minimum == 1 {
                        "character"
                    } else {
                        "characters"
                    };
                    if alternative.fields.len() == 1 {
                        format!("{fields} (at least {minimum} {unit})")
                    } else {
                        format!("{fields} (at least {minimum} {unit} each)")
                    }
                }
                None => fields,
            }
        })
        .collect::<Vec<_>>()
        .join(", or ")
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
    let mut scheduling: Option<Option<IdentityFacts>> = None;
    let mut checked_bindings: BTreeMap<LocalId, Option<(&ServiceRoleBinding, &Document)>> =
        BTreeMap::new();
    let mut checked_receipt_grants: BTreeSet<(LocalId, LocalId)> = BTreeSet::new();
    let mut listing = Vec::new();
    let mut findings = Report::new(Vec::new());
    for function in public {
        let authority = function
            .as_service
            .as_ref()
            .expect("checked public functions have a role");
        let client_id = format!("{service_id}-functions-{}", authority.role);
        let binding = match identity {
            Some((receipt, receipt_doc)) => match checked_bindings.entry(authority.role.clone()) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    let resolved =
                        match public_binding(receipt, receipt_doc, &authority.role, &client_id) {
                            Ok(found) => Some(found),
                            Err(diagnostic) => {
                                findings.push(*diagnostic);
                                None
                            }
                        };
                    *entry.insert(resolved)
                }
            },
            None => None,
        };
        let role = &roles[authority.role.as_str()];
        let mut products = Vec::new();
        let mut reached_breg_lists = Vec::new();
        let mut breg_complete = true;
        for product in &authority.products {
            let profiles = &role.access_profiles[product.kind.as_str()];
            let checked = match product.kind {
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
                            entry.insert(breg_access_explanation(product, &run))
                        }
                    };
                    match explanation {
                        Ok(explanation) => {
                            match check_breg_profiles(explanation, profiles, &client_id) {
                                Ok(checked) => {
                                    reached_breg_lists.extend(checked.lists.iter().cloned());
                                    Some((checked.scopes, None, checked.lists))
                                }
                                Err(PublicAuthorityError::BregScope {
                                    profiles: failing_profiles,
                                    lists,
                                }) => {
                                    for profile in failing_profiles {
                                        findings.push(document.diagnostic_at_value(
                                            Severity::Error,
                                            "rstack.service.function-public-authority",
                                            &role_pointer(function),
                                            &format!(
                                                "BReg profile {profile} requires no scope that no other profile in the project requires."
                                            ),
                                            &format!(
                                                "Add a scope only this profile requires, such as {}:public-read, to its requiredScopes, then regenerate the deployment identity.",
                                                product.name
                                            ),
                                        ));
                                    }
                                    reached_breg_lists.extend(lists);
                                    None
                                }
                                Err(error) => {
                                    findings.push(authority_diagnostic(
                                        document,
                                        function,
                                        &error.to_string(),
                                    ));
                                    breg_complete = false;
                                    None
                                }
                            }
                        }
                        Err(failure) => {
                            findings.push(breg_tool_failure(document, function, failure));
                            breg_complete = false;
                            None
                        }
                    }
                }
                ProductKind::Scheduling => {
                    let facts = match &scheduling {
                        Some(cached) => cached.as_ref(),
                        None => {
                            match read_scheduling_facts(
                                document,
                                function,
                                scheduling_facts,
                                identity,
                            ) {
                                Ok(facts) => scheduling.insert(Some(facts)).as_ref(),
                                Err(report) => {
                                    findings.extend(report);
                                    scheduling.insert(None).as_ref()
                                }
                            }
                        }
                    };
                    match facts {
                        Some(facts) => {
                            match scheduling_availability_scope(facts, profiles, &client_id) {
                                Ok(scope) => Some((
                                    BTreeSet::from([scope.to_owned()]),
                                    Some(facts.audience.as_str()),
                                    Vec::new(),
                                )),
                                Err(error) => {
                                    findings.push(authority_diagnostic(
                                        document,
                                        function,
                                        &error.to_string(),
                                    ));
                                    None
                                }
                            }
                        }
                        None => None,
                    }
                }
                _ => {
                    findings.push(authority_diagnostic(
                        document,
                        function,
                        "Only BReg and Scheduling support public reads.",
                    ));
                    None
                }
            };
            let Some((scopes, audience, lists)) = checked else {
                continue;
            };
            if let Some((binding, receipt_doc)) = binding {
                if checked_receipt_grants.insert((authority.role.clone(), product.name.clone())) {
                    let at = format!(
                        "/functionBindings/serviceRoles/{}/products/{}",
                        authority.role, product.name
                    );
                    let grant = &binding.products[&product.name];
                    if audience.is_some_and(|expected| grant.audience != expected) {
                        findings.push(problem_diagnostic(
                            receipt_doc,
                            "function-public-audience",
                            &format!("{at}/audience"),
                            "The Scheduling audience differs from the checked identity facts.",
                            "Regenerate the deployment identity with these Scheduling facts.",
                        ));
                    }
                    if grant.scopes.iter().collect::<BTreeSet<_>>() != scopes.iter().collect() {
                        findings.push(problem_diagnostic(
                            receipt_doc,
                            "function-public-scopes",
                            &format!("{at}/scopes"),
                            "The identity receipt scopes differ from the checked public profile scopes.",
                            "Regenerate the deployment identity with the current product facts and service role.",
                        ));
                    }
                }
            }
            products.push(PublicProduct {
                product: product.name.clone(),
                profiles: profiles.clone(),
                lists,
            });
        }
        if breg_complete {
            let breg_lists: Vec<&BregPublicList> = reached_breg_lists.iter().collect();
            let mut browse_diagnostics = Vec::new();
            check_public_browse(
                document,
                &function.id,
                function.callers.public_browse,
                &breg_lists,
                &mut browse_diagnostics,
            );
            for diagnostic in browse_diagnostics {
                findings.push(diagnostic);
            }
        }
        listing.push(PublicFunction {
            function: function.id.clone(),
            role: authority.role.clone(),
            browse: function
                .callers
                .public_browse
                .then_some(PublicBrowseApproval::OwnerApproved),
            products,
        });
    }
    if findings.has_errors() {
        return Err(findings);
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
) -> Result<(&'a ServiceRoleBinding, &'a Document), Box<Diagnostic>> {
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
        return Err(Box::new(problem_diagnostic(
            document,
            "function-public-audience",
            &format!("/functionBindings/serviceRoles/{role}/products"),
            "The public service client uses the same audience for different products.",
            "Give its products distinct audiences so the issuer cannot combine their grants.",
        )));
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
        return Err(Box::new(problem_diagnostic(
            document,
            "function-public-client",
            &format!("/functionBindings/serviceRoles/{role}/clientId"),
            "Another identity in the receipt holds the public function's dedicated role.",
            "Remove this role from other identities and regenerate the deployment identity.",
        )));
    }
    Ok((binding, document))
}

fn breg_tool_failure(
    document: &Document,
    function: &CompiledFunction,
    failure: &ReviewToolFailure,
) -> Diagnostic {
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
    problem_diagnostic(
        document,
        "function-public-authority",
        &role_pointer(function),
        message,
        "Select bregctl from this build and run bregctl explain access on the referenced project.",
    )
}

fn authority_diagnostic(
    document: &Document,
    function: &CompiledFunction,
    message: &str,
) -> Diagnostic {
    document.diagnostic_at_value(
        Severity::Error,
        "rstack.service.function-public-authority",
        &role_pointer(function),
        message,
        "Use a dedicated public role limited to the supported read profiles in the owning products.",
    )
}

fn role_pointer(function: &CompiledFunction) -> String {
    format!("/functions/{}/asService/role", function.id)
}

fn problem_diagnostic(
    document: &Document,
    code: &str,
    at: &str,
    message: &str,
    action: &str,
) -> Diagnostic {
    document.diagnostic_at_value(
        Severity::Error,
        &format!("rstack.service.{code}"),
        at,
        message,
        action,
    )
}

fn problem(document: &Document, code: &str, at: &str, message: &str, action: &str) -> Report {
    document.report_with([problem_diagnostic(document, code, at, message, action)])
}

// SPDX-License-Identifier: Apache-2.0

//! `registry-session check`: the offline check of the runtime file (CFG-CHECK-1).
//! It reads the file as the service does and reports its findings in the shared
//! diagnostic shape, with no secret material, network call, audit file, or
//! listener. A secret the file names is resolved, and the audit directory
//! opened, only when the service starts.

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use registry_platform_posture::DeclaredPosture;
use registry_platform_yaml::{Diagnostic, Report, Source};
use serde::Serialize;

/// The `apiVersion` of the report `check --format json` writes.
pub const CTL_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/platform/session-ctl-report/v1alpha1";
/// The `kind` of the report `check --format json` writes.
pub const CTL_REPORT_KIND: &str = "PlatformSessionCtlReport";

/// Something was refused, or a warning was reported under `--deny-warnings`.
const DOMAIN_REFUSAL_EXIT: u8 = 1;
/// The runtime file could not be read at all (CFG-DIAG-4).
const OPERATIONAL_FAILURE_EXIT: u8 = 3;

/// How `check` writes what it found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    /// Diagnostics in the shared human shape (CFG-DIAG-2).
    #[default]
    Human,
    /// One report object on standard output (CFG-DIAG-1).
    Json,
}

/// What one `registry-session check` run reads and how it reports.
#[derive(Debug)]
pub struct CheckRequest<'a> {
    /// The runtime file, as given on the command line.
    pub runtime: &'a Path,
    pub posture: DeclaredPosture,
    /// Substitute `${NAME}` expressions from the process environment and
    /// check every value.
    pub environment: bool,
    pub format: OutputFormat,
    pub deny_warnings: bool,
    /// The identity generator's receipt to cross-check the runtime file
    /// against.
    pub identity_receipt: Option<&'a Path>,
}

/// The report `check --format json` writes: the envelope members every ctl
/// report opens with, then the counts and every diagnostic.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CtlReport {
    ok: bool,
    command: &'static str,
    status: &'static str,
    api_version: &'static str,
    kind: &'static str,
    files_checked: usize,
    errors: usize,
    warnings: usize,
    diagnostics: serde_json::Value,
    /// Each explicit production setting the file states: a fact for review,
    /// not a diagnostic.
    explicit_production_settings: Vec<registry_platform_config::ExplicitSettingLine>,
    /// What the Document Store's own file must state, which this check does
    /// not see: a note, not a diagnostic.
    #[serde(skip_serializing_if = "Option::is_none")]
    document_store: Option<&'static str>,
}

/// Run `registry-session check` and report every finding (CFG-DIAG-4): exit 0 when
/// nothing was refused, 1 when something was or a warning was reported under
/// `--deny-warnings`, and 3 when the file could not be read.
pub fn run(request: &CheckRequest<'_>, stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    let (mut diagnostics, mut unavailable, settings, document_store) =
        check_runtime_file(request.runtime, request.environment, request.posture);
    if let (Some(receipt), false) = (request.identity_receipt, diagnostics.iter().any(is_error)) {
        let (found, unreadable) = receipt_diagnostics(
            request.runtime,
            receipt,
            request.environment,
            request.posture,
        );
        diagnostics.extend(found);
        unavailable |= unreadable;
    }
    let mut report = Report::new(diagnostics);
    if !unavailable {
        if let Some(project) =
            absolute_lexical(request.runtime).and_then(|path| path.parent().map(Path::to_path_buf))
        {
            registry_platform_config::apply_check_acceptances(&project, &mut report);
        }
    }
    report.set_files_checked(1);
    let exit = if unavailable {
        OPERATIONAL_FAILURE_EXIT
    } else if report.has_errors() || (request.deny_warnings && report.warning_count() > 0) {
        DOMAIN_REFUSAL_EXIT
    } else {
        0
    };
    match request.format {
        OutputFormat::Json => {
            let document = CtlReport {
                ok: exit == 0,
                command: "check",
                status: match exit {
                    0 => "complete",
                    OPERATIONAL_FAILURE_EXIT => "operational-failure",
                    _ => "domain-refusal",
                },
                api_version: CTL_REPORT_API_VERSION,
                kind: CTL_REPORT_KIND,
                files_checked: 1,
                errors: report.error_count(),
                warnings: report.warning_count(),
                diagnostics: report.to_json_value(),
                explicit_production_settings: settings
                    .iter()
                    .map(|found| {
                        registry_platform_config::ExplicitSettingLine::from_found(
                            found,
                            Some(&request.runtime.display().to_string()),
                        )
                    })
                    .collect(),
                document_store,
            };
            let written = serde_json::to_writer_pretty(&mut *stdout, &document)
                .map_err(std::io::Error::other)
                .and_then(|()| writeln!(stdout));
            if written.is_err() {
                return OPERATIONAL_FAILURE_EXIT;
            }
        }
        OutputFormat::Human if exit == 0 => {
            for found in &settings {
                if writeln!(stderr, "{}", found.notice()).is_err() {
                    return OPERATIONAL_FAILURE_EXIT;
                }
            }
            if let Some(note) = document_store {
                if writeln!(stderr, "note: {note}").is_err() {
                    return OPERATIONAL_FAILURE_EXIT;
                }
            }
            if stdout.write_all(report.render_human().as_bytes()).is_err() {
                return OPERATIONAL_FAILURE_EXIT;
            }
        }
        OutputFormat::Human => {
            let sentence = if exit == OPERATIONAL_FAILURE_EXIT {
                "registry-session check could not read all of its input."
            } else {
                "registry-session check refused the input."
            };
            if write!(stderr, "{sentence}\n{}", report.render_human()).is_err() {
                return OPERATIONAL_FAILURE_EXIT;
            }
        }
    }
    exit
}

/// Check the runtime file at `path` as given: the loader needs an absolute,
/// lexically normal path, and every diagnostic names the file as given.
/// Returns the findings, whether the file could not be read at all, the
/// explicit production settings it states, and the note on the Document Store.
fn check_runtime_file(
    path: &Path,
    environment: bool,
    posture: DeclaredPosture,
) -> (
    Vec<Diagnostic>,
    bool,
    Vec<registry_platform_config::FoundExplicitSetting>,
    Option<&'static str>,
) {
    let given = path.display().to_string();
    let Some(absolute) = absolute_lexical(path) else {
        let mut diagnostic = Diagnostic::error(
            "platform.session-check.runtime-unreadable",
            "",
            "the runtime file path could not be made absolute",
            "Name the runtime file by an absolute path, then run the check again.",
        );
        diagnostic.source = Some(Source {
            file: given,
            line: None,
            column: None,
        });
        return (vec![diagnostic], true, Vec::new(), None);
    };
    let checked = crate::config::check_runtime(&absolute, environment, posture);
    let absolute = absolute.display().to_string();
    let diagnostics = checked
        .diagnostics
        .into_iter()
        .map(|mut diagnostic| {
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
        })
        .collect();
    (
        diagnostics,
        checked.unavailable,
        checked.explicit_settings,
        checked.document_store_note,
    )
}

/// `path` made absolute against the working directory, with `.` and `..`
/// resolved by name, as the runtime loader requires (CFG-ENV-5).
fn absolute_lexical(path: &Path) -> Option<PathBuf> {
    let absolute = std::path::absolute(path).ok()?;
    let mut normal = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    Some(normal)
}

fn is_error(diagnostic: &Diagnostic) -> bool {
    Report::new(vec![diagnostic.clone()]).has_errors()
}

/// The largest receipt the check reads.
const MAXIMUM_RECEIPT_BYTES: u64 = 1024 * 1024;

fn receipt_diagnostic(code: &str, pointer: &str, message: &str, action: &str) -> Diagnostic {
    Diagnostic::error(code, pointer, message, action)
}

/// Cross-check the runtime file with the identity generator's receipt.
/// Returns the findings and whether the receipt could not be read at all.
/// The runtime file is read without substituting `${NAME}` expressions unless
/// `environment` is set, so the comparison needs no secret or variable.
fn receipt_diagnostics(
    runtime: &Path,
    receipt: &Path,
    environment: bool,
    posture: DeclaredPosture,
) -> (Vec<Diagnostic>, bool) {
    let unreadable = |reason: &str| {
        (
            vec![receipt_diagnostic(
                "platform.session-check.receipt-unreadable",
                "",
                reason,
                "Pass the identity-receipt.json the identity generator wrote.",
            )],
            true,
        )
    };
    let text = match std::fs::metadata(receipt) {
        Ok(metadata) if metadata.len() <= MAXIMUM_RECEIPT_BYTES => {
            match std::fs::read_to_string(receipt) {
                Ok(text) => text,
                Err(_) => return unreadable("the identity receipt could not be read"),
            }
        }
        Ok(_) => return unreadable("the identity receipt is larger than 1 MiB"),
        Err(_) => return unreadable("the identity receipt could not be read"),
    };
    let Ok(receipt) = serde_json::from_str::<serde_json::Value>(&text) else {
        return unreadable("the identity receipt is not JSON");
    };
    let Some(absolute) = absolute_lexical(runtime) else {
        return unreadable("the runtime file path could not be made absolute");
    };
    let (file, checked) = crate::config::read_runtime_file(&absolute, environment, posture);
    let Some(loaded) = file.loaded.as_ref() else {
        return (checked.diagnostics, checked.unavailable);
    };
    if checked.deferred_audiences {
        return (
            vec![receipt_diagnostic(
                "platform.session-check.receipt-needs-environment",
                "",
                "a member that decides the audiences is a `${NAME}` expression, so the runtime \
                 file cannot be compared with the receipt as written",
                "Run the check with --environment and the variables set.",
            )],
            false,
        );
    }
    let config = &loaded.config;
    let mut findings = receipt_findings(config, &receipt);
    if config
        .sign_ins
        .iter()
        .any(|sign_in| sign_in.product_tokens.is_some())
        && file.source_digest().is_none_or(|digest| {
            receipt["inputs"]["sessionRuntime"]["digest"].as_str() != Some(digest)
        })
    {
        findings.push(receipt_diagnostic(
            "platform.session-check.session-runtime-digest-mismatch",
            "/inputs/sessionRuntime/digest",
            "the receipt does not identify this Session runtime file",
            "Regenerate the identity configuration using --session-runtime-config and this file.",
        ));
    }
    (findings, false)
}

/// The distinct audiences of a kind with the person audience first and the
/// others sorted, the form the receipt states.
fn receipt_order(person: Option<&str>, audiences: &[&str]) -> Vec<String> {
    let mut others: Vec<String> = audiences
        .iter()
        .filter(|audience| Some(**audience) != person)
        .map(|audience| (*audience).to_owned())
        .collect();
    others.sort();
    let mut ordered: Vec<String> = audiences
        .iter()
        .filter(|audience| Some(**audience) == person)
        .map(|audience| (*audience).to_owned())
        .collect();
    ordered.extend(others);
    ordered
}

/// The strings of a receipt list. An absent list is empty. A list with an
/// entry that is not a string is `None`: dropping the entry would make
/// `[person, 7]` equal `[person]`.
fn strings(value: &serde_json::Value) -> Option<Vec<&str>> {
    match value {
        serde_json::Value::Null => Some(Vec::new()),
        serde_json::Value::Array(entries) => strings_of(entries),
        _ => None,
    }
}

fn strings_of(entries: &[serde_json::Value]) -> Option<Vec<&str>> {
    entries.iter().map(serde_json::Value::as_str).collect()
}

fn malformed_entry(pointer: &str) -> Diagnostic {
    receipt_diagnostic(
        "platform.session-check.receipt-malformed",
        pointer,
        "the identity receipt lists an entry that is not a string",
        "Regenerate the receipt with the identity tooling.",
    )
}

/// Compare the native applications and external exchange clients to the receipt.
/// The receipt states the person audience first and the others sorted, so the
/// runtime file's derived set is compared in that order: the order modules are
/// written in does not matter.
pub(crate) fn receipt_findings(
    config: &crate::config::RuntimeConfig,
    receipt: &serde_json::Value,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    if (!config.person_roles.is_empty() || receipt.get("personRoles").is_some())
        && receipt["personRoles"] != serde_json::json!(config.person_roles)
    {
        findings.push(receipt_diagnostic(
            "platform.session-check.role-binding-differs",
            "/personRoles",
            "The role permissions in Session differ from the identity receipt.",
            "Use the personRoles map generated with the identity files.",
        ));
    }
    let runtime_person = config
        .person_audience
        .as_ref()
        .map(|audience| audience.as_str());
    let receipt_person = receipt["personAudience"]["audience"].as_str();
    if runtime_person != receipt_person {
        findings.push(receipt_diagnostic(
            "platform.session-check.person-audience-mismatch",
            "/personAudience",
            &format!(
                "personAudience is {} in the runtime file and {} in the identity receipt",
                runtime_person.unwrap_or("absent"),
                receipt_person.unwrap_or("absent")
            ),
            "Make the runtime file's personAudience the one the identity deployment declares.",
        ));
    }
    let members = strings(&receipt["personAudience"]["products"]);
    if members.is_none() {
        findings.push(malformed_entry("/personAudience/products"));
    }
    // Without a readable member list every person module would be reported as
    // not a member: the malformed list is the finding.
    let person_modules = config
        .modules
        .iter()
        .enumerate()
        .filter(|(_, module)| {
            runtime_person.is_some() && config.module_audience(module) == runtime_person
        })
        .filter(|_| members.is_some());
    for (index, module) in person_modules {
        let members = members.as_deref().unwrap_or_default();
        if let Some(product) = module
            .product
            .filter(|product| !members.contains(&product.as_str()))
        {
            findings.push(receipt_diagnostic(
                "platform.session-check.person-module-not-a-member",
                &format!("/modules/{index}/product"),
                &format!(
                    "the module declares {}, which the identity receipt does not list as a \
                     member of the person audience",
                    product.as_str()
                ),
                "Declare membership for this product in the identity deployment, or route it \
                 on its own audience.",
            ));
        }
    }
    for sign_in in &config.sign_ins {
        let pointer = format!("/signIns/{}", sign_in.id.as_str());
        if let Some(exchange) = &sign_in.product_tokens {
            let client = &receipt["clients"][exchange.client_id.as_str()];
            let binding = &receipt["sessionExchangeClients"][exchange.client_id.as_str()];
            let roles = sign_in
                .roles
                .iter()
                .flatten()
                .map(|role| role.as_str())
                .collect::<std::collections::BTreeSet<_>>();
            for (index, role) in sign_in.roles.iter().flatten().enumerate() {
                if receipt["functionBindings"]["serviceRoles"]
                    .get(role.as_str())
                    .is_some()
                {
                    findings.push(receipt_diagnostic(
                        "platform.session-check.service-role-on-sign-in",
                        &format!("{pointer}/roles/{index}"),
                        "The identity receipt gives this role to a service.",
                        "Name a human role from service.yaml.",
                    ));
                }
            }
            let agrees = match binding.get("roles") {
                None => roles.is_empty() && binding.is_null(),
                Some(value) => value.as_array().is_some_and(|assigned| {
                    assigned.len() == roles.len()
                        && assigned
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .collect::<std::collections::BTreeSet<_>>()
                            == roles
                }),
            };
            if !agrees {
                findings.push(receipt_diagnostic(
                    "platform.session-check.exchange-roles-mismatch",
                    &format!("{pointer}/roles"),
                    "The external sign-in roles differ from the exchange client's identity receipt.",
                    "Use signIns.<kind>.roles from the generated Session file.",
                ));
            }
            // An outside sign-in reaching only Flow proves the office's
            // page roles without exchanging a token. The receipt must name
            // that exact route, with no grants and no registered client.
            let paired = if config.audience_set(sign_in.id.as_str()).is_empty() {
                receipt["clients"]
                    .as_object()
                    .is_some_and(|clients| !clients.contains_key(exchange.client_id.as_str()))
                    && binding["audiences"] == serde_json::json!([])
                    && binding["scopes"] == serde_json::json!({})
                    && config.modules.iter().any(|module| {
                        module.page_calls.is_some()
                            && module.admits_browser(sign_in.id.as_str())
                            && binding["products"]
                                == serde_json::json!({"flow": {
                                    "kind": "flow", "audience": config.module_audience(module),
                                    "accessProfiles": [], "scopes": []
                                }})
                    })
            } else {
                client["kind"].as_str() == Some("machine")
                    && client["side"].as_str() == Some("registry")
                    && client["exchange"].as_bool() == Some(true)
                    && client["signingKeyRef"].as_str() == Some(exchange.signing_key_ref.as_str())
                    && client["publicJwksFile"]
                        .as_str()
                        .is_some_and(|file| !file.is_empty())
            };
            if receipt["issuer"].as_str() != Some(config.issuer.id.as_str()) || !paired {
                findings.push(receipt_diagnostic(
                    "platform.session-check.exchange-client-mismatch",
                    &format!("{pointer}/productTokens"),
                    "the receipt does not describe the configured exchange client and product token issuer",
                    "Regenerate the identity configuration from this Session runtime file and issuer.",
                ));
            }
            continue;
        }
        let client_id = sign_in.client_id.as_str();
        let derived = receipt_order(runtime_person, &config.audience_set(sign_in.id.as_str()));
        let Some(stated) = receipt["sessionApps"][client_id]["audiences"].as_array() else {
            findings.push(receipt_diagnostic(
                "platform.session-check.sign-in-not-in-receipt",
                &pointer,
                &format!(
                    "the kind of sign-in {} uses a client the identity receipt does not list \
                     as a session application",
                    sign_in.id.as_str()
                ),
                "Declare the client as a session application in the identity deployment.",
            ));
            continue;
        };
        let Some(stated) = strings_of(stated) else {
            findings.push(malformed_entry(&format!(
                "/sessionApps/{client_id}/audiences"
            )));
            continue;
        };
        let stated: Vec<String> = stated.into_iter().map(str::to_owned).collect();
        if derived != stated {
            findings.push(receipt_diagnostic(
                "platform.session-check.audience-set-mismatch",
                &pointer,
                &format!(
                    "the kind of sign-in {} reaches the audiences [{}] in the runtime file and \
                     [{}] in the identity receipt",
                    sign_in.id.as_str(),
                    derived.join(", "),
                    stated.join(", ")
                ),
                "Make the modules this kind may call use the audiences the identity \
                 deployment grants its client.",
            ));
        }
        let app = &receipt["sessionApps"][client_id];
        for (role, binding) in &config.person_roles {
            let audience = binding.audience.as_str();
            let at_flow = config.modules.iter().any(|m| {
                m.page_calls.is_some()
                    && m.admits(sign_in.id.as_str())
                    && config.module_audience(m) == Some(audience)
            });
            let assigned = app["roles"]
                .as_array()
                .is_some_and(|names| names.iter().any(|name| name == role.as_str()));
            if (at_flow || assigned)
                && derived.iter().any(|a| a == audience)
                && !sign_in.scopes.as_slice().contains(&binding.scope)
            {
                let kind = sign_in.id.as_str();
                let scope = binding.scope.as_str();
                findings.push(receipt_diagnostic(
                    "rstack.service.role-scope-not-requested",
                    &format!("{pointer}/scopes"),
                    &format!("The sign-in {kind} does not request {scope}, so nobody there can hold {role}."),
                    &format!("Add it under signIns.{kind}.scopes."),
                ));
            }
        }
        let products = &app["products"];
        let Some(products) = products
            .as_array()
            .and_then(|values| strings_of(values))
            .filter(|products| {
                products
                    .iter()
                    .enumerate()
                    .all(|(index, value)| !products[..index].contains(value))
            })
        else {
            findings.push(malformed_entry(&format!(
                "/sessionApps/{client_id}/products"
            )));
            continue;
        };
        for (index, module) in config.modules.iter().enumerate() {
            let Some(product) = module
                .product
                .filter(|_| module.admits(sign_in.id.as_str()))
            else {
                continue;
            };
            if module.page_calls.is_some()
                && !config
                    .module_audience(module)
                    .is_some_and(|audience| derived.iter().any(|item| item == audience))
            {
                continue;
            }
            let receipt_product = product.receipt_product_name();
            if !products.contains(&receipt_product) {
                let target = if receipt_product == product.as_str() {
                    product.as_str().to_owned()
                } else {
                    format!("{} (receipt product {receipt_product})", product.as_str())
                };
                findings.push(receipt_diagnostic(
                    "platform.session-check.application-product-missing",
                    &format!("/modules/{index}/product"),
                    &format!(
                        "the sign-in kind {} reaches {target}, but the identity receipt does not \
                         grant {receipt_product} to its session application",
                        sign_in.id.as_str(),
                    ),
                    "Add the product to the session application in the identity deployment, or \
                     keep the sign-in kind off the module.",
                ));
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn config() -> crate::config::RuntimeConfig {
        crate::config::tests::load(&crate::config::tests::document()).expect("config")
    }

    fn receipt() -> serde_json::Value {
        json!({
            "personAudience": {
                "audience": "https://api.example/person",
                "products": ["breg", "documents"]
            },
            "sessionApps": {
                "citizen-app": {
                    "products": ["breg", "documents"],
                    "audiences": ["https://api.example/person"]
                },
                "staff-app": {
                    "products": ["breg", "casework", "documents"],
                    "audiences": ["https://api.example/person", "https://casework.example/api"]
                }
            }
        })
    }

    fn codes(receipt: &serde_json::Value) -> Vec<String> {
        receipt_findings(&config(), receipt)
            .into_iter()
            .map(|finding| finding.code)
            .collect()
    }

    #[test]
    fn a_matching_receipt_passes() {
        assert_eq!(codes(&receipt()), Vec::<String>::new());
    }

    #[test]
    fn an_open_flow_needs_no_product_grant_on_a_sign_in_client() {
        let config = crate::config::tests::load(&crate::config::tests::flow_pages()).unwrap();
        assert!(receipt_findings(&config, &receipt()).is_empty());
    }

    #[test]
    fn the_receipt_and_sign_ins_agree_on_the_permission_for_each_person_role() {
        let pages = crate::config::tests::officer_pages();
        let config = crate::config::tests::load(&pages).unwrap();
        let mut stated = receipt();
        stated["personRoles"] = json!(config.person_roles);
        for id in ["citizen-app", "staff-app"] {
            let app = &mut stated["sessionApps"][id];
            app["products"].as_array_mut().unwrap().push(json!("flow"));
            app["audiences"]
                .as_array_mut()
                .unwrap()
                .push(json!("urn:example:flow"));
        }
        assert!(receipt_findings(&config, &stated).is_empty());
        let missing =
            crate::config::tests::load(&pages.replace("flow:role:officer, ", "")).unwrap();
        let findings = receipt_findings(&missing, &stated);
        assert!(findings
            .iter()
            .any(|d| d.code == "rstack.service.role-scope-not-requested"
                && d.suggested_action == "Add it under signIns.staff.scopes."));
        stated["personRoles"]["officer"]["scope"] = json!("records:read");
        assert!(receipt_findings(&config, &stated)
            .iter()
            .any(|d| d.code == "platform.session-check.role-binding-differs"));
    }

    #[test]
    fn the_receipt_compares_declared_products_instead_of_route_ids() {
        let document = crate::config::tests::document().replace("id: breg\n", "id: registry-api\n");
        let config = crate::config::tests::load(&document).expect("config");
        let mut stated = receipt();
        assert!(receipt_findings(&config, &stated).is_empty());
        stated["sessionApps"]["staff-app"]["products"] =
            json!(["registry-api", "casework", "documents"]);
        let findings = receipt_findings(&config, &stated);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "/modules/0/product");
    }

    #[test]
    fn a_one_character_audience_typo_fails_and_names_both_values() {
        let mut receipt = receipt();
        receipt["sessionApps"]["staff-app"]["audiences"][1] = json!("https://casework.example/apj");
        let findings = receipt_findings(&config(), &receipt);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].code,
            "platform.session-check.audience-set-mismatch"
        );
        assert!(findings[0].message.contains("staff"));
        assert!(findings[0].message.contains("https://casework.example/api"));
        assert!(findings[0].message.contains("https://casework.example/apj"));
    }

    /// A kind admitted to a Casework review needs the BReg audience even
    /// when the BReg module does not admit its ordinary calls.
    #[test]
    fn the_receipt_holds_the_source_audience_of_a_review_kind() {
        let config = crate::config::tests::load(
            &include_str!("../tests/gateway/runtime-review.yaml").replace(
                "audience: person\n    upstream:",
                "audience: person\n    signIns: [citizen]\n    upstream:",
            ),
        )
        .expect("config");
        let mut stated = receipt();
        stated["sessionApps"]["citizen-app"]["products"] = json!(["breg", "documents"]);
        stated["sessionApps"]["citizen-app"]["audiences"] = json!([
            "https://api.example/person",
            "https://data.example/api",
            "https://functions.example/api"
        ]);
        stated["sessionApps"]["staff-app"]["audiences"] = json!([
            "https://api.example/person",
            "https://casework.example/api",
            "https://functions.example/api"
        ]);
        stated["sessionApps"]["staff-app"]["products"] = json!(["casework"]);
        assert!(
            receipt_findings(&config, &stated).is_empty(),
            "{:?}",
            receipt_findings(&config, &stated)
        );
        stated["sessionApps"]["staff-app"]["audiences"] = json!([
            "https://casework.example/api",
            "https://functions.example/api"
        ]);
        let findings = receipt_findings(&config, &stated);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(
            findings[0].code,
            "platform.session-check.audience-set-mismatch"
        );
        assert_eq!(findings[0].path, "/signIns/staff");
    }

    #[test]
    fn a_missing_and_an_extra_audience_each_fail() {
        let mut missing = receipt();
        missing["sessionApps"]["staff-app"]["audiences"] = json!(["https://api.example/person"]);
        assert_eq!(
            codes(&missing),
            ["platform.session-check.audience-set-mismatch"]
        );
        let mut extra = receipt();
        extra["sessionApps"]["citizen-app"]["audiences"] =
            json!(["https://api.example/person", "https://extra.example/api"]);
        assert_eq!(
            codes(&extra),
            ["platform.session-check.audience-set-mismatch"]
        );
    }

    #[test]
    fn a_different_person_audience_and_an_unlisted_client_fail() {
        let mut other = receipt();
        other["personAudience"]["audience"] = json!("https://api.example/persom");
        assert!(
            codes(&other).contains(&"platform.session-check.person-audience-mismatch".to_owned())
        );
        let mut unlisted = receipt();
        unlisted["sessionApps"]
            .as_object_mut()
            .expect("object")
            .remove("citizen-app");
        assert_eq!(
            codes(&unlisted),
            ["platform.session-check.sign-in-not-in-receipt"]
        );
    }

    #[test]
    fn a_module_on_the_person_audience_must_declare_a_member_product() {
        let mut other = receipt();
        other["personAudience"]["products"] = json!(["breg"]);
        let findings = receipt_findings(&config(), &other);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(
            findings[0].code,
            "platform.session-check.person-module-not-a-member"
        );
        assert_eq!(findings[0].path, "/modules/1/product");
        assert!(findings[0].message.contains("documents"));
        let mut none = receipt();
        none["personAudience"]
            .as_object_mut()
            .expect("object")
            .remove("products");
        assert_eq!(
            codes(&none),
            [
                "platform.session-check.person-module-not-a-member",
                "platform.session-check.person-module-not-a-member"
            ]
        );
    }

    #[test]
    fn the_note_on_the_document_store_passes_deny_warnings_in_both_formats() {
        let outside = crate::config::tests::external_sign_in(
            &crate::config::tests::document(),
            "citizen",
            "https://identity.example",
        );
        let (_directory, runtime) = crate::config::tests::written(&outside);
        let check = |format| {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let exit = run(
                &CheckRequest {
                    runtime: &runtime,
                    posture: crate::config::tests::TEST_PRODUCTION,
                    environment: false,
                    format,
                    deny_warnings: true,
                    identity_receipt: None,
                },
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(exit, 0);
            (stdout, String::from_utf8(stderr).expect("utf8"))
        };
        let (_, stderr) = check(OutputFormat::Human);
        assert!(stderr.starts_with("note: "), "{stderr}");
        assert!(stderr.contains("authentication.callContext"), "{stderr}");
        let (stdout, stderr) = check(OutputFormat::Json);
        assert!(stderr.is_empty(), "{stderr}");
        let report: serde_json::Value = serde_json::from_slice(&stdout).expect("a JSON report");
        assert_eq!(report["warnings"], 0);
        assert!(report["documentStore"]
            .as_str()
            .is_some_and(|note| note.contains("authentication.callContext")));
    }

    #[test]
    fn a_receipt_entry_that_is_not_a_string_is_refused_not_dropped() {
        let mut other = receipt();
        other["sessionApps"]["citizen-app"]["audiences"] = json!(["https://api.example/person", 7]);
        assert_eq!(codes(&other), ["platform.session-check.receipt-malformed"]);
        let mut products = receipt();
        products["personAudience"]["products"] = json!(["breg", 7, "documents"]);
        assert_eq!(
            codes(&products),
            ["platform.session-check.receipt-malformed"]
        );
    }

    /// Runs `check --identity-receipt` on `runtime` with the receipt of
    /// [`receipt`], with the environment flag as given, and returns the exit
    /// code and the JSON report.
    fn run_with_receipt(runtime: &str, environment: bool) -> (u8, serde_json::Value) {
        run_with_stated_receipt(runtime, environment, &receipt())
    }

    fn run_with_stated_receipt(
        runtime: &str,
        environment: bool,
        receipt: &serde_json::Value,
    ) -> (u8, serde_json::Value) {
        let (_directory, runtime_path) = crate::config::tests::written(runtime);
        let receipt_path = runtime_path.with_file_name("identity-receipt.json");
        std::fs::write(&receipt_path, receipt.to_string()).expect("receipt");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run(
            &CheckRequest {
                runtime: &runtime_path,
                posture: crate::config::tests::TEST_PRODUCTION,
                environment,
                format: OutputFormat::Json,
                deny_warnings: false,
                identity_receipt: Some(&receipt_path),
            },
            &mut stdout,
            &mut stderr,
        );
        (
            exit,
            serde_json::from_slice(&stdout).expect("a JSON report"),
        )
    }

    #[test]
    fn only_a_flow_page_without_product_audiences_can_omit_the_exchange_grant() {
        let pages = crate::config::tests::flow_pages().replace(
            "    audience: person\n",
            "    audience: person\n    signIns: [staff]\n",
        );
        let runtime =
            crate::config::tests::external_sign_in(&pages, "citizen", "https://outside.example")
                .replace(
                    "    identityProvider:",
                    "    roles: [claimant]\n    identityProvider:",
                );
        let config = crate::config::tests::load(&runtime).unwrap();
        let mut stated = receipt();
        stated["issuer"] = json!("https://id.example");
        stated["clients"] = json!({});
        stated["sessionExchangeClients"]["citizen-exchange"] = json!({
            "roles": ["claimant"], "audiences": [], "scopes": {},
            "products": {"flow": {
                "kind": "flow", "audience": "urn:example:flow", "accessProfiles": [], "scopes": []
            }}
        });
        assert!(receipt_findings(&config, &stated).is_empty());
        for (path, value) in [
            ("/clients", json!({"citizen-exchange": {"exchange": true}})),
            ("/issuer", json!("https://another.example")),
            ("/sessionExchangeClients/citizen-exchange/roles", json!([])),
            (
                "/sessionExchangeClients/citizen-exchange/audiences",
                json!(["urn:example:flow"]),
            ),
            (
                "/sessionExchangeClients/citizen-exchange/products/flow/scopes",
                json!(["flow:start"]),
            ),
        ] {
            let mut changed = stated.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(!receipt_findings(&config, &changed).is_empty(), "{path}");
        }
        let mixed =
            crate::config::tests::load(&runtime.replace("    signIns: [staff]\n", "")).unwrap();
        assert!(receipt_findings(&mixed, &stated)
            .iter()
            .any(|d| d.code == "platform.session-check.exchange-client-mismatch"));
    }

    #[test]
    fn an_external_sign_in_checks_its_runtime_digest_and_product_exchange_client() {
        let runtime = crate::config::tests::document().replace(
            "    scopes: [registry:read]\n",
            concat!(
                "    scopes: [registry:read]\n",
                "    identityProvider:\n",
                "      id: https://provider.example\n",
                "      authorization: https://provider.example/authorize\n",
                "      token: https://provider.example/token\n",
                "      jwks: https://provider.example/jwks\n",
                "    productTokens:\n",
                "      clientId: portal-exchange\n",
                "      signingKeyRef: secret:file/portal-exchange-key\n",
                "      scopes: []\n",
            ),
        ) + crate::config::tests::CALL_CONTEXT_BLOCK;
        let mut stated = receipt();
        stated["issuer"] = json!("https://id.example");
        stated["sessionApps"]
            .as_object_mut()
            .expect("session applications")
            .remove("citizen-app");
        stated["inputs"]["sessionRuntime"]["digest"] =
            json!(registry_platform_config::sha256_uri(runtime.as_bytes()));
        stated["clients"]["portal-exchange"] = json!({
            "kind": "machine",
            "exchange": true,
            "side": "registry",
            "signingKeyRef": "secret:file/portal-exchange-key",
            "publicJwksFile": "jwks/portal-exchange.json"
        });
        let (exit, report) = run_with_stated_receipt(&runtime, false, &stated);
        assert_eq!(exit, 0, "{report}");

        let assigned = runtime.replace(
            "    identityProvider:\n",
            "    roles: [claimant]\n    identityProvider:\n",
        );
        let mut bound = stated.clone();
        bound["inputs"]["sessionRuntime"]["digest"] =
            json!(registry_platform_config::sha256_uri(assigned.as_bytes()));
        bound["sessionExchangeClients"]["portal-exchange"]["roles"] = json!(["claimant"]);
        let (exit, report) = run_with_stated_receipt(&assigned, false, &bound);
        assert_eq!(exit, 0, "{report}");
        let mut service_role = bound.clone();
        service_role["functionBindings"]["serviceRoles"]["claimant"] = json!({});
        let (exit, report) = run_with_stated_receipt(&assigned, false, &service_role);
        assert_eq!(exit, 1, "{report}");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "platform.session-check.service-role-on-sign-in"
        );
        bound["sessionExchangeClients"]["portal-exchange"]["roles"] = json!(["visitor"]);
        let (exit, report) = run_with_stated_receipt(&assigned, false, &bound);
        assert_eq!(exit, 1, "{report}");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "platform.session-check.exchange-roles-mismatch"
        );

        let changed = format!("# An authored change\n{runtime}");
        let (exit, report) = run_with_stated_receipt(&changed, false, &stated);
        assert_eq!(exit, 1, "{report}");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "platform.session-check.session-runtime-digest-mismatch"
        );

        stated["clients"]["portal-exchange"]["signingKeyRef"] = json!("secret:file/other-key");
        let (exit, report) = run_with_stated_receipt(&runtime, false, &stated);
        assert_eq!(exit, 1, "{report}");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "platform.session-check.exchange-client-mismatch"
        );
    }

    #[test]
    fn the_receipt_check_resolves_no_expression_the_comparison_does_not_need() {
        // The variables are unset: the issuer's token endpoint and the audit
        // path are deferred, and the audiences the receipt names are written.
        let text = crate::config::tests::document()
            .replace(
                "token: https://id.example/oauth2/token",
                "token: ${SESSION_TEST_UNSET_RECEIPT_TOKEN}",
            )
            .replace(
                "path: /var/lib/session/audit.jsonl",
                "path: ${SESSION_TEST_UNSET_RECEIPT_AUDIT}",
            );
        let (exit, report) = run_with_receipt(&text, false);
        assert_eq!(exit, 0, "{report}");
        assert_eq!(report["errors"], 0);
    }

    #[test]
    fn a_receipt_value_that_is_an_unresolved_expression_cannot_be_compared() {
        let text = crate::config::tests::document().replace(
            "personAudience: https://api.example/person",
            "personAudience: ${SESSION_TEST_UNSET_RECEIPT_AUDIENCE}",
        );
        let (exit, report) = run_with_receipt(&text, false);
        assert_eq!(exit, 1, "{report}");
        let codes: Vec<&str> = report["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .filter_map(|diagnostic| diagnostic["code"].as_str())
            .collect();
        assert_eq!(codes, ["platform.session-check.receipt-needs-environment"]);
    }

    #[test]
    fn evidence_oid4vp_module_matches_oid4vp_applicant_in_receipt() {
        let document = crate::config::tests::document().replace(
            "pages:\n",
            "  - id: verifier\n    product: evidence-oid4vp\n    prefix: /api/verifier/\n    audience: https://verifier.example/api\n    signIns: [citizen]\npages:\n",
        );
        let config = crate::config::tests::load(&document).expect("config");

        let mut matching = receipt();
        matching["sessionApps"]["citizen-app"]["products"] =
            json!(["breg", "documents", "oid4vp-applicant"]);
        matching["sessionApps"]["citizen-app"]["audiences"] =
            json!(["https://api.example/person", "https://verifier.example/api"]);
        let matching_findings = receipt_findings(&config, &matching);
        assert!(
            matching_findings.is_empty(),
            "oid4vp-applicant in sessionApps.products satisfies product: evidence-oid4vp: {matching_findings:?}"
        );

        for (label, products) in [
            ("omitted", json!(["breg", "documents"])),
            (
                "module product name instead of receipt product",
                json!(["breg", "documents", "evidence-oid4vp"]),
            ),
        ] {
            let mut missing = matching.clone();
            missing["sessionApps"]["citizen-app"]["products"] = products;
            let findings = receipt_findings(&config, &missing);
            assert_eq!(findings.len(), 1, "{label}: {findings:?}");
            assert_eq!(
                findings[0].code,
                "platform.session-check.application-product-missing"
            );
            assert_eq!(findings[0].path, "/modules/3/product");
            assert!(
                findings[0].message.contains("evidence-oid4vp")
                    && findings[0].message.contains("oid4vp-applicant"),
                "{label}: message should name both module and receipt product: {}",
                findings[0].message
            );
        }
    }

    #[test]
    fn the_order_modules_are_written_in_does_not_matter() {
        // The receipt states the person audience first and the others sorted.
        assert_eq!(
            receipt_order(Some("p"), &["z", "p", "a"]),
            ["p".to_owned(), "a".to_owned(), "z".to_owned()]
        );
    }
}

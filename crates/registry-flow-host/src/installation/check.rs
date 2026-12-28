// SPDX-License-Identifier: Apache-2.0
//! Structural installation checks. Only startup may resolve credentials or
//! open providers. The version and the typed read share one admitted file.
use super::{selectors, Installation, ENVELOPE, ENVELOPE_V2, MAXIMUM_EXTERNAL_TIMEOUT_MS};
use crate::delivery::Config as Delivery;
use registry_flow::Error;
use registry_flow_core::target::{MAXIMUM_HOOKS, MAXIMUM_VARIANTS};
use registry_platform_config as cfg;
use registry_platform_posture::DeclaredPosture;
use registry_platform_yaml::{Diagnostic, NodeValue, Reader, Report};
use std::{collections::BTreeMap, path::Path};

pub(crate) type Checked = Result<
    (
        cfg::RuntimeEnvelope,
        cfg::LoadedRuntimeConfig<Installation>,
        Report,
    ),
    (Error, Report),
>;

type Inspection = (
    cfg::RuntimeEnvelope,
    cfg::RuntimeFileCheck<Installation>,
    Error,
);

pub(super) fn inspect(path: &Path, posture: DeclaredPosture, environment: bool) -> Inspection {
    let file = cfg::RuntimeConfigLoader::new(ENVELOPE, posture)
        .require_trusted_ownership()
        .read_file(path);
    let input = match file {
        Ok(ref bytes) => Ok(bytes.as_slice()),
        Err(error) => Err(error),
    };
    inspect_input(path, input, posture, environment)
}

pub(crate) fn read(path: &Path, posture: DeclaredPosture, environment: bool) -> Checked {
    checked(inspect(path, posture, environment))
}

#[cfg(test)]
pub(crate) fn read_bytes(
    path: &Path,
    bytes: &[u8],
    posture: DeclaredPosture,
    environment: bool,
) -> Checked {
    checked(inspect_input(path, Ok(bytes), posture, environment))
}

fn inspect_input(
    path: &Path,
    input: Result<&[u8], cfg::RuntimeConfigError>,
    posture: DeclaredPosture,
    environment: bool,
) -> Inspection {
    // Inspect only the declared scalar. The loader still checks the exact
    // envelope (including forbidden substitutions) before decoding any field.
    // On a scan failure the same reader reports the syntax error below.
    let tree = input.as_ref().ok().and_then(|bytes| {
        Reader::new(path.display().to_string())
            .scan(bytes)
            .ok()
            .flatten()
    });
    let extended = matches!(
        tree.as_ref().and_then(|root| root.pointer("/apiVersion")).map(|node| &node.value),
        Some(NodeValue::String(version)) if version.text == ENVELOPE_V2.api_version
    );
    drop(tree);
    let envelope = if extended { ENVELOPE_V2 } else { ENVELOPE };
    let mut check = selectors::with_version(extended, || {
        cfg::RuntimeConfigLoader::new(envelope, posture).check_offline_input(
            path,
            input,
            environment,
            |_| cfg::DEFAULT_STAND_IN,
        )
    });
    for d in &mut check.diagnostics {
        if d.code == "config.unsupported-api-version" {
            d.message = "This apiVersion is unsupported for FlowInstallation.".into();
            d.suggested_action = format!(
                "Set apiVersion to `{}` or `{}`.",
                ENVELOPE.api_version, ENVELOPE_V2.api_version
            );
        }
    }
    let mut errors = Vec::new();
    let mut reason = Error::Invalid;
    if let Some(loaded) = &check.loaded {
        errors = structural(&check, &loaded.config, extended);
        if !errors.is_empty() {
            reason = Error::Incompatible;
        }
        connections(&check, &loaded.config, posture, |error, diagnostic| {
            if errors.is_empty() {
                reason = error;
            }
            errors.push(diagnostic);
        });
    }
    check.diagnostics.extend(errors);
    (envelope, check, reason)
}

fn checked((envelope, check, reason): Inspection) -> Checked {
    let report = check.report_with(envelope.kind, []);
    match check.loaded {
        Some(loaded) if !report.has_errors() => Ok((envelope, loaded, report)),
        _ => Err((reason, report)),
    }
}

fn structural(
    check: &cfg::RuntimeFileCheck<Installation>,
    site: &Installation,
    extended: bool,
) -> Vec<Diagnostic> {
    let mut errors = Vec::new();
    if extended && site.capability_version.is_none() {
        errors.push(check.error_at(
            ENVELOPE.kind,
            "config.missing-key",
            "",
            "FlowInstallation v1alpha2 requires capabilityVersion.",
            "Add capabilityVersion: 2 at the top level.",
        ));
    }
    if site.capability_version.is_none() && site.work_limits.is_some() {
        errors.push(check.error_at_key(
            ENVELOPE.kind,
            "config.invalid-value",
            "/workLimits",
            "workLimits requires capabilityVersion 2.",
            "Remove workLimits or declare capabilityVersion: 2 with compatible provider exports.",
        ));
    }
    for (id, hook) in &site.hooks {
        if hook.predecessor_field.is_some()
            && (site.capability_version.is_none() || hook.action_id.is_some())
        {
            errors.push(check.error_at(
                ENVELOPE.kind, "config.invalid-value", &format!("/hooks/{id}/predecessorField"),
                "Only a record hook with capabilityVersion 2 can select a predecessor.",
                "Omit predecessorField for proposal hooks and installations without capabilityVersion: 2.",
            ));
        }
    }
    let unsupported = |path: &str| {
        check.error_at_key(
            ENVELOPE.kind,
            "config.unknown-key",
            path,
            "This setting is only available in FlowInstallation v1alpha2.",
            "Remove the setting or use the v1alpha2 installation format with capabilityVersion: 2.",
        )
    };
    if !extended {
        for key in check.authored_keys("") {
            if matches!(key, "allowLocalScripts" | "schedules") {
                errors.push(unsupported(&format!("/{key}")));
            }
        }
    } else if site.schedules.len() > MAXIMUM_HOOKS {
        errors.push(check.error_at_key(
            ENVELOPE.kind,
            "config.out-of-range",
            "/schedules",
            "This installation declares too many schedules.",
            format!("Keep at most {MAXIMUM_HOOKS} schedule grants."),
        ));
    }
    for (alias, provider) in &site.providers {
        for (name, grant) in &provider.operations {
            let path = format!("/providers/{alias}/operations/{name}");
            if grant.external()
                && grant.attempt_timeout_milliseconds.get() > MAXIMUM_EXTERNAL_TIMEOUT_MS
            {
                errors.push(check.error_at(
                    ENVELOPE.kind, "config.out-of-range", &format!("{path}/attemptTimeoutMilliseconds"),
                    "The external read attempt timeout is too long.",
                    format!("Set attemptTimeoutMilliseconds to a value from 1 to {MAXIMUM_EXTERNAL_TIMEOUT_MS}."),
                ));
            }
            if extended && grant.variants.is_none() {
                errors.push(check.error_at(
                    ENVELOPE.kind,
                    "config.missing-key",
                    &path,
                    "A v1alpha2 operation requires variants.",
                    "Declare the installed variants under this operation.",
                ));
            }
            if grant
                .variants
                .as_ref()
                .is_some_and(|v| !(1..=MAXIMUM_VARIANTS).contains(&v.len()))
            {
                errors.push(check.error_at(
                    ENVELOPE.kind,
                    "config.out-of-range",
                    &format!("{path}/variants"),
                    "The operation's variant count is outside the allowed range.",
                    format!("Supply between 1 and {MAXIMUM_VARIANTS} installed variants."),
                ));
            }
            if !extended {
                for key in check.authored_keys(&path) {
                    if matches!(key, "maximumConcurrent" | "reconciliationRole") {
                        errors.push(unsupported(&format!("{path}/{key}")));
                    }
                }
            }
            let mut selections = BTreeMap::new();
            for (index, variant) in grant.variants.iter().flatten().enumerate() {
                let settings = format!("{path}/variants/{index}/settings");
                if !check.defers_within(&settings) {
                    let first = *selections.entry(&variant.settings).or_insert(index);
                    if first != index {
                        let mut problem = check.error_at_key(
                            ENVELOPE.kind,
                            "config.duplicate-item",
                            &settings,
                            "Two variants of this operation select the same settings.",
                            "Keep one variant for each distinct set of approved settings.",
                        );
                        check.add_related_at(
                            &mut problem,
                            &format!("{path}/variants/{first}/settings"),
                            "First selection of these settings.",
                        );
                        errors.push(problem);
                    }
                }
                let kind = variant.kind();
                if !extended && !matches!(kind, "register" | "human" | "delivery" | "notification")
                {
                    errors.push(unsupported(&format!("{path}/variants/{index}/{kind}")));
                }
                if let Some(human) = &variant.human {
                    for (id, outcome) in &human.outcomes {
                        let code = format!("{path}/variants/{index}/human/outcomes/{id}/code");
                        if outcome.settlement == crate::human::Settlement::ChangesRequested
                            && !check.defers(&code)
                            && outcome.code.as_str() != "changes-requested"
                        {
                            errors.push(check.error_at(
                                ENVELOPE.kind,
                                "config.invalid-value",
                                &code,
                                "The outcome code does not match the changes-requested settlement.",
                                "Set code to changes-requested for this outcome.",
                            ));
                        }
                    }
                }
            }
            if !grant.valid_token() {
                let token = format!("{path}/tokenRef");
                errors.push(check.error_at(
                    ENVELOPE.kind,
                    "config.invalid-value",
                    if grant.token_ref.is_some() { &token } else { &path },
                    "The operation's tokenRef does not match its selected components.",
                    "Use a tokenRef for product and bearer operations. Omit it for external reads and unauthenticated direct HTTP.",
                ));
            }
        }
    }
    errors
}

// These checks cover declarations only. Resolving a reference and opening a
// connection still require the installed site and its runtime permissions.
fn connections(
    check: &cfg::RuntimeFileCheck<Installation>,
    site: &Installation,
    posture: DeclaredPosture,
    mut report: impl FnMut(Error, Diagnostic),
) {
    let invalid = |path: &str, message: &str, action: &str| {
        check.error_at(ENVELOPE.kind, "config.invalid-value", path, message, action)
    };
    if let Err(problem) = site.secret_providers.check() {
        report(
            Error::Invalid,
            invalid(
                &format!("/{}", problem.field().replace('.', "/")),
                &problem.to_string(),
                "Enable an environment provider or a file provider with an absolute root.",
            ),
        );
    }
    let mut reference = |path: &str, field: &str, value: &cfg::SecretReference| {
        if let Err(problem) = site.secret_providers.check_reference(field, value.as_str()) {
            report(
                Error::Invalid,
                invalid(
                    &format!("{path}/{field}"),
                    &problem.to_string(),
                    "Reference a declared secret provider.",
                ),
            );
        }
    };
    for (alias, provider) in &site.providers {
        let path = format!("/providers/{alias}");
        reference(&path, "contractRef", &provider.contract_ref);
        for (name, grant) in &provider.operations {
            let operation = format!("{path}/operations/{name}");
            if let Some(token) = &grant.token_ref {
                reference(&operation, "tokenRef", token);
            }
            for (index, variant) in grant.variants.iter().flatten().enumerate() {
                let selection = format!("{operation}/variants/{index}");
                if let Some(
                    Delivery::Grant { directory, .. } | Delivery::Message { directory, .. },
                ) = &variant.delivery
                {
                    reference(
                        &format!("{selection}/delivery/directory"),
                        "entriesRef",
                        &directory.entries_ref,
                    );
                }
                if let Some(evidence) = &variant.evidence {
                    reference(
                        &format!("{selection}/evidence"),
                        "jwksRef",
                        &evidence.jwks_ref,
                    );
                }
                if let Some(bundle) = variant
                    .direct_http
                    .as_ref()
                    .and_then(|http| http.ca_bundle_ref.as_ref())
                {
                    reference(&format!("{selection}/directHttp"), "caBundleRef", bundle);
                }
            }
        }
    }
    for (id, hook) in &site.hooks {
        let path = format!("/hooks/{id}");
        reference(&path, "hmacSha256KeyRef", &hook.hmac_sha256_key_ref);
        if let Some(previous) = &hook.previous_hmac_sha256_key_ref {
            reference(&path, "previousHmacSha256KeyRef", previous);
        }
    }
    if let Some(documents) = &site.documents {
        reference("/documents", "contactsRef", &documents.contacts_ref);
    }
    if let Some(publication) = &site.publication {
        reference("/publication", "contactsRef", &publication.contacts_ref);
    }
    for (alias, provider) in &site.providers {
        let path = format!("/providers/{alias}");
        for (name, grant) in &provider.operations {
            for (index, variant) in grant.variants.iter().flatten().enumerate() {
                let cidrs = match (&variant.external, &variant.direct_http) {
                    (Some(external), _) => &external.allowed_private_cidrs,
                    (_, Some(http)) => &http.allowed_private_cidrs,
                    _ => continue,
                };
                let ranges = format!(
                    "{path}/operations/{name}/variants/{index}/{}/allowedPrivateCidrs",
                    variant.kind()
                );
                let problems = cidrs.check_file(&ranges, check, ENVELOPE.kind);
                if !problems.is_empty() {
                    for problem in problems {
                        report(Error::Denied, problem);
                    }
                    continue;
                }
                let Some(config) = &variant.external else {
                    continue;
                };
                let Some(endpoint) = &provider.endpoint else {
                    report(
                        Error::Incompatible,
                        check.error_at(
                            ENVELOPE.kind,
                            "config.missing-key",
                            &path,
                            "An external operation requires a provider endpoint.",
                            "Set endpoint to the approved origin for this provider.",
                        ),
                    );
                    break;
                };
                let endpoint_path = format!("{path}/endpoint");
                if check.defers(&endpoint_path) || check.defers_within(&ranges) {
                    continue;
                }
                if let Err(error) = config.check(endpoint, posture.posture) {
                    report(error, invalid(
                        &endpoint_path,
                        "The endpoint does not meet the external read policy.",
                        "Check the origin, transport and allowed private ranges for this posture.",
                    ));
                    break;
                }
            }
        }
    }
}

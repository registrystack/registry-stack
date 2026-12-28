// SPDX-License-Identifier: Apache-2.0
//! Structural installation checks. Only startup may resolve credentials or
//! open providers. The version and the typed read share one admitted file.
use super::{selectors, Installation, ENVELOPE, ENVELOPE_V2};
use registry_flow::Error;
use registry_platform_config as cfg;
use registry_platform_posture::DeclaredPosture;
use registry_platform_yaml::{Diagnostic, NodeValue, Reader, Report};
use std::path::Path;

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
    }
    for (alias, provider) in &site.providers {
        for (name, grant) in &provider.operations {
            let path = format!("/providers/{alias}/operations/{name}");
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
                .is_some_and(|v| !(1..=128).contains(&v.len()))
            {
                errors.push(check.error_at(
                    ENVELOPE.kind,
                    "config.out-of-range",
                    &format!("{path}/variants"),
                    "The operation's variant count is outside the allowed range.",
                    "Supply between 1 and 128 installed variants.",
                ));
            }
            if !extended {
                for key in check.authored_keys(&path) {
                    if matches!(key, "maximumConcurrent" | "reconciliationRole") {
                        errors.push(unsupported(&format!("{path}/{key}")));
                    }
                }
            }
            for (index, variant) in grant.variants.iter().flatten().enumerate() {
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
    for (alias, provider) in &site.providers {
        let path = format!("/providers/{alias}");
        for (name, grant) in &provider.operations {
            if let Some(token) = &grant.token_ref {
                if let Err(problem) = site
                    .secret_providers
                    .check_reference("tokenRef", token.as_str())
                {
                    report(
                        Error::Invalid,
                        invalid(
                            &format!("{path}/operations/{name}/tokenRef"),
                            &problem.to_string(),
                            "Reference a declared secret provider.",
                        ),
                    );
                }
            }
            for (index, variant) in grant.variants.iter().flatten().enumerate() {
                let Some(config) = &variant.external else {
                    continue;
                };
                let ranges = format!(
                    "{path}/operations/{name}/variants/{index}/external/allowedPrivateCidrs"
                );
                let problems =
                    config
                        .allowed_private_cidrs
                        .check_file(&ranges, check, ENVELOPE.kind);
                if !problems.is_empty() {
                    for problem in problems {
                        report(Error::Denied, problem);
                    }
                    continue;
                }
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

// SPDX-License-Identifier: Apache-2.0
//! Structural installation checks. Only startup may resolve credentials or
//! open providers. The version and the typed read share one admitted file.
use super::{
    selectors, Grant, Installation, Provider, ENVELOPE, ENVELOPE_V2, MAXIMUM_EXTERNAL_TIMEOUT_MS,
};
use crate::delivery::Config as Delivery;
use registry_flow::Error;
use registry_flow_core::target::MAXIMUM_HOOKS;
use registry_platform_config as cfg;
use registry_platform_posture::{DeclaredPosture, Posture};
use registry_platform_yaml::{Diagnostic, Reader, Refusal, Report, ScalarHook, ScalarSite};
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

// A scan with a structural error returns no tree. Capture the literal as
// the reader visits it so another bad field cannot change the version.
struct DeclaredVersion(cfg::RuntimeEnvelope);

impl ScalarHook for DeclaredVersion {
    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        if site.pointer == "/apiVersion" && site.text == ENVELOPE_V2.api_version {
            self.0 = ENVELOPE_V2;
        }
        Ok(None)
    }
}

fn inspect_input(
    path: &Path,
    input: Result<&[u8], cfg::RuntimeConfigError>,
    posture: DeclaredPosture,
    environment: bool,
) -> Inspection {
    let mut version = DeclaredVersion(ENVELOPE);
    if let Ok(bytes) = &input {
        // The loader reports syntax and envelope errors together below.
        let _scan = Reader::new(path.display().to_string())
            .with_hook(&mut version)
            .scan(bytes);
    }
    let envelope = version.0;
    let extended = envelope == ENVELOPE_V2;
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
    // Both installation formats can select capability 2. That capability
    // installs handlers per operation, including in the original envelope.
    let uses_variants = extended || site.capability_version.is_some();
    if uses_variants {
        for handler in site.legacy_handlers() {
            errors.push(check.error_at_key(
                ENVELOPE.kind,
                "config.invalid-value",
                &format!("/{handler}"),
                "This fixed handler is incompatible with capabilityVersion 2.",
                "Remove this section and declare the approved variants on each operation.",
            ));
        }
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
            if uses_variants && grant.variants.is_none() {
                errors.push(check.error_at_key(
                    ENVELOPE.kind,
                    "config.missing-key",
                    &path,
                    "An operation with capabilityVersion 2 requires variants.",
                    "Declare the installed variants under this operation.",
                ));
                // The selected component determines whether a token is required.
                continue;
            }
            if !uses_variants && grant.variants.is_some() {
                errors.push(check.error_at_key(
                    ENVELOPE.kind,
                    "config.invalid-value",
                    &format!("{path}/variants"),
                    "Operation variants require capabilityVersion 2.",
                    "Remove variants or declare capabilityVersion: 2 with compatible provider exports.",
                ));
            }
            if grant
                .variants
                .as_ref()
                .is_some_and(|v| !Grant::VARIANT_COUNT.contains(&v.len()))
            {
                errors.push(check.error_at(
                    ENVELOPE.kind,
                    "config.invalid-value",
                    &format!("{path}/variants"),
                    "An operation must have between 1 and 128 variants when variants are specified.",
                    "Supply one variant for each approved settings tuple, up to 128.",
                ));
                continue;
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

// A provider can serve several operations. Check its URL once against the
// strictest product requirement. External operations have their own policy.
fn service_endpoint(
    provider: &Provider,
    posture: Posture,
    uses_variants: bool,
) -> Result<(), &'static str> {
    // Missing or malformed variant lists already have a structural diagnostic.
    // They cannot tell us whether this operation uses a product client.
    let grants = provider
        .operations
        .values()
        .filter(|grant| match &grant.variants {
            Some(variants) => Grant::VARIANT_COUNT.contains(&variants.len()),
            None => !uses_variants,
        });
    if !provider.operations.is_empty() && grants.clone().all(|g| g.external() || g.direct()) {
        return Ok(());
    }
    let url = provider.service_endpoint().map_err(|_invalid_service_endpoint| {
        "Use an HTTPS service URL or HTTP on numeric loopback. Remove query strings and fragments and use a nonzero port."
    })?;
    for variant in grants.flat_map(|g| g.variants.iter().flatten()) {
        if posture == Posture::Production
            && (variant.evidence.is_some() || variant.adapter.is_some())
            && url.scheme() != "https"
        {
            return Err("Use HTTPS for Evidence and Adapter in production.");
        }
        if let Some(pin) = &variant.function {
            crate::function::gateway(url.clone(), pin).map_err(|_invalid_gateway_origin| {
                "Use the Session gateway's numeric loopback origin without a path, query or fragment."
            })?;
        }
    }
    Ok(())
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
                    Delivery::Grant {
                        directory: Some(directory),
                        ..
                    }
                    | Delivery::Message {
                        directory: Some(directory),
                        ..
                    },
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
        let endpoint_path = format!("{path}/endpoint");
        let endpoint = provider
            .endpoint
            .as_ref()
            .filter(|_| !check.defers(&endpoint_path));
        let insecure = |action: &str| {
            check.error_at(
                ENVELOPE.kind,
                "flow.runtime.insecure-url",
                &endpoint_path,
                "The endpoint does not meet the installed operation's transport policy.",
                action,
            )
        };
        if endpoint.is_some() {
            if let Err(fix) =
                service_endpoint(provider, posture.posture, site.capability_version.is_some())
            {
                report(Error::Denied, insecure(fix));
            }
        }
        for (name, grant) in &provider.operations {
            for (index, variant) in grant.variants.iter().flatten().enumerate() {
                if posture.posture == Posture::Production
                    && variant
                        .evidence
                        .as_ref()
                        .is_some_and(|config| config.local_assurance())
                {
                    let field = format!(
                        "{path}/operations/{name}/variants/{index}/evidence/assuranceProfile"
                    );
                    if !check.defers(&field) {
                        report(Error::Incompatible, invalid(
                            &field,
                            "The local Evidence assurance profile requires development posture.",
                            "Choose the approved production or evidence-grade assurance profile.",
                        ));
                    }
                }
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
                if let (Some(http), Some(url)) = (&variant.direct_http, endpoint) {
                    if http.protected()
                        && (!url.is_https()
                            || (!check.defers_within(&ranges)
                                && http.check_origin(&url.to_url()).is_err()))
                    {
                        report(Error::Denied, insecure(
                            "Use a fixed HTTPS origin permitted by the direct HTTP network and allowed private ranges.",
                        ));
                    }
                }
                let Some(config) = &variant.external else {
                    continue;
                };
                let Some(endpoint) = &provider.endpoint else {
                    report(
                        Error::Incompatible,
                        check.error_at_key(
                            ENVELOPE.kind,
                            "config.missing-key",
                            &path,
                            "An external operation requires a provider endpoint.",
                            "Set endpoint to the approved origin for this provider.",
                        ),
                    );
                    break;
                };
                if check.defers(&endpoint_path) || check.defers_within(&ranges) {
                    continue;
                }
                if let Err(error) = config.check(endpoint, posture.posture) {
                    report(error, check.error_at(
                        ENVELOPE.kind,
                        "flow.installation.external-endpoint",
                        &endpoint_path,
                        "The endpoint does not meet the external read policy.",
                        "Use an approved origin without a path, query or fragment. Check the transport and allowed private ranges for this posture.",
                    ));
                    break;
                }
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{
    fields::{field_name, qualified, selection},
    native, Diagnostic, CALL_SETTINGS,
};
use registry_platform_yaml::{local_id_collision_diagnostics, AuthoredId, Document, Severity};
use std::collections::BTreeSet;

/// Read one bounded strict JSON document. The shared reader checks the
/// envelope before the body and preserves source locations for diagnostics.
pub fn read(bytes: &[u8]) -> Result<Target, Errors> {
    let decoded = native::decode::<Target>("target.json", bytes, &FORMAT).map_err(redact)?;
    let target = decoded.value;
    let doc = decoded.document;
    let mut errors = Vec::new();
    let mut check = |valid: bool, path: &str, fix: &str| {
        if !valid {
            errors.push(Diagnostic::from(doc.diagnostic_at_value(
                Severity::Error,
                "flow.target.invalid",
                path,
                "The target is outside the supported installation format.",
                fix,
            )));
        }
    };
    let refresh = "Ask the operator to export a fresh, service-specific target.";
    check(
        selection(&target.build)
            && target.build.split('.').count() == 3
            && target
                .build
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())),
        "/build",
        "Use the host build number with three numeric components.",
    );
    check(
        !target.project_versions.is_empty(),
        "/projectVersions",
        "Include at least one supported project version.",
    );
    check(
        target.providers.len() <= MAXIMUM_PROVIDERS,
        "/providers",
        refresh,
    );
    check(
        target.schedules.len() <= MAXIMUM_HOOKS,
        "/schedules",
        refresh,
    );
    check(target.hooks.len() <= MAXIMUM_HOOKS, "/hooks", refresh);
    check(
        target.caller_roles.len() <= MAXIMUM_ROLES,
        "/callerRoles",
        refresh,
    );
    check(
        target.unresolved.len() <= MAXIMUM_UNRESOLVED,
        "/unresolved",
        refresh,
    );
    check(
        target.capabilities.capability_version.get() == 2
            || target.capabilities.work.is_none()
                && target.capabilities.execution.is_none()
                && target.schedules.is_empty()
                && !target.capabilities.controls.contains(&Control::LocalScript),
        "/capabilities",
        "Omit the extended limits for the scalar capability version.",
    );
    let mut identities = BTreeSet::new();
    for (alias, provider) in &target.providers {
        let path = format!("/providers/{alias}");
        check(
            qualified(&provider.provider) && identities.insert(&provider.provider),
            &format!("{path}/provider"),
            "Give each alias a distinct, qualified provider identity.",
        );
        check(
            provider.operations.len() <= MAXIMUM_OPERATIONS,
            &format!("{path}/operations"),
            refresh,
        );
        for (name, grant) in &provider.operations {
            let path = format!("{path}/operations/{name}/variants");
            let mut tuples = BTreeSet::new();
            check(
                (1..=MAXIMUM_VARIANTS).contains(&grant.variants.len()),
                &path,
                "Include one to 128 approved settings tuples.",
            );
            for (i, variant) in grant.variants.iter().enumerate() {
                let path = format!("{path}/{i}");
                check(
                    variant
                        .settings
                        .iter()
                        .all(|(k, v)| CALL_SETTINGS.contains(&k.as_str()) && selection(v))
                        && tuples.insert(&variant.settings),
                    &format!("{path}/settings"),
                    "Use a unique, complete selection of supported settings.",
                );
                check(
                    variant
                        .permitted_deadline_seconds
                        .as_ref()
                        .is_none_or(|d| (1..=128).contains(&d.len()) && variant.owner_expiry),
                    &format!("{path}/permittedDeadlineSeconds"),
                    "Select one to 128 durations accepted by the expiry handler.",
                );
            }
        }
    }
    for (process, hook) in &target.hooks {
        let path = format!("/hooks/{process}");
        check(
            target.providers.contains_key(&hook.provider),
            &format!("{path}/provider"),
            "Choose a provider offered by this installation.",
        );
        check(
            selection(&hook.version),
            &format!("{path}/version"),
            "Use the installed event version.",
        );
        check(
            hook.fields.len() <= MAXIMUM_FIELDS && hook.fields.iter().all(|f| field_name(f)),
            &format!("{path}/fields"),
            "Include only permitted projected field names.",
        );
    }
    for (i, gap) in target.unresolved.iter().enumerate() {
        let p = gap
            .provider
            .as_ref()
            .and_then(|id| target.providers.get(id));
        let valid = match gap.scope {
            Scope::Installation => {
                gap.process.is_none() && gap.provider.is_none() && gap.operation.is_none()
            }
            Scope::Process => {
                gap.process.is_some() && gap.provider.is_none() && gap.operation.is_none()
            }
            Scope::Provider => gap.process.is_none() && p.is_some() && gap.operation.is_none(),
            Scope::Operation => {
                gap.process.is_none()
                    && p.zip(gap.operation.as_ref())
                        .is_some_and(|(p, op)| p.operations.contains_key(op))
            }
        };
        check(
            valid,
            &format!("/unresolved/{i}"),
            "Use one scope and its matching service identifiers.",
        );
    }
    collisions(&doc, "/providers", &target.providers, &mut errors);
    collisions(&doc, "/hooks", &target.hooks, &mut errors);
    for (alias, p) in &target.providers {
        collisions(
            &doc,
            &format!("/providers/{alias}/operations"),
            &p.operations,
            &mut errors,
        );
    }
    if !errors.is_empty() {
        let report = doc.report_with(errors.into_iter().map(|e| *e.finding));
        return Err(report
            .into_diagnostics()
            .into_iter()
            .map(Diagnostic::from)
            .collect());
    }
    Ok(target)
}

fn collisions<T>(doc: &Document, path: &str, entries: &BTreeMap<LocalId, T>, errors: &mut Errors) {
    let paths = entries
        .keys()
        .map(|n| format!("{path}/{n}"))
        .collect::<Vec<_>>();
    let ids = entries
        .keys()
        .zip(&paths)
        .map(|(n, p)| AuthoredId::at_key(n, p))
        .collect::<Vec<_>>();
    errors.extend(
        local_id_collision_diagnostics(doc, "flow.target.ambiguous-id", &ids)
            .into_iter()
            .map(Diagnostic::from),
    );
}

// Unknown map keys and expressions can themselves contain private material.
// Keep the diagnostic code and source position without copying those bytes.
fn redact(mut errors: Errors) -> Errors {
    for d in &mut errors {
        d.finding.artifact = Some(KIND.into());
        d.object_id = KIND.into();
        if matches!(
            d.code.as_str(),
            "config.unknown-key"
                | "config.invalid-id"
                | "config.substitution-not-allowed"
                | "yaml.duplicate-key"
        ) || d
            .path
            .split('/')
            .any(|s| !s.is_empty() && !field_name(s) && s.parse::<usize>().is_err())
        {
            d.finding.path.clear();
            d.field.clear();
            d.finding.related.clear();
            d.finding.message = "The target contains an invalid or repeated member.".into();
            d.finding.suggested_action = "Use the original target exported by the operator.".into();
        }
    }
    errors
}

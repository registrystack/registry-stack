// SPDX-License-Identifier: Apache-2.0
//! Operator-only catalogue entry points. Both use the trusted installation
//! loader and the same public-document resolver. Neither opens an owner client.
use super::{cfg, declared, Error, Path, Provider, Result, Site, Value};
use crate::installation::target::{failure, snapshot, write_new, ExportError};
use cfg::service_roles::{read_service_roles, ServiceRoles};
use serde_json::json;

impl Site {
    fn public_export(&self, provider: &Provider) -> Result<Vec<u8>> {
        self.resolver
            .resolve_public_document_reference(&provider.contract_ref)
            .map(|v| v.expose_secret().to_vec())
            .map_err(crate::unavailable_reference)
    }
}

// A parser diagnostic may name arbitrary input keys or include their values.
// Retain only known operator field names under validated local identifiers.
fn invalid_installation(error: Error, problem: Option<super::Diagnostic>) -> ExportError {
    let Some(problem) = problem else {
        return failure(error, "/installation");
    };
    if matches!(
        (problem.code.as_str(), problem.path.as_str()),
        ("config.retired-api-version", "/apiVersion")
            | ("config.removed-key", "/capabilityVersion")
    ) {
        return ExportError {
            error,
            diagnostic: Box::new(problem),
        };
    }
    let path = problem.path.as_str();
    let keys = path.split('/').collect::<Vec<_>>();
    let local = |s: &str| registry_platform_yaml::LocalId::new(s).is_ok();
    let known = match keys.as_slice() {
        ["", "apiVersion" | "kind" | "schedules" | "allowLocalScripts"] => true,
        ["", "providers", id, "expectedDigest" | "provider" | "contractRef" | "endpoint" | "audience"] => {
            local(id)
        }
        ["", "providers", id, "operations", name]
        | ["", "providers", id, "operations", name, "profile"
        | "role"
        | "tokenRef"
        | "privateKeyJwt"
        | "attemptTimeoutMilliseconds"
        | "variants"] => local(id) && local(name),
        ["", "providers", id, "operations", name, "privateKeyJwt", "tokenEndpoint"
        | "clientIdRef"
        | "clientAssertionKeyRef"
        | "clientAssertionAudience"
        | "resource"
        | "scopes"] => local(id) && local(name),
        ["", "hooks", id, "provider"
        | "source"
        | "eventType"
        | "schema"
        | "replaySeconds"
        | "objectType"
        | "actionId"
        | "predecessorField"
        | "projection"
        | "hmacSha256KeyRef"
        | "previousHmacSha256KeyRef"] => local(id),
        _ => false,
    };
    let mut error = failure(error, if known { path } else { "/installation" });
    if known && problem.code == "flow.runtime.insecure-url" {
        error.diagnostic.message = problem.message;
        error.diagnostic.suggested_action = problem.suggested_action;
    }
    error.diagnostic.source = problem.source;
    error
}

fn approved_site(
    posture: Option<&str>,
    installation: &Path,
    service: &Path,
) -> std::result::Result<(Site, ServiceRoles), ExportError> {
    let posture =
        declared(posture).map_err(|_invalid_posture| failure(Error::Invalid, "/posture"))?;
    cfg::require_trusted_runtime_path(service, posture.posture)
        .map_err(|_untrusted_service_path| failure(Error::Invalid, "/service"))?;
    let roles = read_service_roles(service)
        .map_err(|_private_role_diagnostics| failure(Error::Invalid, "/service/roles"))?;
    let mut problem = None;
    let site = Site::load(installation, posture, &mut problem)
        .map_err(|error| invalid_installation(error, problem))?;
    let providers = &site.config.secret_providers;
    for (process, hook) in &site.config.hooks {
        hook.check_projection(process)?;
        for (field, reference) in [
            ("hmacSha256KeyRef", Some(&hook.hmac_sha256_key_ref)),
            (
                "previousHmacSha256KeyRef",
                hook.previous_hmac_sha256_key_ref.as_ref(),
            ),
        ] {
            if let Some(reference) = reference {
                providers
                    .check_reference("hmacSha256KeyRef", reference.as_str())
                    .map_err(|_invalid_key_reference| {
                        failure(Error::Invalid, &format!("/hooks/{process}/{field}"))
                    })?;
            }
        }
    }
    Ok((site, roles))
}

/// Export approved authoring choices before a process exists.
pub fn catalogue(posture: Option<&str>, installation: &Path, service: &Path) -> Result<Value> {
    catalogue_with_diagnostic(posture, installation, service, &mut None)
}

pub fn catalogue_with_diagnostic(
    posture: Option<&str>,
    installation: &Path,
    service: &Path,
    diagnostic: &mut Option<super::Diagnostic>,
) -> Result<Value> {
    let (site, roles) = approved_site(posture, installation, service).map_err(|e| {
        *diagnostic = Some(*e.diagnostic);
        e.error
    })?;
    site.config.catalogue_with_diagnostic(
        &roles,
        |provider| site.public_export(provider),
        diagnostic,
    )
}

/// Write a new snapshot. Only the build and effective installation revision
/// are echoed. The full snapshot stays in the operator's private destination.
pub fn catalogue_target(
    posture: Option<&str>,
    installation: &Path,
    service: &Path,
    destination: &Path,
) -> std::result::Result<Value, ExportError> {
    let (site, roles) = approved_site(posture, installation, service)?;
    let target = snapshot(&site.config, &roles, &site.revision, |provider| {
        site.public_export(provider)
    })?;
    write_new(destination, &target)?;
    Ok(json!({"build": target.build(), "installationRevision": target.installation_revision()}))
}

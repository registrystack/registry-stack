// SPDX-License-Identifier: Apache-2.0

//! `documentsctl provision`: the shared command over the Document Store's
//! runtime file. The file's two database URLs name the roles, the database
//! and both passwords, so nothing is written twice.

use std::path::Path;

use registry_documents::config::{startup_report_with_posture, RuntimeConfig};
use registry_documents_core::DOCUMENTS_RUNTIME_KIND;
use registry_platform_config::{DatabaseMember, PostureReport, SecretError};
use registry_platform_provision::{
    provision_transport, read_ca_bundle, secret_refusal, secret_refusal_code, url_not_text_refusal,
    ProductDatabase, ProvisionInput, SchemaLayout,
};
use registry_platform_yaml::Diagnostic;
use zeroize::Zeroizing;

/// The Document Store keeps its tables in `public`. `provision` gives the
/// migration role USAGE and CREATE on it and the runtime role USAGE, directly.
/// It needs no extension.
fn product() -> ProductDatabase {
    ProductDatabase {
        product: "documents",
        layout: SchemaLayout::PublicForMigration,
        btree_gist: false,
        spatial: None,
    }
}

fn refused(code: &str, path: &str, message: String, action: &str) -> Box<Diagnostic> {
    let mut diagnostic = Diagnostic::error(code, path, message, action);
    diagnostic.artifact = Some(DOCUMENTS_RUNTIME_KIND.to_owned());
    Box::new(diagnostic)
}

/// A shared provision refusal, as a finding about the runtime file.
fn in_runtime_file(mut diagnostic: Diagnostic) -> Vec<Diagnostic> {
    diagnostic.artifact = Some(DOCUMENTS_RUNTIME_KIND.to_owned());
    vec![diagnostic]
}

/// The shared refusal of a database member's secret or public document.
fn secret_refused(member: DatabaseMember, error: &SecretError) -> Vec<Diagnostic> {
    in_runtime_file(secret_refusal("database", member, error))
}

/// Reads the runtime file exactly as `apply` does and resolves the two
/// database URLs and the CA behind `database.caBundleRef`.
pub(crate) fn load(
    path: &Path,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<ProvisionInput, Vec<Diagnostic>> {
    let refuse = |code: &str, path: &str, message: String, action: &str| {
        vec![*refused(code, path, message, action)]
    };
    let absolute = std::path::absolute(path).map_err(|_| {
        refuse(
            "config.unresolvable",
            "arguments",
            "the --runtime-config path could not be resolved against the working directory"
                .to_owned(),
            "Pass --runtime-config as a path that exists.",
        )
    })?;
    let config = RuntimeConfig::load_with_posture(&absolute, declared).map_err(|error| {
        match startup_report_with_posture(&absolute, &error, declared) {
            Some(report) => report.into_diagnostics(),
            None => refuse(
                "config.refused",
                "",
                error.to_string(),
                "Correct the runtime file, then run provision again.",
            ),
        }
    })?;
    let secrets = config
        .secret_providers
        .resolver(config.development.as_ref())
        .map_err(|error| {
            refuse(
                secret_refusal_code(&error),
                "/secretProviders",
                error.to_string(),
                error.suggested_action(),
            )
        })?;
    let resolve = |member: DatabaseMember, reference: &str| {
        member
            .read(&secrets, reference)
            .map_err(|error| secret_refused(member, &error))
    };
    let url = |member: DatabaseMember, reference: &str| {
        let secret = resolve(member, reference)?;
        std::str::from_utf8(secret.expose_secret())
            .map(|text| Zeroizing::new(text.trim().to_owned()))
            .map_err(|_| in_runtime_file(url_not_text_refusal("database", member)))
    };
    let migration_url = url(
        DatabaseMember::MigrationUrl,
        &config.database.migration_url_ref,
    )?;
    let runtime_url = url(DatabaseMember::RuntimeUrl, &config.database.runtime_url_ref)?;
    let ca_pem = config
        .database
        .ca_bundle_ref
        .as_deref()
        .map(|reference| {
            read_ca_bundle(&secrets, "database", reference)
                .map_err(|refused| in_runtime_file(*refused))
        })
        .transpose()?;
    Ok(ProvisionInput {
        product: product(),
        migration_url,
        runtime_url,
        ca_pem,
        transport: provision_transport(&config.database.as_database_config()),
        explicit_settings: config
            .posture
            .as_ref()
            .map(PostureReport::explicit_setting_notices)
            .unwrap_or_default(),
    })
}

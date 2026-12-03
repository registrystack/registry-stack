// SPDX-License-Identifier: Apache-2.0

//! `adapterctl provision`: the shared command over the Adapter's runtime
//! file. The file's two database URLs name the roles, the database and both
//! passwords, so nothing is written twice.

use std::path::Path;

use registry_adapter_core::{
    AdapterRuntimeConfig, ADAPTER_FACADE_REMOVED_KEYS, ADAPTER_RUNTIME_API_VERSION,
    ADAPTER_RUNTIME_KIND,
};
use registry_platform_config::{
    DatabaseMember, DeclaredPosture, RuntimeConfigLoader, RuntimeEnvelope, SecretError,
    SecretProvider, SecretResolver,
};
use registry_platform_provision::{
    provision_transport, read_ca_bundle, secret_refusal, secret_refusal_code, url_not_text_refusal,
    ProductDatabase, ProvisionInput, SchemaLayout,
};
use registry_platform_yaml::Diagnostic;
use zeroize::Zeroizing;

/// The Adapter keeps its tables in the schema on the migration role's search
/// path, handed to the migration role, and needs no extension.
fn product() -> ProductDatabase {
    ProductDatabase {
        product: "adapter",
        layout: SchemaLayout::PublicForMigration,
        btree_gist: false,
        spatial: None,
    }
}

fn refused(code: &str, path: &str, message: String, action: &str) -> Box<Diagnostic> {
    let mut diagnostic = Diagnostic::error(code, path, message, action);
    diagnostic.artifact = Some(ADAPTER_RUNTIME_KIND.to_owned());
    Box::new(diagnostic)
}

/// A shared provision refusal, as a finding about the runtime file.
fn in_runtime_file(mut diagnostic: Diagnostic) -> Vec<Diagnostic> {
    diagnostic.artifact = Some(ADAPTER_RUNTIME_KIND.to_owned());
    vec![diagnostic]
}

/// The shared refusal of a database member's secret or public document.
fn secret_refused(member: DatabaseMember, error: &SecretError) -> Vec<Diagnostic> {
    in_runtime_file(secret_refusal("database", member, error))
}

/// Reads the runtime file exactly as `adapter serve` does and resolves the
/// two database URLs and the CA behind `database.caBundleRef`.
pub(crate) fn load(
    path: &Path,
    declared: DeclaredPosture,
) -> Result<ProvisionInput, Vec<Diagnostic>> {
    let refuse = |code: &str, path: &str, message: String, action: &str| {
        vec![*refused(code, path, message, action)]
    };
    let absolute = std::fs::canonicalize(path).map_err(|_| {
        refuse(
            "config.unresolvable",
            "arguments",
            "the --runtime-config path could not be read".to_owned(),
            "Pass --runtime-config as a path to the runtime file.",
        )
    })?;
    let loaded = RuntimeConfigLoader::new(
        RuntimeEnvelope {
            api_version: ADAPTER_RUNTIME_API_VERSION,
            kind: ADAPTER_RUNTIME_KIND,
        },
        declared,
    )
    .removed_keys(ADAPTER_FACADE_REMOVED_KEYS)
    .load::<AdapterRuntimeConfig>(&absolute)
    .map_err(|error| error.diagnostics().to_vec())?;
    let explicit_settings = loaded.posture.explicit_setting_notices();
    let config = loaded.config;
    let secrets = match config.secret_providers.as_ref() {
        Some(providers) => providers.resolver(loaded.development.as_ref()),
        None => SecretResolver::new([SecretProvider::Environment], ""),
    }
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
        transport: provision_transport(&config.database),
        explicit_settings,
    })
}

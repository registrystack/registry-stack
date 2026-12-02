// SPDX-License-Identifier: Apache-2.0
//! `caseworkctl provision`: creates the migration and runtime roles and the
//! database from the two URLs in the runtime file, so each credential is
//! written once. The shared command owns the flags, the plan and the report.

use std::path::Path;
use std::process::ExitCode;

use registry_casework::RuntimeConfig;
use registry_platform_config::{DatabaseMember, DeclaredPosture, SecretError, SecretResolver};
use registry_platform_provision::cli::OutputFormat;
use registry_platform_provision::{
    provision_transport, run_provision, secret_refusal, secret_refusal_code, ProductDatabase,
    ProvisionArgs, ProvisionInput, SchemaLayout,
};
use registry_platform_yaml::Diagnostic;
use zeroize::Zeroizing;

/// Runs the command with this tool's global `--format`.
pub(crate) fn run(args: ProvisionArgs, json: bool, declared: DeclaredPosture) -> ExitCode {
    let format = if json {
        OutputFormat::Json
    } else {
        OutputFormat::Human
    };
    run_provision(
        "caseworkctl",
        registry_platform_buildinfo::DISPLAY_VERSION,
        &args,
        format,
        declared,
        |path| load(path, declared),
    )
}

fn load(path: &Path, declared: DeclaredPosture) -> Result<ProvisionInput, Vec<Diagnostic>> {
    let config = RuntimeConfig::load(path, declared).map_err(|error| {
        if let Some(diagnostics) = error.load_diagnostics().filter(|items| !items.is_empty()) {
            return diagnostics.to_vec();
        }
        vec![Diagnostic::error(
            error.code(),
            format!("runtime.yaml:{}", error.pointer()),
            "The runtime configuration was refused.",
            error.suggested_action(),
        )]
    })?;
    let development = config.development;
    let explicit_settings = config.posture.explicit_setting_notices();
    let config = config.config;
    let secrets = config
        .secret_providers
        .resolver(development.as_ref())
        .map_err(|error| {
            vec![Diagnostic::error(
                secret_refusal_code(&error),
                "/secretProviders",
                error.to_string(),
                error.suggested_action(),
            )]
        })?;
    let database = &config.database;
    let migration_url = text_secret(
        &secrets,
        DatabaseMember::MigrationUrl,
        &database.migration_url_ref,
    )?;
    let runtime_url = text_secret(
        &secrets,
        DatabaseMember::RuntimeUrl,
        &database.runtime_url_ref,
    )?;
    let ca_pem = database
        .ca_bundle_ref
        .as_deref()
        .map(|reference| {
            DatabaseMember::CaBundle
                .read(&secrets, reference)
                .map(|secret| secret.expose_secret().to_vec())
                .map_err(|error| vec![secret_refusal("database", DatabaseMember::CaBundle, &error)])
        })
        .transpose()?;
    Ok(ProvisionInput {
        product: ProductDatabase {
            product: "casework",
            layout: SchemaLayout::PublicForMigration,
            btree_gist: false,
            spatial: None,
        },
        migration_url,
        runtime_url,
        ca_pem,
        transport: provision_transport(database),
        explicit_settings,
    })
}

fn text_secret(
    secrets: &SecretResolver,
    member: DatabaseMember,
    reference: &str,
) -> Result<Zeroizing<String>, Vec<Diagnostic>> {
    let refused = |error: &SecretError| vec![secret_refusal("database", member, error)];
    let secret = member
        .read(secrets, reference)
        .map_err(|error| refused(&error))?;
    let text = std::str::from_utf8(secret.expose_secret())
        .map_err(|_| refused(&SecretError::InvalidValue))?;
    Ok(Zeroizing::new(text.to_owned()))
}

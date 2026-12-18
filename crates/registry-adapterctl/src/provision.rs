// SPDX-License-Identifier: Apache-2.0

//! `adapterctl provision`: the shared command over the Adapter's runtime
//! file. The file's two database URLs name the roles, the database and both
//! passwords, so nothing is written twice. A runtime file without a
//! `database` block keeps no state in PostgreSQL, so there is nothing to
//! provision. Given the project the deployment serves (`PROJECT`) or the
//! payment configuration it hosts (`--payments-config`), provision applies
//! the rule `adapter serve` applies
//! ([`registry_adapter_core::database_use`]): a declared block that the
//! deployment does not use is not provisioned either.

use std::path::{Path, PathBuf};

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

/// `adapterctl provision`: the shared arguments, plus what the deployment
/// is served with, so provision decides as `adapter serve` decides.
#[derive(Debug, clap::Args)]
pub struct ProvisionCommandArgs {
    #[command(flatten)]
    pub shared: registry_platform_provision::ProvisionArgs,
    /// Adapter project the deployment serves, as `adapterctl check` takes
    /// it: its directory or its `project.yaml`. With it, a declared
    /// database is provisioned only when the project serves a write or the
    /// deployment hosts payments. Without it and without
    /// `--payments-config`, the declared database is provisioned.
    #[arg(value_name = "PROJECT")]
    pub project: Option<PathBuf>,
    /// Payment configuration the deployment is served with, the file
    /// `adapter serve --payments-config` reads. A payment host keeps state
    /// in the runtime's database.
    #[arg(long, value_name = "FILE")]
    pub payments_config: Option<PathBuf>,
}

/// What `adapterctl provision` tells a reader whose runtime file declares a
/// database the deployment does not use.
pub(crate) const DATABASE_UNUSED: &str = "adapterctl provision: nothing to provision. \
The runtime configuration declares a database, but the project serves no write and no \
payment configuration was given, so adapter serve never connects to it. A deployment served \
with --payments-config uses it: pass the same --payments-config to provision it.";

/// What `load` found to provision.
pub(crate) enum Provisioned {
    /// The database to create, with its roles.
    Database(ProvisionInput),
    /// Nothing, for the reason given.
    Nothing(&'static str),
}

/// What `adapterctl provision` tells a reader whose runtime file declares no
/// database.
pub(crate) const NOTHING_TO_PROVISION: &str = "adapterctl provision: nothing to provision. \
The runtime configuration declares no database, so this deployment keeps no state in \
PostgreSQL. A deployment that serves a write or hosts payments needs a database block.";

/// Reads the runtime file exactly as `adapter serve` does and resolves the
/// two database URLs and the CA behind `database.caBundleRef`. Nothing to
/// provision when the file declares no database or, given `needs`, when the
/// deployment does not use the one it declares.
///
/// # Errors
///
/// The findings about the runtime file, including the refusal
/// `adapter serve` gives a deployment that keeps state without a database.
pub(crate) fn load(
    path: &Path,
    declared: DeclaredPosture,
    needs: Option<registry_adapter_core::StateNeeds>,
) -> Result<Provisioned, Vec<Diagnostic>> {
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
    let database = match needs {
        None => config.database.as_ref(),
        Some(needs) => match registry_adapter_core::database_use(config.database.as_ref(), needs) {
            Err(required) => return Err(in_runtime_file(required.diagnostic())),
            Ok(registry_adapter_core::DatabaseUse::DeclaredUnused) => {
                return Ok(Provisioned::Nothing(DATABASE_UNUSED));
            }
            Ok(decided) => decided.used(),
        },
    };
    let Some(database) = database else {
        return Ok(Provisioned::Nothing(NOTHING_TO_PROVISION));
    };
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
    let migration_url = url(DatabaseMember::MigrationUrl, &database.migration_url_ref)?;
    let runtime_url = url(DatabaseMember::RuntimeUrl, &database.runtime_url_ref)?;
    let ca_pem = database
        .ca_bundle_ref
        .as_deref()
        .map(|reference| {
            read_ca_bundle(&secrets, "database", reference)
                .map_err(|refused| in_runtime_file(*refused))
        })
        .transpose()?;
    Ok(Provisioned::Database(ProvisionInput {
        product: product(),
        migration_url,
        runtime_url,
        ca_pem,
        transport: provision_transport(&database.as_database_config()),
        explicit_settings,
    }))
}

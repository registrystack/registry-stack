// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use registry_adapter::engine::job_sources::{job_runtime_diagnostic, JobRuntimeConfig};
use registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND;
use registry_platform_config::{DatabaseMember, DeclaredPosture, SecretError};
use registry_platform_provision::{
    provision_transport, read_ca_bundle, secret_refusal, secret_refusal_code, url_not_text_refusal,
    ProductDatabase, ProvisionInput, SchemaLayout,
};
use registry_platform_yaml::{Diagnostic, SecretReference, Source};
use zeroize::Zeroizing;

pub(crate) fn load(
    path: &Path,
    declared: DeclaredPosture,
) -> Result<ProvisionInput, Vec<Diagnostic>> {
    let diagnostic = |path: &str, message: String, action: &str| {
        let mut diagnostic = Diagnostic::error("config.refused", path, message, action);
        diagnostic.artifact = Some(ADAPTER_JOB_RUNTIME_KIND.to_owned());
        diagnostic
    };
    // Joining preserves literal dot segments for the trusted loader to refuse.
    let absolute = if path.is_absolute() || path.as_os_str().is_empty() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| {
                vec![diagnostic(
                    "",
                    "the current directory could not be read".to_owned(),
                    "Pass an absolute runtime configuration path.",
                )]
            })?
            .join(path)
    };
    let path_as_given = path.display().to_string();
    let in_file = |mut diagnostic: Diagnostic| {
        diagnostic.artifact = Some(ADAPTER_JOB_RUNTIME_KIND.to_owned());
        diagnostic.source = Some(Source {
            file: path_as_given.to_owned(),
            line: None,
            column: None,
        });
        vec![diagnostic]
    };
    let refuse =
        |path: &str, message: String, action: &str| in_file(diagnostic(path, message, action));
    let runtime = JobRuntimeConfig::load_trusted(&absolute, declared).map_err(|error| {
        error
            .diagnostics()
            .iter()
            .cloned()
            .map(job_runtime_diagnostic)
            .map(|mut diagnostic| {
                if let Some(source) = &mut diagnostic.source {
                    source.file.clone_from(&path_as_given);
                }
                diagnostic
            })
            .collect::<Vec<_>>()
    })?;
    let store = runtime.store.as_ref().ok_or_else(|| {
        refuse(
            "/store",
            "the runtime config has no job store".to_owned(),
            "Add a store block to the job runtime config.",
        )
    })?;
    let migration = store.migration_url_ref.as_ref().ok_or_else(|| {
        refuse(
            "/store/migrationUrlRef",
            "the job store has no migration URL reference".to_owned(),
            "Set store.migrationUrlRef to the migration role's PostgreSQL URL secret.",
        )
    })?;
    let resolver = runtime.secret_resolver().map_err(|error| {
        in_file(Diagnostic::error(
            secret_refusal_code(&error),
            "/secretProviders",
            error.to_string(),
            error.suggested_action(),
        ))
    })?;
    let secret_refused = |member: DatabaseMember, error: &SecretError| {
        in_file(secret_refusal("store", member, error))
    };
    let resolve = |member: DatabaseMember, reference: &SecretReference| {
        member
            .read(&resolver, reference.as_str())
            .map_err(|error| secret_refused(member, &error))
    };
    let url = |member: DatabaseMember, reference: &SecretReference| {
        let secret = resolve(member, reference)?;
        std::str::from_utf8(secret.expose_secret())
            .map(|text| Zeroizing::new(text.trim().to_owned()))
            .map_err(|_| in_file(url_not_text_refusal("store", member)))
    };
    Ok(ProvisionInput {
        product: ProductDatabase {
            product: "adapter-job",
            layout: SchemaLayout::PublicForMigration,
            btree_gist: false,
            spatial: None,
        },
        migration_url: url(DatabaseMember::MigrationUrl, migration)?,
        runtime_url: url(DatabaseMember::RuntimeUrl, &store.runtime_url_ref)?,
        ca_pem: store
            .ca_bundle_ref
            .as_ref()
            .map(|reference| {
                read_ca_bundle(&resolver, "store", reference.as_str())
                    .map_err(|refused| in_file(*refused))
            })
            .transpose()?,
        transport: provision_transport(&store.database_config()),
        explicit_settings: runtime.posture.explicit_setting_notices(),
    })
}

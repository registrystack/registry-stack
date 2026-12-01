// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use registry_adapter::engine::job_sources::{job_runtime_diagnostic, JobRuntimeConfig};
use registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND;
use registry_platform_config::{describe_secret_failure, DeclaredPosture};
use registry_platform_provision::{
    provision_transport, ProductDatabase, ProvisionInput, SchemaLayout,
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
    let refuse = |path: &str, message: String, action: &str| {
        let mut diagnostic = diagnostic(path, message, action);
        diagnostic.source = Some(Source {
            file: path_as_given.to_owned(),
            line: None,
            column: None,
        });
        vec![diagnostic]
    };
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
        refuse(
            "/secretProviders",
            error.to_string(),
            error.suggested_action(),
        )
    })?;
    let resolve = |member: &str, reference: &SecretReference| {
        // The CA bundle is a public document; the URLs are secrets.
        let read = if member == "caBundleRef" {
            resolver.resolve_public_document(reference.as_str())
        } else {
            resolver.resolve(reference.as_str())
        };
        read.map_err(|error| {
            refuse(
                &format!("/store/{member}"),
                describe_secret_failure(&format!("store.{member}"), reference.as_str(), &error),
                error.suggested_action(),
            )
        })
    };
    let url = |member: &str, reference: &SecretReference| {
        let secret = resolve(member, reference)?;
        std::str::from_utf8(secret.expose_secret())
            .map(|text| Zeroizing::new(text.trim().to_owned()))
            .map_err(|_| {
                refuse(
                    &format!("/store/{member}"),
                    format!("store.{member} is not UTF-8 text"),
                    "Put a PostgreSQL URL in the secret.",
                )
            })
    };
    Ok(ProvisionInput {
        product: ProductDatabase {
            product: "adapter-job",
            layout: SchemaLayout::PublicForMigration,
            btree_gist: false,
            spatial: None,
        },
        migration_url: url("migrationUrlRef", migration)?,
        runtime_url: url("runtimeUrlRef", &store.runtime_url_ref)?,
        ca_pem: store
            .ca_bundle_ref
            .as_ref()
            .map(|reference| resolve("caBundleRef", reference))
            .transpose()?
            .map(|secret| secret.expose_secret().to_vec()),
        transport: provision_transport(&store.database_config()),
    })
}

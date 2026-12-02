// SPDX-License-Identifier: Apache-2.0
//! `coordinatorctl provision`: the database, roles and grants `apply` expects.
//!
//! The shared runner reads the role names, database and passwords from the
//! two URLs this module resolves out of the runtime file, so nothing is
//! written twice. When the file has a deployment block, its `runtimeRole`
//! must be the runtime URL's user. `apply` creates the schema the runtime
//! file's `namespace` names, so provisioning gives the migration role `CREATE` on the database
//! and the runtime role `CONNECT`, and leaves every other grant to `apply`.

use std::path::Path;
use std::process::ExitCode;

use registry_platform_config::{DeclaredPosture, PostureReport, SecretResolver};
use registry_platform_provision::cli::{
    provision_transport, run_provision, OutputFormat, ProvisionArgs, ProvisionInput,
};
use registry_platform_provision::{ProductDatabase, SchemaLayout};
use registry_platform_yaml::Diagnostic;
use zeroize::Zeroizing;

use crate::runtime::RuntimeConfig;

/// The diagnostic code the runtime file's own refusals carry.
const RUNTIME_CONFIG_REFUSED: &str = "coordinator.runtime-config.refused";

/// The runtime URL logs in as a role other than `deployment.runtimeRole`.
const RUNTIME_ROLE_MISMATCH: &str = "coordinator.runtime-config.runtime-role-mismatch";

/// Runs the verb. The shared runner owns a runtime of its own, so it runs off
/// the service's executor threads.
pub(crate) async fn run(
    args: ProvisionArgs,
    format: OutputFormat,
    declared: DeclaredPosture,
) -> ExitCode {
    match tokio::task::spawn_blocking(move || {
        run_provision(
            "coordinatorctl",
            registry_platform_buildinfo::DISPLAY_VERSION,
            &args,
            format,
            declared,
            |path| load(path, declared),
        )
    })
    .await
    {
        Ok(exit) => exit,
        Err(_) => {
            eprintln!("coordinatorctl provision stopped unexpectedly");
            ExitCode::from(3)
        }
    }
}

fn load(path: &Path, declared: DeclaredPosture) -> Result<ProvisionInput, Vec<Diagnostic>> {
    let diagnostics = |error: crate::error::CoordinatorError| {
        let findings = error.report().into_diagnostics();
        if findings.is_empty() {
            vec![*first_diagnostic(&error)]
        } else {
            findings
        }
    };
    let path = crate::cli::absolute_runtime_path(path).map_err(diagnostics)?;
    let runtime = RuntimeConfig::load_with_posture(&path, declared).map_err(diagnostics)?;
    let resolver = runtime
        .secret_providers
        .resolver(runtime.development.as_ref())
        .map_err(|_| {
            vec![*refusal(
                "/secretProviders",
                "the secret providers could not be set up",
                "Correct the secretProviders block of the runtime file.",
            )]
        })?;
    let database = &runtime.database;
    let migration_url = secret_text(
        &resolver,
        &database.migration_url_ref,
        "/database/migrationUrlRef",
    )
    .map_err(|diagnostic| vec![*diagnostic])?;
    let runtime_url = secret_text(
        &resolver,
        &database.runtime_url_ref,
        "/database/runtimeUrlRef",
    )
    .map_err(|diagnostic| vec![*diagnostic])?;
    if let Some(deployment) = &runtime.deployment {
        require_runtime_role(
            &runtime_url,
            &deployment.runtime_role,
            provision_transport(database),
        )
        .map_err(|diagnostic| vec![*diagnostic])?;
    }
    let ca_pem = match &database.ca_bundle_ref {
        Some(reference) => Some(
            registry_platform_config::DatabaseMember::CaBundle
                .read(&resolver, reference)
                .map_err(|error| {
                    vec![*refusal(
                        "/database/caBundleRef",
                        &registry_platform_config::describe_secret_failure(
                            "database.caBundleRef",
                            reference,
                            &error,
                        ),
                        error.suggested_action(),
                    )]
                })?
                .expose_secret()
                .to_vec(),
        ),
        None => None,
    };
    Ok(ProvisionInput {
        product: ProductDatabase {
            product: "coordinator",
            layout: SchemaLayout::CreatedByApply,
            btree_gist: false,
            spatial: None,
        },
        migration_url,
        runtime_url,
        ca_pem,
        transport: provision_transport(database),
        explicit_settings: runtime
            .posture
            .as_ref()
            .map(PostureReport::explicit_setting_notices)
            .unwrap_or_default(),
    })
}

/// `apply` grants to `deployment.runtimeRole` and the service requires its
/// connection to log in as that role, so a runtime URL naming another user
/// would provision a role neither of them uses. A URL with no user, or one
/// that does not parse, gets its own message. The diagnostic names the
/// configured role, never the URL.
fn require_runtime_role(
    runtime_url: &str,
    expected: &str,
    transport: registry_platform_config::DatabaseTransport,
) -> Result<(), Box<Diagnostic>> {
    let config = registry_platform_postgres::parse_database_url(
        runtime_url.trim(),
        transport == registry_platform_config::DatabaseTransport::VerifiedTls,
    )
    .map_err(|error| {
        Box::new(Diagnostic::error(
            error.code(),
            "/database/runtimeUrlRef",
            error.to_string(),
            error.suggested_action(),
        ))
    })?;
    let user = config.get_user().map(str::to_owned);
    match user.as_deref() {
        Some(user) if user == expected => Ok(()),
        Some(_) => Err(Box::new(Diagnostic::error(
            RUNTIME_ROLE_MISMATCH,
            "/database/runtimeUrlRef",
            format!(
                "the runtime database URL does not log in as deployment.runtimeRole ({expected})"
            ),
            "Use the runtimeRole as the user of the URL database.runtimeUrlRef names, or change deployment.runtimeRole to the URL's user.",
        ))),
        None => Err(Box::new(Diagnostic::error(
            RUNTIME_ROLE_MISMATCH,
            "/database/runtimeUrlRef",
            format!(
                "the runtime database URL names no user, or is not a PostgreSQL URL, so it cannot log in as deployment.runtimeRole ({expected})"
            ),
            "Put the runtimeRole in the URL database.runtimeUrlRef names, as a PostgreSQL URL with a user.",
        ))),
    }
}

fn secret_text(
    resolver: &SecretResolver,
    reference: &str,
    pointer: &str,
) -> Result<Zeroizing<String>, Box<Diagnostic>> {
    let secret = resolver.resolve(reference).map_err(|error| {
        refusal(
            pointer,
            &registry_platform_config::describe_secret_failure(
                &pointer.trim_start_matches('/').replace('/', "."),
                reference,
                &error,
            ),
            error.suggested_action(),
        )
    })?;
    let text = std::str::from_utf8(secret.expose_secret()).map_err(|_| {
        refusal(
            pointer,
            "the referenced secret is not UTF-8 text",
            "Supply a UTF-8 PostgreSQL URL.",
        )
    })?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn refusal(pointer: &str, message: &str, action: &str) -> Box<Diagnostic> {
    Box::new(Diagnostic::error(
        RUNTIME_CONFIG_REFUSED,
        pointer,
        message,
        action,
    ))
}

/// The decisive finding of a runtime-file refusal.
fn first_diagnostic(error: &crate::error::CoordinatorError) -> Box<Diagnostic> {
    let report = error.report();
    let diagnostics = report.diagnostics();
    Box::new(
        diagnostics
            .iter()
            .find(|diagnostic| diagnostic.severity == registry_platform_yaml::Severity::Error)
            .or_else(|| diagnostics.first())
            .cloned()
            .unwrap_or_else(|| {
                *refusal(
                    "",
                    "the runtime file was refused",
                    "Correct the runtime file.",
                )
            }),
    )
}

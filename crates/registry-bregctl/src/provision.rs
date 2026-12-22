// SPDX-License-Identifier: Apache-2.0

//! `bregctl provision`: the shared command over the Registry runtime file.
//! The file's two database URLs name the roles, the database and both
//! passwords, so nothing is written twice. With `--package` or a positional
//! `PROJECT` the command also plans the PostGIS steps a spatial schema needs
//! and the derived per-profile policy roles. `--baseline-package` adds what the
//! package a project follows needs, because `bregctl test` installs that
//! package's schema before it rehearses the project's migration.

use std::path::Path;

use registry_breg::generated_ddl::POSTGIS_EXTENSION_SCHEMA;
use registry_breg::model::CompiledRegistry;
use registry_breg::package::load_package;
use registry_breg::postgres::{
    required_policy_roles, spatial_bbox_role, SqlIdentifier, MANAGED_SCHEMAS, MIN_POSTGIS_MAJOR,
    MIN_POSTGIS_MINOR,
};
use registry_breg::runtime_config::{
    load_runtime_config_without_package_root, RuntimeConfig, RuntimeConfigError,
    RUNTIME_CONFIG_KIND,
};
use registry_platform_config::{DatabaseMember, SecretError};
use registry_platform_provision::{
    provision_transport, read_ca_bundle, secret_refusal, url_not_text_refusal, DerivedPolicyRole,
    PolicyRolePlan, ProductDatabase, ProvisionInput, SchemaLayout, Spatial,
};
use registry_platform_yaml::Diagnostic;
use zeroize::Zeroizing;

use crate::package_inspection::inspect_baseline_rehearsal;

pub(crate) enum ProvisionSource<'a> {
    Package(&'a Path),
    /// An authoring project, and the package it follows when the provisioned
    /// database rehearses that succession.
    Project {
        project: &'a Path,
        baseline_package: Option<&'a Path>,
    },
}

fn refused(code: &str, path: &str, message: String, action: &str) -> Vec<Diagnostic> {
    let mut diagnostic = Diagnostic::error(code, path, message, action);
    diagnostic.artifact = Some(RUNTIME_CONFIG_KIND.to_owned());
    vec![diagnostic]
}

/// The shared refusal of a database member's secret or public document.
fn secret_refused(member: DatabaseMember, error: &SecretError) -> Vec<Diagnostic> {
    in_runtime_file(secret_refusal("database", member, error))
}

/// A shared provision refusal, as a finding about the runtime file.
fn in_runtime_file(mut diagnostic: Diagnostic) -> Vec<Diagnostic> {
    diagnostic.artifact = Some(RUNTIME_CONFIG_KIND.to_owned());
    vec![diagnostic]
}

fn runtime_file_refused(file: &Path, error: &RuntimeConfigError) -> Vec<Diagnostic> {
    let diagnostics = error.diagnostics(Some(file));
    if diagnostics.is_empty() {
        refused(
            "config.refused",
            "",
            error.to_string(),
            "Correct the runtime file, then run provision again.",
        )
    } else {
        diagnostics
    }
}

fn derived_prefixes(runtime_role: &SqlIdentifier) -> Vec<String> {
    let mut prefixes = Vec::new();
    // `<runtime>__p_<16 hex>` only fits PostgreSQL's 63-byte identifier limit
    // when the runtime role is at most 43 bytes; longer names use `breg_p_`.
    if runtime_role.as_str().len() + 20 <= 63 {
        prefixes.push(format!("{}__p_", runtime_role.as_str()));
    }
    prefixes.push("breg_p_".to_owned());
    prefixes
}

fn policy_roles_from_registry(
    registry: &CompiledRegistry,
    runtime_role: &SqlIdentifier,
) -> Vec<DerivedPolicyRole> {
    required_policy_roles(registry, runtime_role)
        .into_iter()
        .map(|(key, role)| DerivedPolicyRole {
            kind: key.kind.as_str().to_owned(),
            profile_id: key.profile_id,
            role_name: role.as_str().to_owned(),
        })
        .collect()
}

fn spatial_from_registry(config: &RuntimeConfig, registry: &CompiledRegistry) -> Option<Spatial> {
    registry.ddl().requires_postgis.then(|| Spatial {
        schema: POSTGIS_EXTENSION_SCHEMA.to_owned(),
        bbox_role: spatial_bbox_role(config.database().roles().runtime())
            .as_str()
            .to_owned(),
        minimum_postgis: (MIN_POSTGIS_MAJOR, MIN_POSTGIS_MINOR),
    })
}

/// The registry `bregctl test --baseline-package` installs before it rehearses
/// the successor `registry_id`.
fn load_baseline(
    posture: registry_platform_config::DeclaredPosture,
    baseline_package: &Path,
    registry_id: &str,
) -> Result<CompiledRegistry, Vec<Diagnostic>> {
    let action = "Pass --baseline-package as the absolute directory of the sealed package this project follows.";
    let (package, registry) =
        inspect_baseline_rehearsal(posture, baseline_package).map_err(|error| {
            refused(
                "config.refused",
                "arguments",
                format!("the --baseline-package directory could not be loaded: {error}"),
                action,
            )
        })?;
    if package.package_id() != registry_id {
        return Err(refused(
            "config.refused",
            "arguments",
            "the --baseline-package directory belongs to another registry".to_owned(),
            action,
        ));
    }
    Ok(registry.with_migration_baseline_schema(package.migration_baseline()))
}

fn load_source(
    posture: registry_platform_config::DeclaredPosture,
    config: &RuntimeConfig,
    source: ProvisionSource<'_>,
) -> Result<(Option<Spatial>, Vec<DerivedPolicyRole>), Vec<Diagnostic>> {
    let runtime_role = config.database().roles().runtime();
    match source {
        ProvisionSource::Package(package) => {
            let verified = load_package(package, &config.package_load_context()).map_err(|error| {
                refused(
                    "config.refused",
                    "arguments",
                    format!("the --package directory could not be loaded: {error}"),
                    "Pass --package as a package that bregctl package built, or run provision without it.",
                )
            })?;
            Ok((
                spatial_from_registry(config, verified.registry()),
                policy_roles_from_registry(verified.registry(), runtime_role),
            ))
        }
        ProvisionSource::Project {
            project,
            baseline_package,
        } => {
            let captured =
                crate::capture_project_source(project).map_err(|error| {
                    refused(
                    "config.refused",
                    "arguments",
                    format!("the PROJECT directory could not be loaded: {}", error.message),
                    "Pass PROJECT as a valid BReg project directory, or run provision without it.",
                )
                })?;
            let compiled = crate::compile_captured_registry(&captured, crate::ProfileArg::Authoring)
                .map_err(|error| {
                    refused(
                        "config.refused",
                        "arguments",
                        format!("the PROJECT directory could not be compiled: {error}"),
                        "Run bregctl check on the project, fix the reported errors, then run provision again.",
                    )
                })?;
            let mut spatial = spatial_from_registry(config, &compiled);
            let mut roles = policy_roles_from_registry(&compiled, runtime_role);
            if let Some(baseline_package) = baseline_package {
                let baseline = load_baseline(posture, baseline_package, compiled.registry_id())?;
                spatial = spatial.or_else(|| spatial_from_registry(config, &baseline));
                // The shared plan keeps one entry for a role both name.
                roles.extend(policy_roles_from_registry(&baseline, runtime_role));
            }
            Ok((spatial, roles))
        }
    }
}

/// Reads the runtime file as `apply` does, without requiring `package.root`
/// to exist yet, and resolves the two database URLs and the CA behind
/// `database.caBundleRef`.
///
/// Returns the shared `ProvisionInput`, the derived policy-role plan (always
/// carrying `derived_prefixes` so converging never trips over another
/// package's policy roles), and whether retired roles should be inspected
/// (only when `--package` or `PROJECT` was supplied).
pub(crate) fn load(
    posture: registry_platform_config::DeclaredPosture,
    path: &Path,
    source: Option<ProvisionSource<'_>>,
) -> Result<(ProvisionInput, Option<PolicyRolePlan>, bool), Vec<Diagnostic>> {
    let absolute = std::path::absolute(path).map_err(|_| {
        refused(
            "config.unresolvable",
            "arguments",
            "the --runtime-config path could not be resolved against the working directory"
                .to_owned(),
            "Pass --runtime-config as a path that exists.",
        )
    })?;
    let config = load_runtime_config_without_package_root(&absolute, posture)
        .map_err(|error| runtime_file_refused(&absolute, &error))?;
    let secrets = config
        .secret_resolver()
        .map_err(|error| runtime_file_refused(&absolute, &error))?;
    // Each member is read first, so a refused secret is reported at its member
    // with the shared code rather than by the connection check below.
    let resolve = |member: DatabaseMember, reference| {
        member
            .read_reference(&secrets, reference)
            .map_err(|error| secret_refused(member, &error))
    };
    let url = |member: DatabaseMember, reference| {
        let secret = resolve(member, reference)?;
        std::str::from_utf8(secret.expose_secret())
            .map(|text| Zeroizing::new(text.trim().to_owned()))
            .map_err(|_| in_runtime_file(url_not_text_refusal("database", member)))
    };
    let database = config.database();
    let migration_url = url(DatabaseMember::MigrationUrl, database.migration_url_ref())?;
    let runtime_url = url(DatabaseMember::RuntimeUrl, database.runtime_url_ref())?;
    let ca_pem = database
        .ca_bundle_ref()
        .map(|reference| {
            read_ca_bundle(&secrets, "database", reference.as_str())
                .map_err(|refused| in_runtime_file(*refused))
        })
        .transpose()?;
    // The same checks `apply` makes: each URL parses and logs in as the role
    // the file names for it.
    config
        .migration_database_connection_config()
        .and_then(|_| config.runtime_database_connection_config())
        .map_err(|error| runtime_file_refused(&absolute, &error))?;
    let check_retired = source.is_some();
    let (spatial, roles) = match source {
        Some(source) => load_source(posture, &config, source)?,
        None => (None, Vec::new()),
    };
    let policy_plan = PolicyRolePlan {
        roles,
        derived_prefixes: derived_prefixes(database.roles().runtime()),
    };
    Ok((
        ProvisionInput {
            product: ProductDatabase {
                product: "breg",
                layout: SchemaLayout::Owned(
                    MANAGED_SCHEMAS.iter().map(|s| (*s).to_owned()).collect(),
                ),
                btree_gist: true,
                spatial,
            },
            migration_url,
            runtime_url,
            ca_pem,
            transport: provision_transport(database.transport_config()),
            explicit_settings: config.posture_report().explicit_setting_notices(),
        },
        Some(policy_plan),
        check_retired,
    ))
}

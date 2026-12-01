// SPDX-License-Identifier: Apache-2.0
//! Operator-only database provisioning for the two held PostgreSQL stores.

use std::{path::Path, process::ExitCode};

use registry_platform_config::{
    describe_secret_failure, DatabaseConfig, DatabaseTransport, DeclaredPosture,
    RuntimeConfigLoader, RuntimeEnvelope, SecretProvidersConfig, DEFAULT_STAND_IN,
};
use registry_platform_provision::{
    provision_transport, run_provision, ProductDatabase, ProvisionArgs, ProvisionInput,
    SchemaLayout,
};
use registry_platform_yaml::{Diagnostic, Report, Source};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::{report, OutputFormat};

pub(crate) const API_VERSION: &str =
    "id.registrystack.org/formats/evidence/store-provision/v1alpha1";
pub(crate) const KIND: &str = "EvidenceStoreProvisionConfig";
const SPLIT_ROLES_REQUIRED: &str = "evidence.store-provision.split-roles-required";
#[cfg(feature = "schema")]
pub(crate) const SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/evidence/store-provision/store-provision.v1alpha1.schema.json";

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename_all = "kebab-case"))]
enum Store {
    Status,
    Oid4vci,
}

impl<'de> Deserialize<'de> for Store {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "status" => Ok(Self::Status),
            "oid4vci" => Ok(Self::Oid4vci),
            _ => Err(serde::de::Error::unknown_variant(
                &name,
                &["status", "oid4vci"],
            )),
        }
    }
}

impl Store {
    fn product(&self) -> ProductDatabase {
        ProductDatabase {
            product: match self {
                Self::Status => "evidence-status",
                Self::Oid4vci => "evidence-oid4vci",
            },
            // Both stores create their schema in their separate migration.
            layout: SchemaLayout::CreatedByApply,
            btree_gist: false,
            spatial: None,
        }
    }
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoreProvisionDocument {
    #[cfg_attr(feature = "schema", schemars(skip))]
    #[serde(rename = "apiVersion")]
    _api_version: String,
    #[cfg_attr(feature = "schema", schemars(skip))]
    #[serde(rename = "kind")]
    _kind: String,
    /// The Evidence PostgreSQL store this database is reserved for.
    store: Store,
    database: DatabaseConfig,
    secret_providers: SecretProvidersConfig,
}

fn loader(declared: DeclaredPosture) -> RuntimeConfigLoader {
    RuntimeConfigLoader::new(
        RuntimeEnvelope {
            api_version: API_VERSION,
            kind: KIND,
        },
        declared,
    )
    .require_trusted_ownership()
}

fn diagnostics(config: &StoreProvisionDocument, defers: impl Fn(&str) -> bool) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let mut block = |error: registry_platform_config::ConfigBlockError| {
        findings.push(Diagnostic::error(
            "evidence.store-provision.configuration",
            &format!("/{}", error.field().replace('.', "/")),
            error.to_string(),
            "Correct the named field in the provisioning file.",
        ));
    };
    if let Err(error) = config.secret_providers.check() {
        if !defers(&format!("/{}", error.field().replace('.', "/"))) {
            block(error);
        }
    }
    for (field, reference) in config.database.references() {
        if !defers(&format!("/{}", field.replace('.', "/"))) {
            if let Err(error) = config.secret_providers.check_reference(field, reference) {
                block(error);
            }
        }
    }
    if config.database.migration_url_ref == config.database.runtime_url_ref
        && !defers("/database/migrationUrlRef")
        && !defers("/database/runtimeUrlRef")
    {
        findings.push(Diagnostic::error(
            SPLIT_ROLES_REQUIRED,
            "/database/runtimeUrlRef",
            "the two URL references are identical",
            "Use separate references for the migration and runtime login URLs.",
        ));
    }
    if config.database.test_only_plaintext && !defers("/database/testOnlyPlaintext") {
        findings.push(Diagnostic::error(
            "evidence.store-provision.transport-refused",
            "/database/testOnlyPlaintext",
            "testOnlyPlaintext is unavailable for store provisioning",
            "Use verified TLS or the explicit loopback-plaintext transport.",
        ));
    }
    if !defers("/database/transport")
        && provision_transport(&config.database) == DatabaseTransport::PrivateNetworkPlaintext
    {
        findings.push(Diagnostic::error(
            "evidence.store-provision.transport-refused",
            "/database/transport",
            "store provisioning cannot use private-network-plaintext",
            "Use verified TLS or the explicit loopback-plaintext transport.",
        ));
    }
    findings
}

fn unavailable_path() -> Diagnostic {
    Diagnostic::error(
        "evidence.store-provision.config-path",
        "",
        "the provisioning file path cannot be resolved",
        "Pass an absolute path to the provisioning file.",
    )
}

fn decoded_login(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    // Match the PostgreSQL URL reader's user-info decoding. The provisioner
    // validates endpoint overrides and the rest of the URL before doing work.
    percent_encoding::percent_decode_str(url.username())
        .decode_utf8()
        .ok()
        .map(|login| login.into_owned())
}

pub(crate) fn check(
    path: &Path,
    format: OutputFormat,
    deny_warnings: bool,
    environment: bool,
    declared: DeclaredPosture,
) -> ExitCode {
    let (found, unavailable) = match std::path::absolute(path) {
        Ok(path) => {
            let checked = loader(declared).check_offline::<StoreProvisionDocument>(
                &path,
                environment,
                |pointer| match pointer {
                    "/store" => "status",
                    "/secretProviders/file/root" => "/deferred",
                    "/database/transport" => "verified-tls",
                    "/database/testOnlyPlaintext" => "false",
                    _ => DEFAULT_STAND_IN,
                },
            );
            let extra = checked.loaded.as_ref().map_or_else(Vec::new, |loaded| {
                diagnostics(&loaded.config, |pointer| checked.defers(pointer))
            });
            let positioned = extra.into_iter().map(|finding| {
                checked.error_at(
                    KIND,
                    &finding.code,
                    &finding.path,
                    finding.message,
                    finding.suggested_action,
                )
            });
            (checked.report_with(KIND, positioned), checked.unavailable)
        }
        Err(_) => (Report::new(vec![unavailable_path()]), true),
    };
    let exit = if unavailable {
        report::OPERATIONAL_FAILURE_EXIT
    } else if found.has_errors() || crate::check::refuses_warnings(&found, deny_warnings) {
        report::DOMAIN_REFUSAL_EXIT
    } else {
        report::SUCCESS_EXIT
    };
    if exit == report::SUCCESS_EXIT {
        match format {
            OutputFormat::Json => crate::print_report_with_posture(
                &report::success(
                    "check",
                    "complete",
                    serde_json::json!({"diagnostics": found.to_json_value()}),
                ),
                Some(declared),
            ),
            OutputFormat::Human => print!("{}", found.render_human()),
        }
    } else {
        crate::write_report_failure("check", exit, &found, format, Some(declared));
    }
    ExitCode::from(exit)
}

fn load(path: &Path, declared: DeclaredPosture) -> Result<ProvisionInput, Vec<Diagnostic>> {
    let absolute = std::path::absolute(path).map_err(|_| vec![unavailable_path()])?;
    let loaded = loader(declared)
        .load::<StoreProvisionDocument>(&absolute)
        .map_err(|error| error.diagnostics().to_vec())?;
    let config = loaded.config;
    let findings = diagnostics(&config, |_| false);
    if !findings.is_empty() {
        return Err(findings);
    }
    let refuse = |code: &str, pointer: &str, message: String, action: &str| {
        let mut diagnostic = Diagnostic::error(code, pointer, message, action);
        diagnostic.artifact = Some(KIND.to_owned());
        diagnostic.source = Some(Source {
            file: path.display().to_string(),
            line: None,
            column: None,
        });
        vec![diagnostic]
    };
    let secrets = config
        .secret_providers
        .resolver(loaded.development.as_ref())
        .map_err(|error| {
            refuse(
                "evidence.store-provision.secret-provider",
                "/secretProviders",
                error.to_string(),
                error.suggested_action(),
            )
        })?;
    let resolve = |member: &str, reference: &str| {
        // The CA bundle is a public document; the URLs are secrets.
        let read = if member == "caBundleRef" {
            secrets.resolve_public_document(reference)
        } else {
            secrets.resolve(reference)
        };
        read.map_err(|error| {
            refuse(
                "evidence.store-provision.secret-unavailable",
                &format!("/database/{member}"),
                describe_secret_failure(&format!("database.{member}"), reference, &error),
                error.suggested_action(),
            )
        })
    };
    let url = |member: &str, reference: &str| {
        let secret = resolve(member, reference)?;
        std::str::from_utf8(secret.expose_secret())
            .map(|text| Zeroizing::new(text.trim().to_owned()))
            .map_err(|_| {
                refuse(
                    "evidence.store-provision.url-invalid",
                    &format!("/database/{member}"),
                    "the PostgreSQL URL secret is not UTF-8".to_owned(),
                    "Write a PostgreSQL URL in the secret.",
                )
            })
    };
    let input = ProvisionInput {
        product: config.store.product(),
        migration_url: url("migrationUrlRef", &config.database.migration_url_ref)?,
        runtime_url: url("runtimeUrlRef", &config.database.runtime_url_ref)?,
        ca_pem: config
            .database
            .ca_bundle_ref
            .as_deref()
            .map(|reference| resolve("caBundleRef", reference))
            .transpose()?
            .map(|secret| secret.expose_secret().to_vec()),
        transport: provision_transport(&config.database),
    };
    let logins = decoded_login(&input.migration_url).zip(decoded_login(&input.runtime_url));
    if logins.is_some_and(|(migration, runtime)| migration == runtime) {
        return Err(refuse(
            SPLIT_ROLES_REQUIRED,
            "/database/runtimeUrlRef",
            "the two URLs name the same PostgreSQL login".to_owned(),
            "Give the migration and runtime URLs distinct PostgreSQL login names.",
        ));
    }
    Ok(input)
}

pub(crate) fn run(
    args: &ProvisionArgs,
    format: OutputFormat,
    declared: DeclaredPosture,
) -> ExitCode {
    let format = match format {
        OutputFormat::Human => registry_platform_provision::cli::OutputFormat::Human,
        OutputFormat::Json => registry_platform_provision::cli::OutputFormat::Json,
    };
    run_provision(
        "evidencectl",
        registry_platform_buildinfo::DISPLAY_VERSION,
        args,
        format,
        declared,
        |path| load(path, declared),
    )
}

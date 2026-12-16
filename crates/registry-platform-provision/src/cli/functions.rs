// SPDX-License-Identifier: Apache-2.0
//! Hosted provisioning of the PostgreSQL connections selected by a deployment.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;

use clap::Parser;
use registry_platform_config::{
    service_compiler::{
        postgres_names, valid_connection_name, CompiledConnection, ConnectionKind,
        ManifestConnection,
    },
    SecretProvider, SecretResolver,
};
use registry_platform_yaml::{LocalId, Severity};
use serde::Deserialize;
use serde_json::Value;

use super::*;
use crate::{
    admin_config, execute_functions, render_function_script, ConnectionOutcome, FunctionFailure,
    FunctionOutcome, FunctionPlan, RetainedDatabase,
};

/// The launcher and deployment tools pass --manifest first. Capture the tail
/// intact so a hosting tool's global --format cannot consume this verb's flag.
#[derive(clap::Args, Debug)]
pub struct FunctionProvisionArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    arguments: Vec<OsString>,
}

#[derive(Parser)]
#[command(no_binary_name = true, group(clap::ArgGroup::new("mode")
    .required(true).args(["admin_url_file", "admin_url_env", "print_sql"])))]
struct Options {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    provided: Vec<String>,
    #[arg(long)]
    store: bool,
    #[arg(long)]
    admin_url_file: Option<PathBuf>,
    #[arg(long)]
    admin_url_env: Option<String>,
    #[arg(long)]
    print_sql: bool,
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[arg(long)]
    credential_directory: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "human")]
    format: OutputFormat,
}

// Only the manifest is mounted into the provisioner. No function code,
// migration files or service source are needed to resolve these declarations.
struct Manifest {
    service_id: LocalId,
    connections: BTreeMap<LocalId, ConnectionKind>,
    store: bool,
}

impl Manifest {
    fn parse(value: Value) -> Option<Self> {
        let service_id = LocalId::new(value.get("serviceId")?.as_str()?).ok()?;
        let mut connections = BTreeMap::new();
        if let Some(declarations) = value.get("connections") {
            for (name, entry) in declarations.as_object()? {
                let id = LocalId::new(name).ok().filter(valid_connection_name)?;
                let migrations = entry.as_object()?.get("migrations");
                let spec = CompiledConnection::deserialize(entry).ok()?;
                if migrations
                    .is_some_and(|m| !m.is_object() || spec.kind != ConnectionKind::Postgres)
                {
                    return None;
                }
                connections.insert(id, spec.kind);
            }
        }
        let store = match value.get("store") {
            Some(store) => {
                for collection in store.as_object()?.get("collections")?.as_array()? {
                    collection.as_str()?;
                }
                true
            }
            None => false,
        };
        for function in value.get("functions")?.as_array()? {
            if let Some(references) = function.as_object()?.get("connections") {
                for entry in references.as_array()? {
                    entry.as_object()?;
                    let reference = ManifestConnection::deserialize(entry).ok()?;
                    if connections.get(&reference.name) != Some(&reference.kind) {
                        return None;
                    }
                }
            }
        }
        Some(Self {
            service_id,
            connections,
            store,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    user: String,
    password: String,
}

fn credentials<'a>(directory: Option<&Path>, names: &[&'a str]) -> Vec<(&'a str, RoleCredential)> {
    let resolver = directory
        .and_then(|path| std::path::absolute(path).ok())
        .and_then(|path| SecretResolver::new([SecretProvider::File], path).ok());
    names
        .iter()
        .map(|&name| {
            let credential = resolver
                .as_ref()
                .and_then(|files| {
                    files
                        .resolve(&format!(
                            "secret:file/{}",
                            FunctionPlan::credential_file(name)
                        ))
                        .ok()
                })
                // Match the host's object and size requirements. Serde also
                // accepts positional arrays for a struct unless excluded here.
                .filter(|file| {
                    file.len() <= 16 * 1024
                        && file.expose_secret().trim_ascii_start().starts_with(b"{")
                })
                .and_then(|file| serde_json::from_slice::<Credential>(file.expose_secret()).ok());
            // An empty credential fails the executor's preflight alongside every
            // other unreadable file, wrong role or invalid password in the run.
            let role = match credential {
                Some(file) => RoleCredential::new(file.user, file.password),
                None => RoleCredential::new("", ""),
            };
            (name, role)
        })
        .collect()
}

fn function_admin_refusal(error: AdminConfigError) -> Refusal {
    match error {
        AdminConfigError::CaInvalid
        | AdminConfigError::TlsProvider
        | AdminConfigError::NativeRoots => refuse(
            ReportStatus::DomainRefusal,
            error.code(),
            "",
            error.to_string(),
            "Supply a readable PEM CA bundle with --ca-file or install the CA in the \
             system trust store, then run provision again.",
        ),
        AdminConfigError::UnsupportedSslMode | AdminConfigError::SslModeDisagreesWithTransport => {
            refuse(
                ReportStatus::UsageError,
                "platform.provision.admin-url-invalid",
                "",
                "function database provisioning requires verified TLS",
                "Omit sslmode or set it to require or verify-full in the administrator URL.",
            )
        }
        _ => admin_refusal("database", error),
    }
}

fn administrator(options: &Options) -> Result<AdminConfig, Refusal> {
    let url = read_admin_url(
        options.admin_url_file.as_deref(),
        options.admin_url_env.as_deref(),
    )
    .map_err(|mut refusal| {
        // A caller can mistake --admin-url-env for a URL argument.
        if options.admin_url_env.is_some() {
            refusal.diagnostic.message = "--admin-url-env must name a variable holding the \
                administrator PostgreSQL URL"
                .into();
        }
        refusal
    })?;
    let ca = options
        .ca_file
        .as_deref()
        .map(|path| {
            let mut bytes = Vec::new();
            open_regular(path)?
                .take(registry_platform_postgres::MAX_PEM_ROOTS_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            Ok::<_, io::Error>(bytes)
        })
        .transpose()
        .map_err(|_| function_admin_refusal(AdminConfigError::CaInvalid))?;
    admin_config(&url, ca.as_deref()).map_err(function_admin_refusal)
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct FunctionDatabaseReport {
    connection: String,
    database: String,
    role: String,
    statements: Vec<ReportStatement>,
}

impl From<ConnectionOutcome> for FunctionDatabaseReport {
    fn from(outcome: ConnectionOutcome) -> Self {
        let ConnectionOutcome {
            connection,
            plan,
            reached,
        } = outcome;
        Self {
            connection,
            database: plan.database,
            role: plan.role,
            statements: report_statements(&plan.statements, &reached),
        }
    }
}

const FUNCTION_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/platform/cli-function-database-provision-report/v1alpha1";
const FUNCTION_REPORT_KIND: &str = "PlatformCliFunctionDatabaseProvisionReport";
const FUNCTION_COMMAND: &str = "service-provision";

/// Machine-readable result of `rstack service provision`.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct PlatformCliFunctionDatabaseProvisionReport<'a> {
    ok: bool,
    status: ReportStatus,
    command: &'static str,
    api_version: &'static str,
    kind: &'static str,
    version: &'static str,
    /// Null when the manifest could not be read or validated.
    service_id: Option<&'a LocalId>,
    executed: bool,
    databases: &'a [FunctionDatabaseReport],
    #[cfg_attr(feature = "schema", schemars(with = "Vec<RetainedDatabaseSchema>"))]
    retained: &'a [RetainedDatabase],
    diagnostics: &'a [Diagnostic],
}

#[cfg(feature = "schema")]
#[derive(schemars::JsonSchema)]
#[schemars(rename = "RetainedDatabase")]
#[expect(dead_code, reason = "Schema only, the executor owns RetainedDatabase")]
struct RetainedDatabaseSchema {
    connection: String,
    database: String,
    role: String,
}

/// JSON Schema for the function database provision report.
#[cfg(feature = "schema")]
pub fn function_report_schema_document() -> Result<String, serde_json::Error> {
    provision_report_schema::<PlatformCliFunctionDatabaseProvisionReport>(
        "https://id.registrystack.org/schemas/platform/cli-function-database-provision-report/cli-function-database-provision-report.v1alpha1.schema.json",
        "Registry Stack CLI function database provision report",
        FUNCTION_REPORT_API_VERSION,
        FUNCTION_REPORT_KIND,
        FUNCTION_COMMAND,
    )
}

#[derive(Default)]
struct FunctionReport {
    service_id: Option<LocalId>,
    failure: Option<ReportStatus>,
    executed: bool,
    databases: Vec<FunctionDatabaseReport>,
    retained: Vec<RetainedDatabase>,
    diagnostics: Vec<Diagnostic>,
    script: Option<String>,
}

impl FunctionReport {
    fn refuse(&mut self, refusal: Refusal) {
        self.failure = Some(refusal.status);
        self.diagnostics.push(*refusal.diagnostic);
    }

    fn print_sql(
        &mut self,
        service: &str,
        names: &[&str],
        store: bool,
        directory: Option<&Path>,
        create_credential: impl Fn(&Path, &str) -> io::Result<bool>,
        output: &mut Output<'_>,
    ) -> io::Result<()> {
        if let Some(directory) = directory {
            for &name in names {
                let file = FunctionPlan::credential_file(name);
                let path = directory.join(&file);
                let (_, role) = postgres_names(service, name);
                match create_credential(&path, &role) {
                    Ok(true) => writeln!(output.stderr, "created {}", path.display())?,
                    Ok(false) => continue,
                    Err(_) => self.refuse(refuse(
                        ReportStatus::UsageError,
                        "platform.provision.credential-invalid",
                        &FunctionPlan::path(name),
                        if name == FunctionPlan::STORE {
                            "cannot create the credential file for the store".to_owned()
                        } else {
                            format!("cannot create the credential file for connection {name}")
                        },
                        format!(
                            "Use a writable --credential-directory and make sure \
                                 {file} is absent or a regular owner-only file."
                        ),
                    )),
                }
            }
        }
        if self.failure.is_none() {
            match output.format {
                OutputFormat::Human => self.script = Some(render_function_script(service, names)),
                OutputFormat::Json => {
                    self.databases = names
                        .iter()
                        .map(|&name| {
                            FunctionDatabaseReport::from(ConnectionOutcome {
                                connection: name.to_owned(),
                                plan: FunctionPlan::new(service, name),
                                reached: Vec::new(),
                            })
                        })
                        .collect();
                    // Backups need the declared store's name even without --store.
                    // Only build a SQL plan for databases the operator requested.
                    if store && !names.contains(&FunctionPlan::STORE) {
                        let (database, role) = postgres_names(service, FunctionPlan::STORE);
                        self.databases.push(FunctionDatabaseReport {
                            connection: FunctionPlan::STORE.to_owned(),
                            database,
                            role,
                            statements: Vec::new(),
                        });
                        self.databases
                            .sort_unstable_by(|a, b| a.connection.cmp(&b.connection));
                    }
                }
            }
        }
        Ok(())
    }

    fn record(&mut self, result: Result<FunctionOutcome, FunctionFailure>) {
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(FunctionFailure { error, reached }) => {
                if let ProvisionError::FunctionPreflight { first, others } = error {
                    self.failure = Some(first.status());
                    self.diagnostics.push((*first).into());
                    self.diagnostics
                        .extend(others.into_iter().map(Diagnostic::from));
                } else {
                    self.refuse(execution_refusal(
                        None,
                        DatabaseTransport::VerifiedTls,
                        &error,
                    ));
                }
                reached
            }
        };
        self.executed = outcome.executed;
        self.databases = outcome
            .outcomes
            .into_iter()
            .map(FunctionDatabaseReport::from)
            .collect();
        self.retained = outcome.retained;
        self.diagnostics
            .extend(outcome.diagnostics.into_iter().map(Diagnostic::from));
    }

    fn summary(&self, out: &mut dyn Write) -> io::Result<()> {
        if let Some(script) = &self.script {
            return out.write_all(script.as_bytes());
        }
        for db in &self.databases {
            if db.connection == FunctionPlan::STORE {
                writeln!(out, "store")?;
            } else {
                writeln!(out, "connection {}", db.connection)?;
            }
            for statement in &db.statements {
                writeln!(
                    out,
                    "{}  {}",
                    outcome_word(statement.outcome),
                    statement.step
                )?;
            }
            writeln!(out, "database: {}\nrole: {}", db.database, db.role)?;
        }
        Ok(())
    }

    fn write(&self, output: &mut Output<'_>) -> u8 {
        let status = self.failure.unwrap_or(ReportStatus::Complete);
        for diagnostic in &self.diagnostics {
            let result = match diagnostic.severity {
                Severity::Warning => writeln!(
                    output.stderr,
                    "warning: {} {} ({})",
                    diagnostic.message, diagnostic.suggested_action, diagnostic.code
                ),
                Severity::Error if matches!(output.format, OutputFormat::Human) => {
                    write!(output.stderr, "{}", diagnostic.render_human())
                }
                Severity::Error => continue,
            };
            if result.is_err() {
                return output.write_failed(false);
            }
        }
        let written = match output.format {
            OutputFormat::Human => self.summary(output.stdout).is_ok(),
            OutputFormat::Json => output.json(&PlatformCliFunctionDatabaseProvisionReport {
                ok: self.failure.is_none(),
                status,
                command: FUNCTION_COMMAND,
                api_version: FUNCTION_REPORT_API_VERSION,
                kind: FUNCTION_REPORT_KIND,
                version: output.version,
                service_id: self.service_id.as_ref(),
                executed: self.executed,
                databases: &self.databases,
                retained: &self.retained,
                diagnostics: &self.diagnostics,
            }),
        };
        if written {
            exit_code(status)
        } else {
            output.write_failed(false)
        }
    }
}

/// Run the hidden host command. The host supplies its strict bundle reader
/// and owner-only credential writer, including the development password generator.
pub fn run_function_provision(
    args: FunctionProvisionArgs,
    version: &'static str,
    read_manifest: impl FnOnce(&Path) -> Option<Value>,
    create_credential: impl Fn(&Path, &str) -> io::Result<bool>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let Ok(mut options) = Options::try_parse_from(args.arguments) else {
        // A parser error can quote an unrecognised argument.
        let usage =
            "Pass --manifest and exactly one of --admin-url-file, --admin-url-env or --print-sql.";
        return ExitCode::from(if writeln!(stderr, "{usage}").is_ok() {
            2
        } else {
            3
        });
    };
    let mut output = Output {
        format: options.format,
        version,
        declared: None,
        stdout,
        stderr,
    };
    let mut report = FunctionReport::default();
    let Some(manifest) = read_manifest(&options.manifest).and_then(Manifest::parse) else {
        report.refuse(refuse(
            ReportStatus::UsageError,
            "platform.provision.manifest-invalid",
            "",
            "the manifest is not manifest.json from an exported bundle",
            "Pass the exported bundle's manifest.json with --manifest.",
        ));
        return report.write(&mut output).into();
    };
    report.service_id = Some(manifest.service_id.clone());
    let service = manifest.service_id.as_str();
    options.provided.sort();
    options.provided.dedup();
    let mut names: Vec<_> = options.provided.iter().map(String::as_str).collect();
    if options.store {
        if !manifest.store {
            report.refuse(refuse(
                ReportStatus::UsageError,
                "platform.provision.store-unknown",
                "/store",
                "the manifest declares no store",
                "Leave out --store, or declare store in service.yaml and export the bundle again.",
            ));
        } else if !options.print_sql && options.credential_directory.is_none() {
            report.refuse(refuse(
                ReportStatus::UsageError,
                "platform.provision.credential-invalid",
                "/store",
                "the credential directory for the store is missing",
                "Pass --credential-directory with the directory holding service-store.",
            ));
        }
    }
    for &name in &names {
        let id = LocalId::new(name).ok().filter(valid_connection_name);
        if id.as_ref().and_then(|id| manifest.connections.get(id))
            != Some(&ConnectionKind::Postgres)
        {
            let message = if id.is_some() {
                format!("the manifest declares no postgres connection named {name}")
            } else {
                "the value of --provided is not a valid connection name".to_owned()
            };
            report.refuse(refuse(
                ReportStatus::UsageError,
                "platform.provision.connection-unknown",
                "/connections",
                message,
                "Pass a declared postgres connection name with --provided.",
            ));
        } else if !options.print_sql && options.credential_directory.is_none() {
            report.refuse(refuse(
                ReportStatus::UsageError,
                "platform.provision.credential-invalid",
                &format!("/connections/{name}"),
                format!("the credential directory for connection {name} is missing"),
                format!(
                    "Pass --credential-directory with the directory holding connection-{name}."
                ),
            ));
        }
    }
    if report.failure.is_some() {
        return report.write(&mut output).into();
    }
    // Keep the executor's byte order of names in the printed report.
    if options.store {
        names.push(FunctionPlan::STORE);
        names.sort_unstable();
    }
    if options.print_sql {
        if report
            .print_sql(
                service,
                &names,
                manifest.store,
                options.credential_directory.as_deref(),
                create_credential,
                &mut output,
            )
            .is_err()
        {
            return output.write_failed(false).into();
        }
    } else {
        let admin = match administrator(&options) {
            Ok(admin) => admin,
            Err(error) => {
                report.refuse(error);
                return report.write(&mut output).into();
            }
        };
        let connections = credentials(options.credential_directory.as_deref(), &names);
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            if writeln!(
                output.stderr,
                "service provision could not start its async runtime"
            )
            .is_err()
            {
                return output.write_failed(false).into();
            }
            return ExitCode::from(3);
        };
        report.record(runtime.block_on(execute_functions(
            &admin,
            service,
            &connections,
            manifest.store,
        )));
    }
    report.write(&mut output).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectionOutcome, FunctionDiagnostic, FunctionFailure, RetainedDatabase};
    use clap::Parser;
    use serde_json::{json, Value};

    fn manifest() -> Value {
        serde_json::from_str(include_str!(
            "../../../../deploy/examples/business-registration/tests/connections-manifest.json"
        ))
        .unwrap()
    }

    fn hosted_print_sql_report() -> Value {
        #[derive(Parser)]
        struct Host {
            #[arg(long = "format", global = true, default_value = "human")]
            output_format: String,
            #[command(subcommand)]
            command: Entry,
        }
        #[derive(clap::Subcommand)]
        enum Entry {
            HostedServiceProvision(FunctionProvisionArgs),
        }
        let host = Host::try_parse_from([
            "host",
            "hosted-service-provision",
            "--manifest",
            "m",
            "--provided",
            "ledger",
            "--provided",
            "ledger",
            "--print-sql",
            "--format",
            "json",
        ])
        .unwrap();
        let Entry::HostedServiceProvision(args) = host.command;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run_function_provision(
            args,
            "test",
            |_| Some(manifest()),
            |_, _| unreachable!(),
            &mut out,
            &mut err,
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(err.is_empty());
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn a_host_global_format_does_not_consume_the_provision_format() {
        let report = hosted_print_sql_report();
        assert_eq!(report["databases"].as_array().unwrap().len(), 1);
        assert_eq!(report["version"], "test");
    }

    #[cfg(feature = "schema")]
    #[test]
    fn function_provision_report_matches_checked_in_schema_and_example() {
        let document =
            function_report_schema_document().expect("the function report schema renders");
        assert_eq!(
            document,
            include_str!("../../schema/function-provision-report.schema.json")
        );
        let schema: Value = serde_json::from_str(&document).unwrap();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let report = hosted_print_sql_report();
        let example: Value =
            serde_json::from_str(include_str!("../../example/function-provision-report.json"))
                .unwrap();
        assert_eq!(report, example);
        assert!(validator.is_valid(&report));

        let (partial, err) = render(Err(interrupted()), OutputFormat::Json, 1);
        assert!(err.contains("database-retained"));
        assert!(validator.is_valid(&serde_json::from_str(&partial).unwrap()));
    }

    fn refused(bundle: Value, flags: &[&str], code: u8) -> Value {
        let args = FunctionProvisionArgs {
            arguments: ["--manifest", "m", "--format", "json"]
                .into_iter()
                .chain(flags.iter().copied())
                .map(Into::into)
                .collect(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run_function_provision(
            args,
            "test",
            |_| Some(bundle),
            |_, _| unreachable!(),
            &mut out,
            &mut err,
        );
        assert_eq!(exit, ExitCode::from(code));
        assert!(err.is_empty());
        let report: Value = serde_json::from_slice(&out).unwrap();
        assert!(report["ok"] == false && report["executed"] == false);
        assert!(!report.to_string().contains("canary"));
        report
    }

    #[test]
    fn the_host_requires_one_mode_and_rejects_transport_overrides() {
        let args = ["--manifest", "manifest.json"];
        for invalid in [
            &[][..],
            &["--print-sql", "--admin-url-file", "file"],
            &["--print-sql", "--admin-url-env", "VAR"],
            &["--admin-url-file", "file", "--admin-url-env", "VAR"],
            &[
                "--admin-url-env",
                "VAR",
                "--transport",
                "loopback-plaintext",
            ],
        ] {
            assert!(Options::try_parse_from(args.iter().chain(invalid)).is_err());
        }
    }

    #[test]
    fn validate_the_manifest_and_all_selections_before_creating_files() {
        let flags = [
            "--provided",
            "ledger",
            "--print-sql",
            "--credential-directory",
            "unused",
        ];
        for invalid in [
            json!({"serviceId":"canary"}),
            json!(["app", {}, []]),
            json!({"serviceId":"app","functions":[], "connections":{"test":["postgres",null]}}),
            json!({"serviceId":"../canary","functions":[]}),
            json!({"serviceId":"app","functions":[], "connections":{"invalid_name":{"kind":"postgres"}}}),
        ] {
            let report = refused(invalid, &flags, 2);
            assert!(report["diagnostics"][0]["code"] == "platform.provision.manifest-invalid");
        }
        let report = refused(
            manifest(),
            &[
                &flags[..],
                &["--provided", "unused-tcp", "--provided", "absent"],
            ]
            .concat(),
            2,
        );
        let errors = report["diagnostics"].as_array().unwrap();
        assert_eq!(errors.len(), 2);
        assert!(errors[0]["message"].as_str().unwrap().ends_with("absent"));
        assert!(errors[1]["message"]
            .as_str()
            .unwrap()
            .ends_with("unused-tcp"));
    }

    #[test]
    fn list_only_validates_the_administrator_and_requires_verified_tls() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("admin");
        let flags = ["--admin-url-file", file.to_str().unwrap()];
        let url = "postgresql://fixture:canary@localhost/postgres";
        std::fs::write(&file, format!("{url}?sslmode=disable")).unwrap();
        let report = refused(manifest(), &flags, 2);
        let error = &report["diagnostics"][0];
        assert!(error["code"] == "platform.provision.admin-url-invalid");
        assert!(!error.to_string().contains("plaintext"));
        std::fs::write(&file, url).unwrap();
        let report = refused(
            manifest(),
            &[&flags[..], &["--ca-file", file.to_str().unwrap()]].concat(),
            1,
        );
        let error = &report["diagnostics"][0];
        assert!(error["code"] == "platform.provision.admin-ca-invalid");
        assert!(error["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("--ca-file"));
        assert!(!error.to_string().contains("caBundleRef"));
    }

    fn with_store() -> Value {
        let mut bundle = manifest();
        bundle["connections"]["store"] = json!({"kind":"postgres"});
        bundle["store"] = json!({"collections":["cursors"]});
        bundle
    }

    fn provisioned(bundle: Value, flags: &[&str], code: u8) -> (Value, String) {
        let args = FunctionProvisionArgs {
            arguments: ["--manifest", "m", "--format", "json"]
                .into_iter()
                .chain(flags.iter().copied())
                .map(Into::into)
                .collect(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run_function_provision(
            args,
            "test",
            |_| Some(bundle),
            |path, role| {
                std::fs::write(path, role)?;
                Ok(true)
            },
            &mut out,
            &mut err,
        );
        assert_eq!(exit, ExitCode::from(code));
        (
            serde_json::from_slice(&out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn the_store_and_a_connection_named_store_get_distinct_databases_and_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let (report, err) = provisioned(
            with_store(),
            &[
                "--provided",
                "store",
                "--store",
                "--print-sql",
                "--credential-directory",
                dir.path().to_str().unwrap(),
            ],
            0,
        );
        let (store_database, store_role) = postgres_names("register-business", "_store");
        let (database, role) = postgres_names("register-business", "store");
        assert_ne!(store_database, database);
        let databases = report["databases"].as_array().unwrap();
        assert_eq!(databases.len(), 2);
        assert!(
            databases[0]["connection"] == "_store" && databases[0]["database"] == *store_database
        );
        assert!(databases[1]["connection"] == "store" && databases[1]["database"] == *database);
        let read = |file: &str| std::fs::read_to_string(dir.path().join(file)).unwrap();
        assert_eq!(read("service-store"), store_role);
        assert_eq!(read("connection-store"), role);
        assert!(!dir.path().join("connection-_store").exists());
        assert!(err.contains("service-store") && err.contains("connection-store"));
    }

    #[test]
    fn the_store_prints_its_script_with_the_store_marker() {
        let args = FunctionProvisionArgs {
            arguments: ["--manifest", "m", "--store", "--print-sql"]
                .into_iter()
                .map(Into::into)
                .collect(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run_function_provision(
            args,
            "test",
            |_| Some(with_store()),
            |_, _| unreachable!(),
            &mut out,
            &mut err,
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(err.is_empty());
        let script = String::from_utf8(out).unwrap();
        assert_eq!(
            script,
            render_function_script("register-business", &[FunctionPlan::STORE])
        );
        assert!(script.contains("'registry-functions:register-business/_store'"));
    }

    #[test]
    fn the_json_listing_names_a_declared_store_once_without_creating_it() {
        let listed = |flags: &[&str]| {
            let (report, err) = provisioned(with_store(), flags, 0);
            assert!(err.is_empty(), "{err}");
            report["databases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|database| database["connection"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(listed(&["--print-sql"]), ["_store"]);
        assert_eq!(
            listed(&["--provided", "ledger", "--print-sql"]),
            ["_store", "ledger"]
        );
        assert_eq!(
            listed(&["--store", "--provided", "ledger", "--print-sql"]),
            ["_store", "ledger"]
        );
        let (store_database, _) = postgres_names("register-business", "_store");
        let (report, _) = provisioned(with_store(), &["--print-sql"], 0);
        assert!(report["databases"][0]["database"] == *store_database);
        assert_eq!(report["databases"][0]["statements"], json!([]));

        let (requested, _) = provisioned(with_store(), &["--store", "--print-sql"], 0);
        assert!(requested["databases"][0]["statements"][0]["sql"].is_string());

        // Listing the store creates no credential file for it.
        let dir = tempfile::tempdir().unwrap();
        let (report, err) = provisioned(
            with_store(),
            &[
                "--provided",
                "ledger",
                "--print-sql",
                "--credential-directory",
                dir.path().to_str().unwrap(),
            ],
            0,
        );
        assert_eq!(report["databases"].as_array().unwrap().len(), 2);
        assert_eq!(report["databases"][0]["statements"], json!([]));
        assert!(report["databases"][1]["statements"][0]["sql"].is_string());
        assert!(dir.path().join("connection-ledger").exists());
        assert!(!dir.path().join("service-store").exists());
        assert!(!err.contains("service-store"));

        // The human script still covers only the names passed.
        let args = FunctionProvisionArgs {
            arguments: ["--manifest", "m", "--provided", "ledger", "--print-sql"]
                .into_iter()
                .map(Into::into)
                .collect(),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run_function_provision(
            args,
            "test",
            |_| Some(with_store()),
            |_, _| unreachable!(),
            &mut out,
            &mut err,
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(err.is_empty());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            render_function_script("register-business", &["ledger"])
        );
    }

    #[test]
    fn store_needs_a_declared_store_and_the_store_part_is_never_a_provided_name() {
        let report = refused(manifest(), &["--store", "--print-sql"], 2);
        let errors = report["diagnostics"].as_array().unwrap();
        assert_eq!(errors.len(), 1);
        assert!(errors[0]["code"] == "platform.provision.store-unknown");
        assert!(errors[0]["path"] == "/store");
        assert!(errors[0]["message"] == "the manifest declares no store");
        let report = refused(with_store(), &["--provided", "_store", "--print-sql"], 2);
        let error = &report["diagnostics"][0];
        assert!(error["code"] == "platform.provision.connection-unknown");
        assert!(error["message"] == "the value of --provided is not a valid connection name");
        for invalid in [
            json!(["cursors"]),
            json!({"collections":"cursors"}),
            json!({"collections":[1]}),
        ] {
            let mut bundle = with_store();
            bundle["store"] = invalid;
            let report = refused(bundle, &["--store", "--print-sql"], 2);
            assert!(report["diagnostics"][0]["code"] == "platform.provision.manifest-invalid");
        }
    }

    #[test]
    fn a_connecting_store_run_names_its_credential_file() {
        let dir = tempfile::tempdir().unwrap();
        let admin = dir.path().join("admin");
        std::fs::write(&admin, "postgresql://fixture:canary@localhost/postgres").unwrap();
        let admin = ["--store", "--admin-url-file", admin.to_str().unwrap()];
        let report = refused(with_store(), &admin, 2);
        let error = &report["diagnostics"][0];
        assert!(error["code"] == "platform.provision.credential-invalid");
        assert!(error["path"] == "/store");
        assert!(error["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("service-store"));
        let report = refused(
            with_store(),
            &[
                &admin[..],
                &["--credential-directory", dir.path().to_str().unwrap()],
            ]
            .concat(),
            2,
        );
        let error = &report["diagnostics"][0];
        assert!(error["code"] == "platform.provision.credential-invalid");
        assert!(error["path"] == "/store");
        let action = error["suggestedAction"].as_str().unwrap();
        assert!(action.contains("service-store") && action.contains("--store --print-sql"));
        assert!(!action.contains("connection-_store"));
    }

    #[test]
    fn the_store_credential_is_read_from_its_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let (_, role) = postgres_names("app", "_store");
        let password = "x".repeat(43);
        let path = dir.path().join("service-store");
        tempfile::NamedTempFile::new_in(dir.path())
            .unwrap()
            .persist(&path)
            .unwrap();
        std::fs::write(&path, json!({"user":role,"password":password}).to_string()).unwrap();
        let loaded = credentials(Some(dir.path()), &[FunctionPlan::STORE]);
        assert_eq!(loaded[0].1.password(), password);
    }

    #[test]
    fn a_missing_directory_names_the_flag_and_an_unset_variable_never_echoes_a_url() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("absent");
        let report = refused(
            manifest(),
            &[
                "--provided",
                "ledger",
                "--admin-url-file",
                absent.to_str().unwrap(),
            ],
            2,
        );
        assert!(report["diagnostics"][0]["code"] == "platform.provision.credential-invalid");
        assert!(report["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap()
            .starts_with("Pass --credential-directory"));
        let report = refused(
            manifest(),
            &[
                "--admin-url-env",
                "postgresql://fixture:canary@localhost/postgres",
            ],
            2,
        );
        assert!(report["diagnostics"][0]["code"] == "platform.provision.admin-url-invalid");
    }

    #[test]
    fn only_a_credential_object_supplies_a_password_to_the_executor() {
        let dir = tempfile::tempdir().unwrap();
        let (_, role) = registry_platform_config::service_compiler::postgres_names("app", "ledger");
        let password = "x".repeat(43);
        let file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let path = dir.path().join("connection-ledger");
        file.persist(&path).unwrap();
        for (contents, valid) in [
            (json!({"user":role,"password":password}), true),
            (json!([role, password]), false),
            (
                json!({"user":role,"password":password,"extra":false}),
                false,
            ),
        ] {
            std::fs::write(&path, contents.to_string()).unwrap();
            let loaded = credentials(Some(dir.path()), &["ledger"]);
            assert_eq!(loaded[0].1.password() == password, valid);
        }
    }

    #[test]
    fn malformed_missing_and_wrong_role_credentials_are_reported_together() {
        let mut bundle = manifest();
        for name in ["audit", "other"] {
            bundle["connections"][name] = json!({"kind":"postgres"});
        }
        let dir = tempfile::tempdir().unwrap();
        let admin = dir.path().join("admin");
        std::fs::write(&admin, "postgresql://fixture:canary@localhost/postgres").unwrap();
        let (_, role) = registry_platform_config::service_compiler::postgres_names(
            "register-business",
            "audit",
        );
        let mut credential = json!({"user":role,"password":"x".repeat(43)});
        for name in ["other", "audit"] {
            let file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
            serde_json::to_writer(&file, &credential).unwrap();
            file.persist(dir.path().join(format!("connection-{name}")))
                .unwrap();
            credential["extra"] = json!("canary");
        }
        let report = refused(
            bundle,
            &[
                "--provided",
                "other",
                "--provided",
                "ledger",
                "--provided",
                "audit",
                "--credential-directory",
                dir.path().to_str().unwrap(),
                "--admin-url-file",
                admin.to_str().unwrap(),
            ],
            2,
        );
        let errors = report["diagnostics"].as_array().unwrap();
        assert_eq!(errors.len(), 3);
        for (error, name) in errors.iter().zip(["audit", "ledger", "other"]) {
            assert!(error["path"] == format!("/connections/{name}"));
            assert!(error["code"] == "platform.provision.credential-invalid");
            assert!(error["suggestedAction"]
                .as_str()
                .unwrap()
                .contains("On Kubernetes"));
        }
    }

    fn retained() -> FunctionOutcome {
        FunctionOutcome {
            retained: vec![RetainedDatabase {
                connection: "old".into(),
                database: "db_old".into(),
                role: "rw_old".into(),
            }],
            diagnostics: vec![FunctionDiagnostic {
                code: "platform.provision.database-retained",
                path: "/connections/old".into(),
                message: "connection old is no longer provided.".into(),
                suggested_action: "Back it up.".into(),
                step: None,
            }],
            ..Default::default()
        }
    }

    fn render(
        result: Result<FunctionOutcome, FunctionFailure>,
        format: OutputFormat,
        expected: u8,
    ) -> (String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut report = FunctionReport::default();
        report.record(result);
        let mut output = Output {
            format,
            version: "test",
            declared: None,
            stdout: &mut out,
            stderr: &mut err,
        };
        assert_eq!(report.write(&mut output), expected);
        (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn a_catalog_failure_keeps_every_collision_and_its_recovery() {
        let diagnostic = |code, name: &str| FunctionDiagnostic {
            code,
            path: format!("/connections/{name}"),
            message: format!("refused {name}"),
            suggested_action: format!("recover {name}"),
            step: Some("database.create"),
        };
        let error = ProvisionError::FunctionPreflight {
            first: Box::new(diagnostic("platform.provision.statement-failed", "third")),
            others: vec![
                diagnostic("platform.provision.role-collision", "first"),
                diagnostic("platform.provision.database-collision", "second"),
            ],
        };
        let (out, err) = render(Err(error.clone().into()), OutputFormat::Json, 3);
        let report: Value = serde_json::from_str(&out).unwrap();
        assert!(err.is_empty() && report["executed"] == false);
        let errors = report["diagnostics"].as_array().unwrap();
        assert_eq!(errors.len(), 3);
        let (_, err) = render(Err(error.into()), OutputFormat::Human, 3);
        for (error, name) in errors.iter().zip(["third", "first", "second"]) {
            let action = format!("recover {name}");
            assert!(error["suggestedAction"] == action && err.contains(&action));
        }
    }

    #[test]
    fn retained_only_is_complete_and_warns_once_even_with_json() {
        let (out, err) = render(Ok(retained()), OutputFormat::Json, 0);
        let report: Value = serde_json::from_str(&out).unwrap();
        assert!(report["ok"] == true && report["executed"] == false);
        assert!(report["retained"][0]["connection"] == "old");
        assert!(report["diagnostics"][0]["severity"] == "warning");
        assert_eq!(err, "warning: connection old is no longer provided. Back it up. (platform.provision.database-retained)\n");
    }

    fn interrupted() -> FunctionFailure {
        let mut first = FunctionPlan::new("app", "audit");
        first.include_password_step();
        let reached = first
            .statements
            .iter()
            .map(|s| {
                (
                    s.step,
                    if s.probe.is_some() {
                        StatementOutcome::Present
                    } else {
                        StatementOutcome::Applied
                    },
                )
            })
            .collect();
        FunctionFailure {
            error: ProvisionError::StatementNeedsPrivilege {
                step: "database.create",
                needs: Needs::CreateDb,
                scope: Scope::Server,
                database: "db".into(),
            },
            reached: FunctionOutcome {
                executed: true,
                outcomes: vec![
                    ConnectionOutcome {
                        connection: "audit".into(),
                        plan: first,
                        reached,
                    },
                    ConnectionOutcome {
                        connection: "ledger".into(),
                        plan: FunctionPlan::new("app", "ledger"),
                        reached: vec![("role.function", StatementOutcome::Created)],
                    },
                ],
                ..retained()
            },
        }
    }

    #[test]
    fn a_store_run_names_the_store_in_human_output() {
        let outcome = FunctionOutcome {
            executed: true,
            outcomes: vec![ConnectionOutcome {
                connection: FunctionPlan::STORE.into(),
                plan: FunctionPlan::new("app", FunctionPlan::STORE),
                reached: vec![("role.function", StatementOutcome::Created)],
            }],
            ..Default::default()
        };
        let (out, _) = render(Ok(outcome), OutputFormat::Human, 0);
        assert!(out.starts_with("store\ncreated  role.function\n"), "{out}");
    }

    #[test]
    fn a_complete_run_lists_the_actual_steps_in_human_and_json_output() {
        let completed = || {
            let mut outcome = interrupted().reached;
            outcome.outcomes.truncate(1);
            outcome
        };
        let (out, _) = render(Ok(completed()), OutputFormat::Json, 0);
        let report: Value = serde_json::from_str(&out).unwrap();
        assert!(report["ok"] == true && report["executed"] == true);
        assert!(report["databases"][0]["statements"][1]["step"] == "role.password");
        let (out, _) = render(Ok(completed()), OutputFormat::Human, 0);
        assert!(out.contains("applied  schema.public\ndatabase: db_app_audit"));
        assert!(out.contains("role: rw_app_audit"));
    }

    #[test]
    fn a_partial_run_keeps_rotation_outcomes_and_the_unfinished_plan() {
        let (out, err) = render(Err(interrupted()), OutputFormat::Json, 1);
        let report: Value = serde_json::from_str(&out).unwrap();
        assert!(report["executed"] == true && report["ok"] == false);
        let first = &report["databases"][0]["statements"];
        assert!(first[0]["outcome"] == "present");
        assert!(first[1]["step"] == "role.password" && first[1]["outcome"] == "applied");
        assert!(first[1]["sql"].as_str().unwrap().starts_with("\\password "));
        let second = &report["databases"][1]["statements"];
        assert!(second[0]["outcome"] == "created");
        assert!(second[1]["step"] == "database.create" && second[1]["outcome"] == "not-run");
        assert_eq!(report["diagnostics"].as_array().unwrap().len(), 2);
        assert!(err.contains("database-retained") && !out.contains("--print-sql"));
        let (out, err) = render(Err(interrupted()), OutputFormat::Human, 1);
        assert!(
            out.starts_with("connection audit\npresent  role.function\napplied  role.password\n")
        );
        assert!(out.contains("connection ledger\ncreated  role.function\n"));
        assert!(out.contains("database: db_app_ledger") && out.contains("role: rw_app_ledger"));
        assert!(err.contains("statement-needs-privilege") && !err.contains("--print-sql"));
        assert_eq!(err.matches("database-retained").count(), 1);
    }

    #[test]
    fn login_failure_names_the_credential_and_operational_failures_exit_three() {
        let error = ProvisionError::RoleLoginFailed {
            role: "rw_app".into(),
            sqlstate: Some("28P01".into()),
        };
        let (_, err) = render(Err(error.into()), OutputFormat::Human, 1);
        assert!(err.contains("credential") && !err.contains("product URL"));
        let error = ProvisionError::EffectUnconfirmed {
            step: "database.mark",
        };
        let (out, _) = render(Err(error.into()), OutputFormat::Json, 3);
        assert!(out.contains("operational-failure") && out.contains("Run provision again."));
        let mut err = Vec::new();
        let mut output = Output {
            format: OutputFormat::Json,
            version: "test",
            declared: None,
            stdout: &mut &mut [][..],
            stderr: &mut err,
        };
        assert_eq!(FunctionReport::default().write(&mut output), 3);
        assert_eq!(err, b"provision could not write its output\n");
    }
}

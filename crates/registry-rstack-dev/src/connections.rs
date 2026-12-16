// SPDX-License-Identifier: Apache-2.0
//! Declaration-bound connection mappings and credentials for the preview host.

use anyhow::{bail, ensure, Context, Result};
use registry_platform_config::service_compiler::{
    CompiledConnection as Declaration, ConnectionKind as Kind,
};
use registry_platform_yaml::{BoundedU32, LocalId};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::{Path, PathBuf},
};

use super::{
    docker::Docker,
    migrations::{self, MigrationError, MigrationSummary},
    plan::{SemanticRefusal, SemanticResult},
    preview::BuildPlan,
    preview_export::{self, StagedMigrations},
    write_private,
};

pub(super) const DATABASES_MARKER: &str = "function-postgres";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct TcpAddress {
    /// A DNS name or an IP address of the development service.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 253)))]
    host: String,
    /// The destination TCP port.
    port: BoundedU32<1, 65535>,
}

#[cfg(feature = "schema")]
pub(super) fn tcp_addresses_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut name = generator.subschema_for::<LocalId>();
    name.insert(
        "pattern".to_owned(),
        "^[a-z]([a-z0-9-]{0,28}[a-z0-9])?$".into(),
    );
    schemars::json_schema!({
        "type": "object",
        "propertyNames": name,
        "additionalProperties": generator.subschema_for::<TcpAddress>(),
    })
}

impl TcpAddress {
    fn valid_host(&self) -> bool {
        let host = &self.host;
        host.parse::<IpAddr>().is_ok()
            || (host.len() <= 253
                && host
                    .strip_suffix('.')
                    .unwrap_or(host)
                    .split('.')
                    .all(|label| {
                        let label = label.as_bytes();
                        label.len() <= 63
                            && label.first().is_some_and(u8::is_ascii_alphanumeric)
                            && label.last().is_some_and(u8::is_ascii_alphanumeric)
                            && label
                                .iter()
                                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
                    }))
    }
}

pub(super) fn check_mappings(
    declarations: &BTreeMap<LocalId, Declaration>,
    addresses: &BTreeMap<LocalId, TcpAddress>,
) -> SemanticResult<()> {
    for (key, declaration) in declarations {
        let name = key.as_str();
        if declaration.kind == Kind::Tcp && !addresses.contains_key(key) {
            return Err(SemanticRefusal::new(
                format!("/connections/{name}"),
                format!("TCP connection {name} has no development mapping."),
                format!("Set connections.{name} in dev.yaml with its host and port."),
            ));
        }
    }
    for (key, address) in addresses {
        let name = key.as_str();
        if name.len() > 30 || name.contains('_') || name.ends_with('-') {
            return Err(SemanticRefusal::new(
                format!("/connections/{name}"),
                "TCP connection names must end with a letter or digit and use at most 30 lowercase letters, digits or hyphens.",
                "Use the same valid connection name in dev.yaml and service.yaml.",
            ));
        }
        if declarations.get(key).map(|declaration| declaration.kind) != Some(Kind::Tcp) {
            return Err(SemanticRefusal::new(
                format!("/connections/{name}"),
                format!("The service declares no TCP connection named {name}."),
                format!("Remove connections.{name} from dev.yaml, or declare it as tcp in service.yaml."),
            ));
        }
        if !address.valid_host() {
            return Err(SemanticRefusal::new(
                format!("/connections/{name}/host"),
                format!("TCP connection {name} needs a DNS name or an IP address."),
                format!("Set connections.{name}.host in dev.yaml without a scheme, port or path."),
            ));
        }
    }
    Ok(())
}

/// Private inputs the preview host resolves to its HostCall values.
#[derive(Serialize)]
#[serde(
    tag = "kind",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub(super) enum HostInput {
    Postgres {
        port: u16,
        database: String,
        ca_file: PathBuf,
        credential_file: PathBuf,
    },
    Tcp(TcpAddress),
}

fn verify_staged_migrations(
    declarations: &BTreeMap<LocalId, Declaration>,
    staged: &StagedMigrations,
) -> Result<()> {
    for (name, declaration) in declarations {
        let connection = name.as_str();
        match declaration.kind {
            Kind::Tcp => ensure!(
                !staged.contains_key(name),
                "Staged migrations unexpectedly list TCP connection {connection}."
            ),
            Kind::Postgres => match (&declaration.migrations, staged.get(name)) {
                (None, None) => {}
                (None, Some(_)) => bail!(
                    "Built preview staged migrations for connection {connection}, but the service declaration omits migrations."
                ),
                (Some(_), None) => bail!(
                    "Built preview omitted staged migrations for connection {connection}."
                ),
                (Some(declared), Some(staged_files)) => {
                    let names_match = declared.files.len() == staged_files.len()
                        && declared
                            .files
                            .iter()
                            .zip(staged_files)
                            .all(|(expected, (actual, _))| expected == actual);
                    ensure!(
                        names_match,
                        "Staged migrations for connection {connection} do not match the checked service declaration."
                    );
                }
            },
        }
    }
    for name in staged.keys() {
        ensure!(
            declarations.contains_key(name),
            "Built preview staged migrations for undeclared connection {}.",
            name.as_str()
        );
    }
    Ok(())
}

fn read_staged_migrations(
    declarations: &BTreeMap<LocalId, Declaration>,
    built_preview: Option<&Path>,
) -> Result<StagedMigrations> {
    if !declarations
        .values()
        .any(|declaration| declaration.kind == Kind::Postgres)
    {
        return Ok(StagedMigrations::new());
    }
    let built =
        built_preview.context("missing built preview for PostgreSQL connection migrations")?;
    preview_export::staged_migrations(built)
}

fn start_connections(
    declarations: &BTreeMap<LocalId, Declaration>,
    used: &BTreeSet<&LocalId>,
    mut staged_migrations: StagedMigrations,
    active: impl Fn() -> Result<()>,
    mut create_input: impl FnMut(&LocalId, &Declaration) -> Result<HostInput>,
    mut run_migrations: impl FnMut(
        &str,
        &HostInput,
        Vec<(String, Vec<u8>)>,
    ) -> std::result::Result<MigrationSummary, MigrationError>,
    mut log_line: impl FnMut(&str),
) -> Result<BTreeMap<LocalId, HostInput>> {
    verify_staged_migrations(declarations, &staged_migrations)?;
    let mut inputs = BTreeMap::new();
    for (name, declaration) in declarations {
        active()?;
        let input = create_input(name, declaration)?;
        if declaration.kind == Kind::Postgres {
            active()?;
            match &declaration.migrations {
                Some(_) => {
                    let files = staged_migrations.remove(name).with_context(|| {
                        format!("missing staged migrations for connection {}", name.as_str())
                    })?;
                    let summary = run_migrations(name.as_str(), &input, files)
                        .map_err(MigrationError::into_supervisor_error)?;
                    log_line(&summary.log_line(name.as_str()));
                }
                None => {
                    log_line(&migrations::no_migrations_log_line(name.as_str()));
                }
            }
        }
        if used.contains(name) {
            inputs.insert(name.clone(), input);
        }
    }
    Ok(inputs)
}

pub(super) fn start(
    root: &Path,
    input: &super::RunInput,
    plan: &BuildPlan,
    built_preview: Option<&Path>,
    docker: &mut Option<Docker>,
    runtime: &tokio::runtime::Runtime,
    active: impl Fn() -> Result<()>,
) -> Result<BTreeMap<LocalId, HostInput>> {
    let used = plan.function_connection_names();
    let staged_migrations = if plan.has_postgres_connections() {
        active()?;
        read_staged_migrations(&plan.connections, built_preview)?
    } else {
        StagedMigrations::new()
    };
    let mut postgres_prepared = false;
    start_connections(
        &plan.connections,
        &used,
        staged_migrations,
        &active,
        |name, declaration| match declaration.kind {
            Kind::Tcp => Ok(HostInput::Tcp(
                input
                    .plan
                    .connections
                    .get(name)
                    .context("missing checked TCP connection")?
                    .clone(),
            )),
            Kind::Postgres => {
                let service = plan
                    .service_id()
                    .context("missing preview connection service ID")?;
                if !postgres_prepared {
                    if docker.is_none() {
                        docker.replace(Docker::connect()?);
                    }
                    write_private(&root.join(DATABASES_MARKER), b"")?;
                    postgres_prepared = true;
                }
                docker
                    .as_ref()
                    .context("missing connection Docker engine")?
                    .start_function_postgres(root, &input.run_id, service.as_str(), name.as_str())
                    .with_context(|| {
                        format!("cannot start PostgreSQL connection {}", name.as_str())
                    })
            }
        },
        |connection, host_input, files| {
            runtime.block_on(migrations::run_connection_migrations(
                connection, host_input, files,
            ))
        },
        |line| eprintln!("{line}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_config::service_compiler::{postgres_names, CompiledMigrations};
    use serde_json::json;
    use std::{cell::Cell, fs};

    fn local_id(name: &str) -> LocalId {
        LocalId::new(name).unwrap()
    }

    fn pg_declaration(files: Option<&[&str]>) -> Declaration {
        Declaration {
            kind: Kind::Postgres,
            migrations: files.map(|names| CompiledMigrations {
                directory: PathBuf::from("nonexistent-source-migrations"),
                files: names.iter().map(|name| (*name).to_owned()).collect(),
            }),
        }
    }

    fn tcp_declaration() -> Declaration {
        Declaration {
            kind: Kind::Tcp,
            migrations: None,
        }
    }

    fn synthetic_input(name: &LocalId, declaration: &Declaration) -> Result<HostInput> {
        match declaration.kind {
            Kind::Postgres => Ok(HostInput::Postgres {
                port: 5432,
                database: format!("db_{}", name.as_str().replace('-', "_")),
                ca_file: PathBuf::from(format!("{}-ca.pem", name.as_str())),
                credential_file: PathBuf::from(format!("{}-cred.json", name.as_str())),
            }),
            Kind::Tcp => Ok(HostInput::Tcp(
                serde_json::from_value(json!({
                    "host": format!("{}.internal", name.as_str()),
                    "port": 3270
                }))
                .unwrap(),
            )),
        }
    }

    fn assert_wire_error(
        error: &anyhow::Error,
        expected_class: &str,
        expected_exit: u8,
        expected_message: &str,
    ) {
        let expected_report = json!({
            "schema_version": "registry.rstack.error.v1",
            "status": "refused",
            "error": {
                "class": expected_class,
                "message": expected_message,
            }
        });
        assert_eq!(
            crate::error_report(error),
            (expected_report.clone(), expected_exit)
        );

        let mut wire = Vec::new();
        crate::reply(&mut wire, &crate::WorkerReply::failed(error)).unwrap();
        let crate::WorkerReply::Failed { error, operational } =
            serde_json::from_slice(&wire).unwrap()
        else {
            panic!("expected WorkerReply::Failed");
        };
        assert_eq!(operational, expected_class == "operational");
        assert_eq!(
            crate::error_report(&crate::restore_failure(error, operational)),
            (expected_report, expected_exit)
        );
    }

    fn staged_one(name: &LocalId, file: &str, sql: &[u8]) -> (LocalId, Vec<(String, Vec<u8>)>) {
        (name.clone(), vec![(file.to_owned(), sql.to_vec())])
    }

    fn write_staged_preview(root: &Path, connections: serde_json::Value, files: &[(&str, &[u8])]) {
        for (relative, bytes) in files {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(&json!({
                "staticOutput": "project/public",
                "connections": connections,
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn postgres_migrations_run_before_used_filtering_with_exact_staged_bytes_and_tcp_excluded() {
        let built = tempfile::tempdir().unwrap();
        let init_bytes = b"\xef\xbb\xbfCREATE TABLE public.init (id integer PRIMARY KEY);\r\n";
        let audit_bytes = b"CREATE TABLE public.audit (id integer PRIMARY KEY);\n";
        let accounts_bytes = b"CREATE TABLE public.accounts (id integer PRIMARY KEY);\r\n";

        write_staged_preview(
            built.path(),
            json!({
                "alpha-unused-pg": {
                    "kind": "postgres",
                    "migrations": {
                        "directory": "migrations/alpha-unused-pg",
                        "files": ["0001_init.sql", "0002_audit.sql"]
                    }
                },
                "beta-empty-pg": {
                    "kind": "postgres",
                    "migrations": {
                        "directory": "migrations/beta-empty-pg",
                        "files": []
                    }
                },
                "gamma-plain-pg": { "kind": "postgres" },
                "delta-tcp": { "kind": "tcp" },
                "epsilon-unused-tcp": { "kind": "tcp" },
                "zeta-used-pg": {
                    "kind": "postgres",
                    "migrations": {
                        "directory": "migrations/zeta-used-pg",
                        "files": ["0001_accounts.sql"]
                    }
                }
            }),
            &[
                ("migrations/alpha-unused-pg/0001_init.sql", init_bytes),
                ("migrations/alpha-unused-pg/0002_audit.sql", audit_bytes),
                ("migrations/zeta-used-pg/0001_accounts.sql", accounts_bytes),
            ],
        );

        let declarations = BTreeMap::from([
            (
                local_id("alpha-unused-pg"),
                pg_declaration(Some(&["0001_init.sql", "0002_audit.sql"])),
            ),
            (local_id("beta-empty-pg"), pg_declaration(Some(&[]))),
            (local_id("gamma-plain-pg"), pg_declaration(None)),
            (local_id("delta-tcp"), tcp_declaration()),
            (local_id("epsilon-unused-tcp"), tcp_declaration()),
            (
                local_id("zeta-used-pg"),
                pg_declaration(Some(&["0001_accounts.sql"])),
            ),
        ]);
        let (gamma, delta, zeta) = (
            local_id("gamma-plain-pg"),
            local_id("delta-tcp"),
            local_id("zeta-used-pg"),
        );
        let used = BTreeSet::from([&gamma, &delta, &zeta]);
        let staged = read_staged_migrations(&declarations, Some(built.path())).unwrap();

        let mut migrated = Vec::new();
        let mut logs = Vec::new();
        let host_inputs = start_connections(
            &declarations,
            &used,
            staged,
            || Ok(()),
            synthetic_input,
            |connection, input, files| {
                let HostInput::Postgres { database, .. } = input else {
                    panic!("migration runner received non-Postgres input for {connection}");
                };
                let highest_version = files.last().and_then(|(file, _)| {
                    registry_platform_config::service_compiler::migration_version(file)
                });
                let applied_now = files.len();
                migrated.push((connection.to_owned(), database.clone(), files));
                Ok(MigrationSummary::test_summary(highest_version, applied_now))
            },
            |line| logs.push(line.to_owned()),
        )
        .unwrap();

        assert_eq!(
            migrated,
            vec![
                (
                    "alpha-unused-pg".to_owned(),
                    "db_alpha_unused_pg".to_owned(),
                    vec![
                        ("0001_init.sql".to_owned(), init_bytes.to_vec()),
                        ("0002_audit.sql".to_owned(), audit_bytes.to_vec()),
                    ],
                ),
                (
                    "beta-empty-pg".to_owned(),
                    "db_beta_empty_pg".to_owned(),
                    Vec::new(),
                ),
                (
                    "zeta-used-pg".to_owned(),
                    "db_zeta_used_pg".to_owned(),
                    vec![("0001_accounts.sql".to_owned(), accounts_bytes.to_vec())],
                ),
            ]
        );
        assert_eq!(
            logs,
            vec![
                "Connection alpha-unused-pg: migrations at version 0002, 2 applied now.",
                "Connection beta-empty-pg: migrations at version none, 0 applied now.",
                "Connection gamma-plain-pg: no migrations declared.",
                "Connection zeta-used-pg: migrations at version 0001, 1 applied now.",
            ]
        );
        let host_names: Vec<&str> = host_inputs.keys().map(LocalId::as_str).collect();
        assert_eq!(
            host_names,
            vec!["delta-tcp", "gamma-plain-pg", "zeta-used-pg"]
        );
    }

    #[test]
    fn migration_failure_propagates_exact_message_class_and_stops_later_work() {
        let alpha = local_id("alpha-unused-pg");
        let beta = local_id("beta-used-pg");
        let gamma = local_id("gamma-tcp");
        let declarations = BTreeMap::from([
            (alpha.clone(), pg_declaration(Some(&["0001_init.sql"]))),
            (beta.clone(), pg_declaration(Some(&["0001_more.sql"]))),
            (gamma.clone(), tcp_declaration()),
        ]);
        let used = BTreeSet::from([&beta, &gamma]);

        for (code, class, exit, plain) in [
            (
                "migrations.changed",
                "domain",
                1,
                "Connection alpha-unused-pg: migration 0001_init.sql differs from the copy applied to the database. Restore the applied content and put the change in a new file numbered above 0001.",
            ),
            (
                "migrations.locked",
                "operational",
                3,
                "Could not acquire the migration lock for connection alpha-unused-pg within 60s.",
            ),
            (
                "migrations.unreachable",
                "operational",
                3,
                "Connection alpha-unused-pg: rstack dev could not reach the development database for this connection. Check that Docker is running and that the run's database container has not stopped, then run rstack dev start again.",
            ),
            (
                "migrations.untrusted-certificate",
                "operational",
                3,
                "Connection alpha-unused-pg: the development database certificate did not verify against this run's own certificate authority. This is a fault in the run, not in the project. Run rstack dev start again.",
            ),
        ] {
            let staged = BTreeMap::from([
                staged_one(&alpha, "0001_init.sql", b"SELECT 1;\n"),
                staged_one(&beta, "0001_more.sql", b"SELECT 2;\n"),
            ]);
            let mut created = Vec::new();
            let mut migrated = Vec::new();
            let mut logs = Vec::new();
            let error = start_connections(
                &declarations,
                &used,
                staged,
                || Ok(()),
                |name, declaration| {
                    created.push(name.as_str().to_owned());
                    synthetic_input(name, declaration)
                },
                |connection, _input, _files| {
                    migrated.push(connection.to_owned());
                    Err(MigrationError::test_error(code, plain))
                },
                |line| logs.push(line.to_owned()),
            )
            .err()
            .unwrap_or_else(|| panic!("{code}: expected migration failure"));

            assert_wire_error(&error, class, exit, &format!("{plain} ({code})"));
            assert_eq!(created, vec!["alpha-unused-pg"], "{code}");
            assert_eq!(migrated, vec!["alpha-unused-pg"], "{code}");
            assert!(logs.is_empty(), "{code}");
        }
    }

    #[test]
    fn staged_migrations_inventory_must_agree_with_declarations_before_applying() {
        let (ledger, extra, relay) = (local_id("ledger"), local_id("extra"), local_id("relay"));
        let sql = b"SELECT 'secret-migration-body';\n";
        let cases = [
            (
                "declared empty folder missing from staged bundle",
                "omitted staged migrations for connection ledger",
                BTreeMap::from([(ledger.clone(), pg_declaration(Some(&[])))]),
                StagedMigrations::new(),
            ),
            (
                "undeclared migrations key unexpectedly staged empty",
                "declaration omits migrations",
                BTreeMap::from([(ledger.clone(), pg_declaration(None))]),
                BTreeMap::from([(ledger.clone(), Vec::new())]),
            ),
            (
                "staged filename differs from declaration",
                "do not match the checked service declaration",
                BTreeMap::from([(ledger.clone(), pg_declaration(Some(&["0001_init.sql"])))]),
                BTreeMap::from([staged_one(&ledger, "0001_other.sql", sql)]),
            ),
            (
                "staged file list has extra file",
                "do not match the checked service declaration",
                BTreeMap::from([(ledger.clone(), pg_declaration(Some(&["0001_init.sql"])))]),
                BTreeMap::from([(
                    ledger.clone(),
                    vec![
                        ("0001_init.sql".to_owned(), sql.to_vec()),
                        ("0002_extra.sql".to_owned(), sql.to_vec()),
                    ],
                )]),
            ),
            (
                "staged file list is empty when declaration has files",
                "do not match the checked service declaration",
                BTreeMap::from([(ledger.clone(), pg_declaration(Some(&["0001_init.sql"])))]),
                BTreeMap::from([(ledger.clone(), Vec::new())]),
            ),
            (
                "staged migrations include undeclared connection",
                "undeclared connection extra",
                BTreeMap::from([(ledger.clone(), pg_declaration(None))]),
                BTreeMap::from([(extra, Vec::new())]),
            ),
            (
                "staged migrations include tcp connection",
                "unexpectedly list TCP connection relay",
                BTreeMap::from([(relay.clone(), tcp_declaration())]),
                BTreeMap::from([(relay, Vec::new())]),
            ),
        ];

        for (label, expected_text, declarations, staged) in cases {
            let mut created = 0usize;
            let mut migrated = 0usize;
            let error = start_connections(
                &declarations,
                &BTreeSet::new(),
                staged,
                || Ok(()),
                |name, declaration| {
                    created += 1;
                    synthetic_input(name, declaration)
                },
                |_connection, _input, _files| {
                    migrated += 1;
                    Ok(MigrationSummary::test_summary(None, 0))
                },
                |_line| {},
            )
            .err()
            .unwrap_or_else(|| panic!("{label}: expected staged inventory refusal"));

            let message = error.to_string();
            assert!(
                message.contains(expected_text) && !message.contains("secret-migration-body"),
                "{label}: unexpected diagnostic: {message}"
            );
            assert_eq!(
                created, 0,
                "{label}: must not start connections on mismatch"
            );
            assert_eq!(
                migrated, 0,
                "{label}: must not apply migrations on mismatch"
            );
        }
    }

    #[test]
    fn cancellation_stops_before_later_connections_or_migrations() {
        let (alpha, beta) = (local_id("alpha-pg"), local_id("beta-pg"));
        let declarations = BTreeMap::from([
            (alpha.clone(), pg_declaration(Some(&["0001_init.sql"]))),
            (beta.clone(), pg_declaration(Some(&["0001_next.sql"]))),
        ]);
        let used = BTreeSet::from([&alpha, &beta]);

        // Cancel (2) between alpha Postgres start and migration, and (3) before beta starts.
        for (cancel_at, expected_migrated, expected_logs) in [
            (2usize, Vec::<&str>::new(), Vec::<&str>::new()),
            (
                3,
                vec!["alpha-pg"],
                vec!["Connection alpha-pg: migrations at version 0001, 1 applied now."],
            ),
        ] {
            let checks = Cell::new(0usize);
            let mut created = Vec::new();
            let mut migrated = Vec::new();
            let mut logs = Vec::new();
            let staged = BTreeMap::from([
                staged_one(&alpha, "0001_init.sql", b"SELECT 1;\n"),
                staged_one(&beta, "0001_next.sql", b"SELECT 2;\n"),
            ]);
            let error = start_connections(
                &declarations,
                &used,
                staged,
                || {
                    let count = checks.get() + 1;
                    checks.set(count);
                    ensure!(count != cancel_at, "development run was stopped");
                    Ok(())
                },
                |name, declaration| {
                    created.push(name.as_str().to_owned());
                    synthetic_input(name, declaration)
                },
                |connection, _input, _files| {
                    migrated.push(connection.to_owned());
                    Ok(MigrationSummary::test_summary(Some(1), 1))
                },
                |line| logs.push(line.to_owned()),
            )
            .err()
            .expect("cancellation must stop startup");

            assert_eq!(error.to_string(), "development run was stopped");
            assert_eq!(created, vec!["alpha-pg"]);
            assert_eq!(migrated, expected_migrated);
            assert_eq!(logs, expected_logs);
        }
    }

    #[test]
    fn read_staged_migrations_uses_built_preview_only_when_postgres_declared() {
        let tcp_only = BTreeMap::from([(local_id("relay"), tcp_declaration())]);
        assert!(read_staged_migrations(&tcp_only, None).unwrap().is_empty());

        let ledger = local_id("ledger");
        let pg_empty = BTreeMap::from([(ledger.clone(), pg_declaration(Some(&[])))]);
        let missing = read_staged_migrations(&pg_empty, None).unwrap_err();
        assert!(missing.to_string().contains("missing built preview"));

        let built = tempfile::tempdir().unwrap();
        write_staged_preview(
            built.path(),
            json!({ "ledger": { "kind": "postgres" } }),
            &[],
        );

        // Declared empty folder disagrees with absent migrations key in built manifest.
        let staged = read_staged_migrations(&pg_empty, Some(built.path())).unwrap();
        let mut created = 0usize;
        let empty_vs_absent = start_connections(
            &pg_empty,
            &BTreeSet::new(),
            staged,
            || Ok(()),
            |name, declaration| {
                created += 1;
                synthetic_input(name, declaration)
            },
            |_connection, _input, _files| unreachable!("mismatch must stop before migration"),
            |_line| {},
        )
        .err()
        .expect("empty vs absent must be refused");
        assert!(empty_vs_absent.to_string().contains("ledger"));
        assert_eq!(created, 0);

        // Declared absent migrations key agrees with absent migrations key in built manifest.
        let pg_no_migrations = BTreeMap::from([(ledger, pg_declaration(None))]);
        let staged = read_staged_migrations(&pg_no_migrations, Some(built.path())).unwrap();
        let mut logs = Vec::new();
        start_connections(
            &pg_no_migrations,
            &BTreeSet::new(),
            staged,
            || Ok(()),
            synthetic_input,
            |_connection, _input, _files| unreachable!("omitted migrations must skip SQL"),
            |line| logs.push(line.to_owned()),
        )
        .unwrap();
        assert_eq!(logs, vec!["Connection ledger: no migrations declared."]);
    }

    #[test]
    fn tcp_connections_need_a_matching_dev_yaml_mapping() {
        let declarations = BTreeMap::from([
            (
                LocalId::new("ledger").unwrap(),
                Declaration {
                    kind: Kind::Postgres,
                    migrations: None,
                },
            ),
            (
                LocalId::new("mainframe").unwrap(),
                Declaration {
                    kind: Kind::Tcp,
                    migrations: None,
                },
            ),
        ]);
        let missing = check_mappings(&declarations, &BTreeMap::new()).unwrap_err();
        assert!(missing
            .to_string()
            .contains("dev.yaml /connections/mainframe"));
        assert!(missing.to_string().contains("connections.mainframe"));

        let addresses: BTreeMap<LocalId, TcpAddress> = serde_json::from_value(json!({
            "mainframe": {"host": "::1", "port": 3270}
        }))
        .unwrap();
        assert!(check_mappings(&declarations, &addresses).is_ok());
        for name in ["ledger", "unlisted"] {
            let mut extra = addresses.clone();
            extra.insert(
                LocalId::new(name).unwrap(),
                addresses.values().next().unwrap().clone(),
            );
            assert!(check_mappings(&declarations, &extra)
                .unwrap_err()
                .to_string()
                .contains(&format!("dev.yaml /connections/{name}")));
        }
    }

    #[test]
    fn tcp_mapping_refuses_a_trailing_hyphen() {
        let name = LocalId::new("ledger-").unwrap();
        let declarations = BTreeMap::from([(
            name,
            Declaration {
                kind: Kind::Tcp,
                migrations: None,
            },
        )]);
        let addresses = serde_json::from_value(json!({
            "ledger-": {"host": "localhost", "port": 1234}
        }))
        .unwrap();
        let refusal = check_mappings(&declarations, &addresses).unwrap_err();
        assert!(refusal.to_string().contains("/connections/ledger-"));
        assert!(refusal.to_string().contains("end with a letter or digit"));
    }

    #[test]
    fn postgres_names_are_bounded_and_distinguish_normalised_names() {
        let service = "s".repeat(64);
        let connection = "a".repeat(30);
        let (database, role) = postgres_names(&service, &connection);
        assert!(database.len() <= 63 && role.len() <= 63);
        assert_ne!(database, role);
        assert_eq!(postgres_names(&service, &connection), (database, role));
        assert_ne!(
            postgres_names("service-a", "ledger"),
            postgres_names("service_a", "ledger")
        );
        assert_ne!(
            postgres_names(&service, &connection),
            postgres_names(&service, "elsewhere")
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use registry_platform_config::service_compiler::{postgres_names, valid_connection_name};
use zeroize::Zeroizing;

use super::{
    apply, bounded_call, call_error, connect_database, connect_failed, inspect_database,
    inspect_role, unreadable, verify_floor, verify_login, AdminConfig, Client, DatabaseInspection,
    Probe, ProvisionError, RoleInspection, Scope, StatementOutcome,
};
use crate::{sql, FunctionPlan, RoleCredential};

/// The actual plan for one connection and the outcomes of its completed
/// statements in plan order. On failure, the remaining statements did not
/// return a confirmed outcome.
#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(serde::Serialize))]
pub struct ConnectionOutcome {
    pub connection: String,
    #[cfg_attr(feature = "cli", serde(skip))]
    pub plan: FunctionPlan,
    pub reached: Vec<(&'static str, StatementOutcome)>,
}

/// Statements are in connection-name order, followed by warnings for the
/// databases this service no longer provides. No verifier is retained.
#[derive(Debug, Default)]
#[cfg_attr(feature = "cli", derive(serde::Serialize))]
pub struct FunctionOutcome {
    pub executed: bool,
    pub outcomes: Vec<ConnectionOutcome>,
    pub retained: Vec<RetainedDatabase>,
    pub diagnostics: Vec<FunctionDiagnostic>,
}

/// A preflight failure has an empty record. During execution, the last
/// connection in the record is the one that failed, even on its first step.
#[derive(Debug)]
pub struct FunctionFailure {
    pub error: ProvisionError,
    pub reached: FunctionOutcome,
}

impl From<ProvisionError> for FunctionFailure {
    fn from(error: ProvisionError) -> Self {
        Self {
            error,
            reached: FunctionOutcome::default(),
        }
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(serde::Serialize))]
pub struct RetainedDatabase {
    pub connection: String,
    pub database: String,
    pub role: String,
}

/// A refusal or retention warning, located at the manifest connection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "cli",
    derive(serde::Serialize),
    serde(into = "registry_platform_yaml::Diagnostic")
)]
pub struct FunctionDiagnostic {
    pub code: &'static str,
    pub path: String,
    pub message: String,
    pub suggested_action: String,
    pub step: Option<&'static str>,
}

const RETAINED: &str = "platform.provision.database-retained";
const CREDENTIAL_INVALID: &str = "platform.provision.credential-invalid";
const TRANSPORT_UNSUPPORTED: &str = "platform.provision.transport-unsupported";

#[cfg(feature = "cli")]
impl From<FunctionDiagnostic> for registry_platform_yaml::Diagnostic {
    fn from(value: FunctionDiagnostic) -> Self {
        let FunctionDiagnostic {
            code,
            path,
            message,
            suggested_action,
            ..
        } = value;
        if code == RETAINED {
            Self::warning(code, path, message, suggested_action)
        } else {
            Self::error(code, path, message, suggested_action)
        }
    }
}

#[cfg(feature = "cli")]
impl FunctionDiagnostic {
    pub fn status(&self) -> crate::cli::ReportStatus {
        use crate::cli::ReportStatus;
        match self.code {
            RETAINED => ReportStatus::Complete,
            CREDENTIAL_INVALID | TRANSPORT_UNSUPPORTED => ReportStatus::UsageError,
            "platform.provision.statement-failed" | "platform.provision.effect-unconfirmed" => {
                ReportStatus::OperationalFailure
            }
            _ => ReportStatus::DomainRefusal,
        }
    }
}

fn check_refusals(refusals: Vec<FunctionDiagnostic>) -> Result<(), ProvisionError> {
    let mut refusals = refusals.into_iter();
    if let Some(first) = refusals.next() {
        return Err(ProvisionError::FunctionPreflight {
            first: Box::new(first),
            others: refusals.collect(),
        });
    }
    Ok(())
}

struct Target<'a> {
    plan: FunctionPlan,
    credential: &'a RoleCredential,
    role_present: bool,
    database_present: bool,
}

fn prepare<'a>(
    service: &str,
    connections: &'a [(&'a str, RoleCredential)],
) -> Result<BTreeMap<&'a str, Target<'a>>, ProvisionError> {
    let mut targets = BTreeMap::new();
    let mut refusals = Vec::new();
    for &(connection, ref credential) in connections {
        let plan = FunctionPlan::new(service, connection);
        let password = credential.password();
        if credential.name != plan.role
            || !(43..=128).contains(&password.len())
            || !password
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || targets.contains_key(connection)
        {
            let (message, flag) = if connection == FunctionPlan::STORE {
                (
                    "the credential file for the store is missing, unreadable, \
                     or not the store's credential"
                        .to_owned(),
                    "--store".to_owned(),
                )
            } else {
                (
                    format!(
                        "the credential file for connection {connection} is missing, unreadable, \
                         or not this connection's credential"
                    ),
                    format!("--provided {connection}"),
                )
            };
            let file = FunctionPlan::credential_file(connection);
            refusals.push(FunctionDiagnostic {
                code: CREDENTIAL_INVALID,
                path: FunctionPlan::path(connection),
                step: None,
                message,
                suggested_action: format!(
                    "Render the connections again to create {file}, or delete \
                     it and render again. On Kubernetes, create it with rstack service provision \
                     --manifest <FILE> {flag} \
                     --print-sql --credential-directory <DIR> and put it in the Secret. \
                     The user that runs provision must be able to read it."
                ),
            });
            continue;
        }
        targets.insert(
            connection,
            Target {
                plan,
                credential,
                role_present: false,
                database_present: false,
            },
        );
    }
    refusals.sort_by(|a, b| a.path.cmp(&b.path));
    check_refusals(refusals)?;
    Ok(targets)
}

const ROLE: &str = "role.function";
const DATABASE: &str = "database.create";

fn collision(connection: &str, plan: &FunctionPlan, step: &'static str) -> FunctionDiagnostic {
    let (code, kind, name, effect) = if step == ROLE {
        (
            "platform.provision.role-collision",
            "role",
            &plan.role,
            "altered",
        )
    } else {
        (
            "platform.provision.database-collision",
            "database",
            &plan.database,
            "adopted",
        )
    };
    let name = sql::quote_identifier(name);
    let qualified = plan.marker.trim_start_matches("registry-functions:");
    let owner = match qualified.strip_suffix(&format!("/{}", FunctionPlan::STORE)) {
        Some(service) if connection == FunctionPlan::STORE => format!("the store of {service}"),
        _ => format!("connection {qualified}"),
    };
    FunctionDiagnostic {
        code,
        path: FunctionPlan::path(connection),
        step: Some(step),
        message: format!(
            "the {kind} {name} already exists and is not marked for {owner}. \
             It is not {effect}"
        ),
        suggested_action: format!(
            "If the {kind} belongs to this connection, for example after a restore that did not keep comments, \
             mark it as an administrator: COMMENT ON {} {name} IS {}; then run provision again.",
            kind.to_ascii_uppercase(), sql::quote_literal(&plan.marker)
        ),
    }
}

impl DatabaseInspection {
    // CREATE DATABASE cannot share a transaction with COMMENT. Only this
    // closed, uncommented state can be resumed before marking.
    fn adoptable(&self) -> bool {
        self.marked || (self.uncommented && !self.open)
    }
}

fn catalog_failure(
    error: ProvisionError,
    connection: &str,
    others: Vec<FunctionDiagnostic>,
) -> ProvisionError {
    // A failed read stops inspection. Preserve any earlier collisions, but
    // give the operational failure precedence over the domain refusals.
    ProvisionError::FunctionPreflight {
        first: Box::new(FunctionDiagnostic {
            code: error.code(),
            path: if connection.is_empty() {
                String::new()
            } else {
                FunctionPlan::path(connection)
            },
            step: error.step(),
            message: error.to_string(),
            suggested_action: "Check the PostgreSQL server log, then run provision again."
                .to_owned(),
        }),
        others,
    }
}

fn check_catalog(
    connection: &str,
    target: &mut Target<'_>,
    role: Option<RoleInspection>,
    database: Option<DatabaseInspection>,
    refusals: &mut Vec<FunctionDiagnostic>,
) {
    let plan = &mut target.plan;
    let refused = |error: ProvisionError| FunctionDiagnostic {
        code: error.code(),
        path: FunctionPlan::path(connection),
        step: error.step(),
        message: error.to_string(),
        suggested_action:
            "Correct the existing object as an administrator, then run provision again.".to_owned(),
    };
    if let Some(role) = role {
        target.role_present = true;
        if !role.marked {
            refusals.push(collision(connection, plan, ROLE));
        } else if let Err(error) = role.check(ROLE, &plan.role, true, true) {
            refusals.push(refused(error));
        } else {
            plan.include_password_step();
        }
    }
    if let Some(database) = database {
        target.database_present = true;
        if !database.adoptable() {
            refusals.push(collision(connection, plan, DATABASE));
        } else if let Err(error) = database.check(&plan.database) {
            refusals.push(refused(error));
        }
    }
}

impl RetainedDatabase {
    fn warning(&self) -> FunctionDiagnostic {
        let removed = if self.connection == FunctionPlan::STORE {
            "the store is no longer declared".to_owned()
        } else {
            format!("connection {} is no longer provided", self.connection)
        };
        FunctionDiagnostic {
            code: RETAINED,
            path: FunctionPlan::path(&self.connection),
            message: format!(
                "{removed}. Its database {} and role {} are kept. Nothing was dropped.",
                sql::quote_identifier(&self.database),
                sql::quote_identifier(&self.role)
            ),
            suggested_action: "Back up or drop the database yourself when you no longer need it."
                .to_owned(),
            step: None,
        }
    }
}

fn retained_database(service: &str, connection: &str, actual: &str) -> Option<RetainedDatabase> {
    if connection != FunctionPlan::STORE
        && !connection
            .parse()
            .is_ok_and(|id| valid_connection_name(&id))
    {
        return None;
    }
    let (database, role) = postgres_names(service, connection);
    (database == actual).then(|| RetainedDatabase {
        connection: connection.to_owned(),
        database,
        role,
    })
}

async fn retained_databases(
    server: &Client,
    service: &str,
    targets: &BTreeMap<&str, Target<'_>>,
    store_declared: bool,
) -> Result<Vec<RetainedDatabase>, ProvisionError> {
    const STEP: &str = "database.mark";
    let prefix = format!("registry-functions:{service}/");
    let rows = bounded_call(server.query(
        "SELECT datname, pg_catalog.substr(marker, pg_catalog.length($1::text) + 1) \
           FROM (SELECT datname, pg_catalog.shobj_description(oid, 'pg_database') AS marker \
                   FROM pg_catalog.pg_database) d \
          WHERE pg_catalog.starts_with(marker, $1::text)",
        &[&prefix],
    ))
    .await
    .map_err(|failure| call_error(STEP, failure))?;
    let mut retained = Vec::new();
    for row in rows {
        let actual: &str = row.try_get(0).map_err(|_| unreadable(STEP))?;
        let connection: &str = row.try_get(1).map_err(|_| unreadable(STEP))?;
        // A declared store is kept by its declaration, selected or not.
        let declared = store_declared && connection == FunctionPlan::STORE;
        if !targets.contains_key(connection) && !declared {
            if let Some(database) = retained_database(service, connection, actual) {
                retained.push(database);
            }
        }
    }
    retained.sort_by(|a, b| a.connection.cmp(&b.connection));
    Ok(retained)
}

// The role statement and comment travel in one implicit transaction.
// The verifier lives only for this call and never enters a printable plan.
async fn run_target(
    server: &Client,
    admin: &AdminConfig,
    target: &Target<'_>,
    reached: &mut Vec<(&'static str, StatementOutcome)>,
) -> Result<(), ProvisionError> {
    let plan = &target.plan;
    for statement in &plan.statements {
        let step = statement.step;
        let outcome = match &statement.probe {
            Some(Probe::Role { .. }) if target.role_present => StatementOutcome::Present,
            _ if step == ROLE || step == FunctionPlan::PASSWORD => {
                let verifier = Zeroizing::new(postgres_protocol::password::scram_sha_256(
                    target.credential.password().as_bytes(),
                ));
                let (sql, outcome) = if step == FunctionPlan::PASSWORD {
                    (
                        sql::alter_role_password_sql(&plan.role, &verifier),
                        StatementOutcome::Applied,
                    )
                } else {
                    (
                        sql::create_function_role_sql(&plan.role, &plan.marker, Some(&verifier)),
                        StatementOutcome::Created,
                    )
                };
                apply(
                    server,
                    &plan.database,
                    statement,
                    step,
                    &Zeroizing::new(sql),
                )
                .await?;
                outcome
            }
            Some(Probe::Database { .. }) if target.database_present => StatementOutcome::Present,
            Some(Probe::Database { .. }) | None => {
                let database;
                let session = match statement.scope {
                    Scope::Server => server,
                    Scope::Database => {
                        database = connect_database(admin, &plan.database).await?;
                        &database.client
                    }
                };
                apply(
                    session,
                    &plan.database,
                    statement,
                    statement.step,
                    statement.executable(),
                )
                .await?;
                if statement.probe.is_some() {
                    StatementOutcome::Created
                } else {
                    StatementOutcome::Applied
                }
            }
            Some(_) => return Err(unreadable(statement.step)),
        };
        reached.push((step, outcome));
    }
    verify_login(admin, &plan.database, target.credential).await
}

/// Provision declared PostgreSQL connections over verified TLS. The caller
/// supplies the exported service ID and selected manifest connection names,
/// with [`FunctionPlan::STORE`] for the service store. An empty selection
/// lists retained databases without changing the server. The store's
/// database is retained only when the manifest no longer declares a store.
pub async fn execute_functions(
    admin: &AdminConfig,
    service: &str,
    connections: &[(&str, RoleCredential)],
    store_declared: bool,
) -> Result<FunctionOutcome, FunctionFailure> {
    if !admin.uses_verified_tls() {
        return Err(ProvisionError::FunctionPreflight {
            first: Box::new(FunctionDiagnostic {
                code: TRANSPORT_UNSUPPORTED,
                path: String::new(),
                step: None,
                message: "function database provisioning requires verified TLS".to_owned(),
                suggested_action: "Use a verified TLS administrator connection.".to_owned(),
            }),
            others: Vec::new(),
        }
        .into());
    }
    let mut targets = prepare(service, connections)?;
    let server = admin.connect(None).await.map_err(connect_failed)?;
    if let Err(error) = verify_floor(&server.client).await {
        return Err(match error {
            ProvisionError::UnsupportedPostgres => error,
            _ => catalog_failure(error, "", Vec::new()),
        }
        .into());
    }

    let mut refusals = Vec::new();
    for (name, target) in &mut targets {
        let plan = &target.plan;
        let marker = Some(plan.marker.as_str());
        let empty_members = std::collections::BTreeSet::new();
        let role = inspect_role(
            &server.client,
            ROLE,
            &plan.role,
            &empty_members,
            None,
            &plan.database,
            marker,
        )
        .await
        .map_err(|error| catalog_failure(error, name, std::mem::take(&mut refusals)))?;
        let database = inspect_database(&server.client, &plan.database, marker).await;
        match database {
            Ok(database) => check_catalog(name, target, role, database, &mut refusals),
            Err(error) => {
                check_catalog(name, target, role, None, &mut refusals);
                return Err(catalog_failure(error, name, refusals).into());
            }
        }
    }
    check_refusals(refusals)?;
    let retained = retained_databases(&server.client, service, &targets, store_declared)
        .await
        .map_err(|error| catalog_failure(error, "", Vec::new()))?;

    let mut report = FunctionOutcome {
        executed: !targets.is_empty(),
        outcomes: Vec::with_capacity(targets.len()),
        diagnostics: retained.iter().map(RetainedDatabase::warning).collect(),
        retained,
    };
    for (name, target) in targets {
        let mut reached = Vec::with_capacity(target.plan.statements.len());
        let result = run_target(&server.client, admin, &target, &mut reached).await;
        report.outcomes.push(ConnectionOutcome {
            connection: name.to_owned(),
            plan: target.plan,
            reached,
        });
        if let Err(error) = result {
            return Err(FunctionFailure {
                error,
                reached: report,
            });
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{admin_config_with_resolver, RoleCredential};
    use registry_platform_config::DatabaseTransport;

    #[tokio::test]
    async fn even_a_list_only_run_refuses_plaintext_before_connecting() {
        let admin = admin_config_with_resolver(
            "postgresql://fixture:synthetic-canary@localhost/postgres",
            None,
            DatabaseTransport::LoopbackPlaintext,
            &|_| Ok(vec![std::net::Ipv4Addr::LOCALHOST.into()]),
        )
        .unwrap();
        let failure = execute_functions(&admin, "service", &[], false)
            .await
            .unwrap_err();
        assert!(!failure.reached.executed);
        assert!(failure.reached.outcomes.is_empty());
        let error = failure.error;
        assert_eq!(error.code(), "platform.provision.transport-unsupported");
        assert!(!error.may_have_run_statements());
        assert!(!format!("{error:?} {error}").contains("synthetic-canary"));
    }

    fn credential(name: &str, length: usize) -> RoleCredential {
        RoleCredential::new(FunctionPlan::new("service", name).role, "a".repeat(length))
    }

    #[test]
    fn preflight_keeps_every_invalid_credential_in_connection_order() {
        let targets = [
            ("reports", RoleCredential::new("wrong-role", "z".repeat(43))),
            ("ledger", credential("ledger", 42)),
            ("records", credential("records", 129)),
            (
                "audit",
                RoleCredential::new(credential("audit", 43).name, "!".repeat(43)),
            ),
        ];
        let Err(error) = prepare("service", &targets) else {
            panic!("accepted invalid credentials")
        };
        assert_eq!(error.code(), "platform.provision.credential-invalid");
        assert!(!error.may_have_run_statements());
        assert_eq!(
            error
                .function_refusals()
                .map(|d| d.path.as_str())
                .collect::<Vec<_>>(),
            [
                "/connections/audit",
                "/connections/ledger",
                "/connections/records",
                "/connections/reports"
            ]
        );
        for diagnostic in error.function_refusals() {
            let connection = diagnostic.path.strip_prefix("/connections/").unwrap();
            assert!(diagnostic.suggested_action.contains(&format!(
                "rstack service provision --manifest <FILE> --provided {connection} \
                 --print-sql --credential-directory <DIR>"
            )));
        }
        let text = format!("{error:?} {error}");
        for canary in [
            "wrong-role",
            &"z".repeat(43),
            &"!".repeat(43),
            &"a".repeat(42),
        ] {
            assert!(!text.contains(canary));
        }
    }

    #[test]
    fn prepare_orders_valid_targets_and_refuses_duplicate_credentials() {
        let targets = [
            ("reports", credential("reports", 128)),
            ("audit", credential("audit", 43)),
        ];
        let plans = prepare("service", &targets).unwrap();
        assert_eq!(
            plans.keys().copied().collect::<Vec<_>>(),
            ["audit", "reports"]
        );
        let duplicates = [
            ("audit", credential("audit", 43)),
            ("audit", credential("audit", 44)),
        ];
        assert!(prepare("service", &duplicates).is_err());
    }

    #[test]
    fn a_marked_existing_role_adds_a_printable_password_step_to_its_plan() {
        let inputs = [("records", credential("records", 43))];
        let mut targets = prepare("service", &inputs).unwrap();
        let target = targets.get_mut("records").unwrap();
        let mut refusals = Vec::new();
        let role = RoleInspection {
            login: true,
            privileged: false,
            inherits: false,
            redirected: false,
            other_membership: false,
            without_grant: false,
            marked: true,
        };
        check_catalog("records", target, Some(role), None, &mut refusals);
        assert!(refusals.is_empty());
        let plan = &target.plan;
        assert_eq!(plan.statements.len(), 8);
        let password = &plan.statements[1];
        assert_eq!(password.step, "role.password");
        assert_eq!(password.scope, Scope::Server);
        assert_eq!(password.needs, crate::Needs::CreateRole);
        assert_eq!(
            password.printable,
            format!("\\password {}", sql::quote_identifier(&plan.role))
        );
        assert_eq!(plan.statements[2].step, DATABASE);
    }

    #[test]
    fn only_a_closed_database_without_a_comment_can_resume_unmarked() {
        let mut database = DatabaseInspection {
            can_act: true,
            template: false,
            marked: false,
            uncommented: true,
            open: false,
        };
        assert!(database.adoptable());
        database.open = true;
        assert!(!database.adoptable());
        database.open = false;
        database.uncommented = false;
        assert!(!database.adoptable());
        database.marked = true;
        assert!(database.adoptable());
        database.template = true;
        assert!(database.check("db").is_err());
        database.template = false;
        database.can_act = false;
        assert!(database.check("db").is_err());
    }

    #[test]
    fn collisions_keep_both_connections_and_only_suggest_the_expected_markers() {
        let inputs = [
            ("records", credential("records", 43)),
            ("ledger", credential("ledger", 43)),
        ];
        let mut targets = prepare("service", &inputs).unwrap();
        let mut refusals = Vec::new();
        for (name, target) in &mut targets {
            let role = (*name == "ledger").then_some(RoleInspection {
                login: true,
                privileged: true,
                inherits: false,
                redirected: false,
                other_membership: false,
                without_grant: false,
                marked: false,
            });
            let database = (*name == "records").then_some(DatabaseInspection {
                can_act: true,
                template: false,
                marked: false,
                uncommented: true,
                open: true,
            });
            check_catalog(name, target, role, database, &mut refusals);
        }
        let ledger = &targets["ledger"].plan;
        let records = &targets["records"].plan;
        let error = check_refusals(refusals).unwrap_err();
        assert_eq!(error.code(), "platform.provision.role-collision");
        assert_eq!(error.step(), Some("role.function"));
        assert!(!error.may_have_run_statements());
        let diagnostics: Vec<_> = error.function_refusals().collect();
        assert_eq!(diagnostics.len(), 2);
        assert!(diagnostics[0].suggested_action.contains("COMMENT ON ROLE"));
        assert!(diagnostics[0].suggested_action.contains(&ledger.marker));
        assert_eq!(diagnostics[1].code, "platform.provision.database-collision");
        assert!(diagnostics[1]
            .suggested_action
            .contains("COMMENT ON DATABASE"));
        assert!(diagnostics[1].suggested_action.contains(&records.marker));
    }

    #[test]
    fn a_catalog_read_failure_keeps_prior_refusals_and_reports_no_writes() {
        let plan = FunctionPlan::new("service", "ledger");
        let error = catalog_failure(
            unreadable(DATABASE),
            "records",
            vec![collision("ledger", &plan, ROLE)],
        );
        assert_eq!(error.code(), "platform.provision.statement-failed");
        assert!(!error.may_have_run_statements());
        let diagnostics: Vec<_> = error.function_refusals().collect();
        assert_eq!(diagnostics.len(), 2);
        assert_eq!(diagnostics[0].path, "/connections/records");
        assert_eq!(diagnostics[1].path, "/connections/ledger");
        #[cfg(feature = "cli")]
        assert_eq!(
            diagnostics[0].status(),
            crate::cli::ReportStatus::OperationalFailure
        );
    }

    #[test]
    fn the_store_is_named_as_the_store_in_refusals_and_retention() {
        let store = FunctionPlan::STORE;
        let Err(error) = prepare("service", &[(store, credential("ledger", 43))]) else {
            panic!("accepted another connection's credential for the store")
        };
        let refusal = error.function_refusals().next().unwrap();
        assert_eq!(refusal.path, "/store");
        assert!(refusal.message.contains("the store"));
        assert!(refusal.suggested_action.contains("service-store"));
        assert!(refusal.suggested_action.contains("--store --print-sql"));
        assert!(!format!("{refusal:?}").contains("connection-_store"));

        let plan = FunctionPlan::new("service", store);
        let collision = collision(store, &plan, ROLE);
        assert_eq!(collision.path, "/store");
        assert!(collision
            .message
            .contains("is not marked for the store of service"));
        assert!(collision.suggested_action.contains(&plan.marker));

        let kept = retained_database("service", store, &plan.database).unwrap();
        assert_eq!(kept.role, plan.role);
        let warning = kept.warning();
        assert_eq!(warning.code, "platform.provision.database-retained");
        assert_eq!(warning.path, "/store");
        assert!(warning.message.starts_with(&format!(
            "the store is no longer declared. Its database {} and role {} are kept. Nothing was dropped.",
            sql::quote_identifier(&plan.database),
            sql::quote_identifier(&plan.role)
        )));
        assert!(retained_database("service", "_other", &plan.database).is_none());
    }

    #[test]
    fn retention_never_reports_arbitrary_catalog_text() {
        let plan = FunctionPlan::new("service", "ledger");
        let kept = retained_database("service", "ledger", &plan.database).unwrap();
        assert_eq!(kept.role, plan.role);
        assert!(retained_database("service", "ledger", "unexpected").is_none());
        assert!(retained_database("service", "ledger\nother", &plan.database).is_none());
        let warning = kept.warning();
        assert_eq!(warning.code, "platform.provision.database-retained");
        assert!(warning.message.contains(&plan.database));
        #[cfg(feature = "cli")]
        assert_eq!(
            serde_json::to_value(warning).unwrap()["severity"],
            "warning"
        );
    }
}

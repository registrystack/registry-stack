// SPDX-License-Identifier: Apache-2.0
//! Runs a [`Plan`] against a server as an administrator.
//!
//! Every statement runs on its own, so a refusal names exactly one step. No
//! error carries statement text, a URL, a password, a verifier or a driver
//! message: errors name the step, the object and the SQLSTATE.

mod functions;

use std::collections::BTreeSet;
use std::fmt;

use tokio_postgres::Client;

pub use functions::{
    execute_functions, ConnectionOutcome, FunctionDiagnostic, FunctionFailure, FunctionOutcome,
    RetainedDatabase,
};

use crate::{
    admin::{bounded_call, AdminConfig, CallFailure, ConnectFailure, Session},
    plan::{verify_server_version, Needs, Plan, Probe, ProvisionTarget, Scope, Statement},
    sql,
};

/// How [`execute`] treats objects that already exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Probe the catalog first, create only what is absent, and refuse what
    /// exists in a different shape. Every `*ctl provision` uses this.
    Converge,
    /// Converge under an administrator that can restore access on existing
    /// schemas and extensions. Reapply their planned revokes and grants.
    ReconcileAccess,
    /// Check the server floor, then create the planned objects without adopting
    /// existing roles or databases. Use for a caller's isolated, disposable names.
    CreateOnly,
    /// The server is known to be empty: no floor check and no probes. Only
    /// the products' test helpers and the PostgreSQL suite use it.
    #[cfg(any(feature = "test-support", feature = "postgres-test"))]
    Fresh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "cli",
    derive(serde::Serialize),
    serde(rename_all = "lowercase")
)]
pub enum StatementOutcome {
    /// The statement ran and its object did not exist before.
    Created,
    /// The object existed in the expected shape. Only requested access reconciliation may have run.
    Present,
    /// A grant, revoke or connection setting ran. It is a no-op when it
    /// already held.
    Applied,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "cli",
    derive(serde::Serialize),
    serde(rename_all = "camelCase")
)]
pub struct Outcome {
    /// One entry per planned statement, in plan order.
    pub statements: Vec<(&'static str, StatementOutcome)>,
    pub single_role: bool,
}

/// Why provisioning stopped. `code` is the diagnostic code of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvisionError {
    /// No function statement ran. The first refusal supplies the primary
    /// code and step, and `function_refusals` exposes the full ordered list.
    FunctionPreflight {
        first: Box<FunctionDiagnostic>,
        others: Vec<FunctionDiagnostic>,
    },
    AdminConnectFailed {
        sqlstate: Option<String>,
    },
    /// The administrator opened a session on the server, then could not open
    /// one in the database the plan provisions, so the server-scope
    /// statements before it ran.
    DatabaseConnectFailed {
        database: String,
        sqlstate: Option<String>,
    },
    UnsupportedPostgres,
    StatementNeedsPrivilege {
        step: &'static str,
        needs: Needs,
        scope: Scope,
        database: String,
    },
    RoleAttributesDiffer {
        step: &'static str,
        role: String,
    },
    /// An existing product role carries a setting that redirects its sessions:
    /// a `role`, `search_path` or `session_authorization` default, for every
    /// database or for the provisioned one.
    RoleSettingsDiffer {
        step: &'static str,
        role: String,
    },
    /// An existing product role is a member of a role the plan did not grant it.
    RoleMembershipDiffers {
        step: &'static str,
        role: String,
    },
    DatabaseOwnerDiffers {
        database: String,
    },
    DatabaseIsTemplate {
        database: String,
    },
    SchemaOwnerDiffers {
        step: &'static str,
        schema: String,
        database: String,
    },
    ExtensionTooOld {
        step: &'static str,
        extension: String,
    },
    /// The extension exists, but not in the schema or with the role
    /// membership its statement block sets up.
    ExtensionIncomplete {
        step: &'static str,
        extension: String,
    },
    /// `sqlstate` is the server's answer, `None` when none came (a timeout or
    /// a lost connection).
    RoleLoginFailed {
        role: String,
        sqlstate: Option<String>,
    },
    EffectUnconfirmed {
        step: &'static str,
    },
    StatementFailed {
        step: &'static str,
        sqlstate: String,
    },
}

impl ProvisionError {
    /// All preflight diagnostics, including refusals before a failed catalog read.
    pub fn function_refusals(&self) -> impl Iterator<Item = &FunctionDiagnostic> {
        let (first, others) = match self {
            Self::FunctionPreflight { first, others } => (Some(first.as_ref()), others.as_slice()),
            _ => (None, &[][..]),
        };
        first.into_iter().chain(others)
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::FunctionPreflight { first, .. } => first.code,
            Self::AdminConnectFailed { .. } => "platform.provision.admin-connect-failed",
            Self::DatabaseConnectFailed { .. } => "platform.provision.database-connect-failed",
            Self::UnsupportedPostgres => "platform.provision.unsupported-postgres",
            Self::StatementNeedsPrivilege { .. } => "platform.provision.statement-needs-privilege",
            Self::RoleAttributesDiffer { .. } => "platform.provision.role-attributes-differ",
            Self::RoleSettingsDiffer { .. } => "platform.provision.role-settings-differ",
            Self::RoleMembershipDiffers { .. } => "platform.provision.role-membership-differs",
            Self::DatabaseOwnerDiffers { .. } => "platform.provision.database-owner-differs",
            Self::DatabaseIsTemplate { .. } => "platform.provision.database-is-template",
            Self::SchemaOwnerDiffers { .. } => "platform.provision.schema-owner-differs",
            Self::ExtensionTooOld { .. } => "platform.provision.extension-too-old",
            Self::ExtensionIncomplete { .. } => "platform.provision.extension-incomplete",
            Self::RoleLoginFailed { .. } => "platform.provision.role-login-failed",
            Self::EffectUnconfirmed { .. } => "platform.provision.effect-unconfirmed",
            Self::StatementFailed { .. } => "platform.provision.statement-failed",
        }
    }

    /// Whether any statement could have been sent before this error.
    pub fn may_have_run_statements(&self) -> bool {
        !matches!(
            self,
            Self::AdminConnectFailed { .. }
                | Self::UnsupportedPostgres
                | Self::FunctionPreflight { .. }
        )
    }

    /// The step of the plan the error belongs to, the report's `path`.
    pub fn step(&self) -> Option<&'static str> {
        match self {
            Self::FunctionPreflight { first, .. } => first.step,
            Self::StatementNeedsPrivilege { step, .. }
            | Self::RoleAttributesDiffer { step, .. }
            | Self::RoleSettingsDiffer { step, .. }
            | Self::RoleMembershipDiffers { step, .. }
            | Self::SchemaOwnerDiffers { step, .. }
            | Self::ExtensionTooOld { step, .. }
            | Self::ExtensionIncomplete { step, .. }
            | Self::EffectUnconfirmed { step }
            | Self::StatementFailed { step, .. } => Some(step),
            Self::DatabaseOwnerDiffers { .. } | Self::DatabaseIsTemplate { .. } => {
                Some("database.create")
            }
            Self::AdminConnectFailed { .. }
            | Self::DatabaseConnectFailed { .. }
            | Self::UnsupportedPostgres
            | Self::RoleLoginFailed { .. } => None,
        }
    }
}

fn statement_kind(step: &str) -> &str {
    match step {
        "role.migration" | "role.runtime" | "role.spatial-bbox" | "role.policy"
        | "role.function" => "CREATE ROLE",
        "role.password" => "ALTER ROLE",
        "role.policy-grant" => "GRANT of a policy role",
        "role.policy-postgis" => "GRANT USAGE on the PostGIS schema",
        "database.mark" => "COMMENT ON DATABASE",
        "database.create" => "CREATE DATABASE",
        "database.revoke-public" => "REVOKE on the database",
        "database.grant-connect" => "GRANT CONNECT on the database",
        "database.grant-create" => "GRANT CREATE on the database",
        "database.allow-connections" => "ALTER DATABASE",
        "extension.btree-gist" => "CREATE EXTENSION btree_gist",
        "extension.postgis" => "CREATE EXTENSION postgis",
        "extension.postgis-access" => "GRANT and REVOKE for PostGIS",
        "schema.owned" => "CREATE SCHEMA",
        "schema.owned-access" => "REVOKE on the owned schema",
        "schema.public" => "GRANT on schema public",
        other => other,
    }
}

fn needed(needs: Needs) -> &'static str {
    match needs {
        Needs::CreateRole => "CREATEROLE",
        Needs::CreateDb => "CREATEDB",
        Needs::DatabaseOwner => "ownership of the database",
        Needs::Superuser => "a superuser",
    }
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FunctionPreflight { first, .. } => f.write_str(&first.message),
            Self::AdminConnectFailed { sqlstate: None } => {
                f.write_str("cannot open a session with the administrator URL")
            }
            Self::AdminConnectFailed {
                sqlstate: Some(sqlstate),
            } => write!(
                f,
                "cannot open a session with the administrator URL (SQLSTATE {sqlstate})"
            ),
            Self::DatabaseConnectFailed { database, sqlstate } => {
                write!(
                    f,
                    "the administrator role cannot open a session in database \"{database}\""
                )?;
                match sqlstate {
                    Some(sqlstate) => write!(f, " (SQLSTATE {sqlstate})"),
                    None => Ok(()),
                }
            }
            Self::UnsupportedPostgres => fmt::Display::fmt(&crate::plan::UnsupportedPostgres, f),
            Self::StatementNeedsPrivilege {
                step: "role.policy-grant",
                ..
            } => f.write_str(
                "the administrator role cannot grant an existing policy role to the runtime \
                 login; it needs ADMIN OPTION on the role, which its creator holds, or a superuser",
            ),
            Self::StatementNeedsPrivilege {
                step,
                needs,
                scope,
                database,
            } => {
                let place = match scope {
                    Scope::Server => "the server".to_owned(),
                    Scope::Database => format!("database \"{database}\""),
                };
                write!(
                    f,
                    "the administrator role cannot run {} in {place}; it needs {}",
                    statement_kind(step),
                    needed(*needs)
                )
            }
            Self::RoleAttributesDiffer {
                role,
                step: "role.policy",
            } => write!(
                f,
                "the policy role \"{role}\" exists with attributes other than provisioning \
                 creates it with. It is not altered: reset the attributes as an administrator"
            ),
            Self::RoleSettingsDiffer {
                role,
                step: "role.policy",
            } => write!(
                f,
                "the policy role \"{role}\" has a default for role, search_path or \
                 session_authorization. It is not altered: reset the setting as an administrator"
            ),
            Self::RoleMembershipDiffers {
                role,
                step: "role.policy",
            } => write!(
                f,
                "the policy role \"{role}\" is a member of another role, or a role other than \
                 the runtime login can use it, or the runtime login holds it with other options \
                 than SET. It is not altered: revoke that membership as an administrator"
            ),
            Self::RoleAttributesDiffer { role, .. } => write!(
                f,
                "the role \"{role}\" already exists with attributes other than provisioning \
                 creates it with. It is not altered: use another name or correct the role as \
                 an administrator"
            ),
            Self::RoleSettingsDiffer { role, .. } => write!(
                f,
                "the role \"{role}\" already exists with a default for role, search_path or \
                 session_authorization. It is not altered: use another name or reset the \
                 setting as an administrator"
            ),
            Self::RoleMembershipDiffers { role, .. } => write!(
                f,
                "the role \"{role}\" already exists and is a member of a role provisioning did \
                 not grant it. It is not altered: use another name or revoke the membership as \
                 an administrator"
            ),
            Self::DatabaseIsTemplate { database } => write!(
                f,
                "the database \"{database}\" is a template database and is not adopted"
            ),
            Self::DatabaseOwnerDiffers { database } => write!(
                f,
                "the database \"{database}\" already exists under an owner the administrator \
                 role cannot act as"
            ),
            Self::SchemaOwnerDiffers {
                schema, database, ..
            } => write!(
                f,
                "the schema \"{schema}\" in database \"{database}\" already exists under a role \
                 other than the migration role"
            ),
            Self::ExtensionTooOld { extension, .. } => write!(
                f,
                "the extension \"{extension}\" is installed below the version this product needs"
            ),
            Self::ExtensionIncomplete { extension, .. } => write!(
                f,
                "the extension \"{extension}\" exists outside the schema or without the role \
                 membership its prerequisites set up"
            ),
            Self::RoleLoginFailed {
                role,
                sqlstate: None,
            } => write!(
                f,
                "the role \"{role}\" cannot open a session with its configured credential"
            ),
            Self::RoleLoginFailed {
                role,
                sqlstate: Some(sqlstate),
            } => write!(
                f,
                "the role \"{role}\" cannot open a session with its configured credential \
                 (SQLSTATE {sqlstate})"
            ),
            Self::EffectUnconfirmed { step } => write!(
                f,
                "the outcome of step {step} is unknown after a timeout or a lost connection; \
                 run provision again"
            ),
            Self::StatementFailed { step, sqlstate } => {
                write!(f, "step {step} failed on the server (SQLSTATE {sqlstate})")
            }
        }
    }
}

impl std::error::Error for ProvisionError {}

fn connect_failed(failure: ConnectFailure) -> ProvisionError {
    ProvisionError::AdminConnectFailed {
        sqlstate: failure.sqlstate,
    }
}

/// A row that did not have the shape the query selects: not a server error,
/// reported as the internal-error SQLSTATE.
fn unreadable(step: &'static str) -> ProvisionError {
    ProvisionError::StatementFailed {
        step,
        sqlstate: "XX000".to_owned(),
    }
}

fn call_error(step: &'static str, failure: CallFailure) -> ProvisionError {
    match failure {
        CallFailure::Unconfirmed => ProvisionError::EffectUnconfirmed { step },
        CallFailure::Server { sqlstate } => ProvisionError::StatementFailed { step, sqlstate },
    }
}

/// Why a run stopped, with the statements that had already run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub error: ProvisionError,
    /// The outcome of each statement before the one that failed, in plan order.
    pub reached: Vec<(&'static str, StatementOutcome)>,
}

impl From<ProvisionError> for Failure {
    fn from(error: ProvisionError) -> Self {
        Self {
            error,
            reached: Vec::new(),
        }
    }
}

/// Runs every statement of `plan` as the administrator `admin`.
///
/// In [`Mode::Converge`] the server version is checked against the shared
/// floor before the first statement. A statement with a probe runs only when
/// its object is absent, and a statement without one is re-applied. An
/// existing object in another shape is refused and never altered. In
/// [`Mode::CreateOnly`] the floor is checked and CREATE reports collisions.
pub async fn execute(
    admin: &AdminConfig,
    plan: &Plan,
    mode: Mode,
) -> Result<Outcome, ProvisionError> {
    execute_recording(admin, plan, mode)
        .await
        .map_err(|failure| failure.error)
}

/// [`execute`] that keeps the outcomes of the statements that ran before a
/// failure, so a report can say what changed on the server.
pub async fn execute_recording(
    admin: &AdminConfig,
    plan: &Plan,
    mode: Mode,
) -> Result<Outcome, Failure> {
    let server = admin.connect(None).await.map_err(connect_failed)?;
    execute_recording_on(&server.client, admin, plan, mode).await
}

/// Runs the server-scoped steps on an existing administrator connection.
///
/// The caller keeps the connection task running and owns the session's
/// transport, PostgreSQL startup settings, and any session locks. Use the
/// client exclusively for provisioning and outside an explicit transaction.
/// The administrator configuration must address the same server. It opens the
/// database-scoped session with the usual executor bounds. If a server step
/// returns `EffectUnconfirmed`, the caller must retire its connection before
/// relying on a session lock to order work on a replacement connection.
pub async fn execute_recording_on(
    server: &Client,
    admin: &AdminConfig,
    plan: &Plan,
    mode: Mode,
) -> Result<Outcome, Failure> {
    let mut statements = Vec::with_capacity(plan.statements().len());
    match run_plan(server, admin, plan, mode, &mut statements).await {
        Ok(()) => Ok(Outcome {
            statements,
            single_role: plan.single_role(),
        }),
        Err(error) => Err(Failure {
            error,
            reached: statements,
        }),
    }
}

async fn run_plan(
    server: &Client,
    admin: &AdminConfig,
    plan: &Plan,
    mode: Mode,
    statements: &mut Vec<(&'static str, StatementOutcome)>,
) -> Result<(), ProvisionError> {
    #[cfg(any(feature = "test-support", feature = "postgres-test"))]
    let check_floor = mode != Mode::Fresh;
    #[cfg(not(any(feature = "test-support", feature = "postgres-test")))]
    let check_floor = true;
    if check_floor {
        verify_floor(server).await?;
    }
    let mut database: Option<Session> = None;
    for statement in plan.statements() {
        let session = match statement.scope {
            Scope::Server => server,
            Scope::Database => match &mut database {
                Some(session) => &session.client,
                empty => {
                    &empty
                        .insert(connect_database(admin, plan.database()).await?)
                        .client
                }
            },
        };
        let outcome = run_statement(session, plan, statement, mode).await?;
        statements.push((statement.step, outcome));
    }
    Ok(())
}

async fn connect_database(admin: &AdminConfig, database: &str) -> Result<Session, ProvisionError> {
    admin
        .connect(Some(database))
        .await
        .map_err(|failure| ProvisionError::DatabaseConnectFailed {
            database: database.to_owned(),
            sqlstate: failure.sqlstate,
        })
}

async fn verify_floor(server: &Client) -> Result<(), ProvisionError> {
    const STEP: &str = "server.version";
    let row = bounded_call(server.query_one(
        "SELECT pg_catalog.current_setting('server_version_num')::int4",
        &[],
    ))
    .await
    .map_err(|failure| call_error(STEP, failure))?;
    let version: i32 = row.try_get(0).map_err(|_| unreadable(STEP))?;
    verify_server_version(version).map_err(|_| ProvisionError::UnsupportedPostgres)
}

async fn run_statement(
    session: &Client,
    plan: &Plan,
    statement: &Statement,
    mode: Mode,
) -> Result<StatementOutcome, ProvisionError> {
    let found = match (&statement.probe, mode) {
        (Some(probe), Mode::Converge | Mode::ReconcileAccess) => {
            probe_object(session, plan, statement, probe, mode).await?
        }
        _ => Found::Absent,
    };
    match found {
        Found::Absent => {}
        Found::Present => {
            if let (Mode::ReconcileAccess, Some((step, sql))) = (mode, &statement.present_access) {
                apply(session, plan.database(), statement, step, sql).await?;
            }
            return Ok(StatementOutcome::Present);
        }
        Found::WithoutGrant { sql } => {
            apply(
                session,
                plan.database(),
                statement,
                "role.policy-grant",
                &sql,
            )
            .await?;
            return Ok(StatementOutcome::Applied);
        }
        Found::WithoutMembership { extension } => {
            let Some((step, sql)) = &statement.present_access else {
                return Err(ProvisionError::ExtensionIncomplete {
                    step: statement.step,
                    extension,
                });
            };
            return match apply(session, plan.database(), statement, step, sql).await {
                Ok(()) => Ok(StatementOutcome::Applied),
                // An administrator that may not grant it is told the whole
                // block to run, as for any other incomplete installation.
                Err(ProvisionError::StatementNeedsPrivilege { .. }) => {
                    Err(ProvisionError::ExtensionIncomplete {
                        step: statement.step,
                        extension,
                    })
                }
                Err(error) => Err(error),
            };
        }
    }
    apply(
        session,
        plan.database(),
        statement,
        statement.step,
        statement.executable(),
    )
    .await?;
    // PostgreSQL only warns when an administrator that holds USAGE itself, but
    // may not pass it on, grants it. Look again instead of reporting it.
    if let Some(probe @ Probe::SchemaUsage { .. }) = &statement.probe {
        if !matches!(
            probe_object(session, plan, statement, probe, mode).await?,
            Found::Present
        ) {
            return Err(needs_privilege(plan.database(), statement, statement.step));
        }
    }
    Ok(if statement.probe.is_some() {
        StatementOutcome::Created
    } else {
        StatementOutcome::Applied
    })
}

async fn apply(
    session: &Client,
    database: &str,
    statement: &Statement,
    step: &'static str,
    sql: &str,
) -> Result<(), ProvisionError> {
    bounded_call(session.batch_execute(sql))
        .await
        .map_err(|failure| {
            if failure.lacks_privilege() {
                needs_privilege(database, statement, step)
            } else {
                call_error(step, failure)
            }
        })
}

fn needs_privilege(database: &str, statement: &Statement, step: &'static str) -> ProvisionError {
    ProvisionError::StatementNeedsPrivilege {
        step,
        needs: statement.needs,
        scope: statement.scope,
        database: database.to_owned(),
    }
}

/// What a probe found. An object that exists in another shape is an error.
enum Found {
    Absent,
    Present,
    /// A derived policy role with the right shape, which its login was never
    /// granted or lost. `sql` issues that one grant.
    WithoutGrant {
        sql: String,
    },
    /// An extension in its schema, without the role membership its setup
    /// needs. The statement's `present_access` issues the membership.
    WithoutMembership {
        extension: String,
    },
}

impl Found {
    fn present(present: bool) -> Self {
        if present {
            Self::Present
        } else {
            Self::Absent
        }
    }
}

struct RoleInspection {
    login: bool,
    privileged: bool,
    inherits: bool,
    redirected: bool,
    other_membership: bool,
    /// A derived policy role its login does not hold.
    without_grant: bool,
    #[allow(dead_code)]
    marked: bool,
}

impl RoleInspection {
    fn check(
        &self,
        step: &'static str,
        name: &str,
        login: bool,
        allow_inherit: bool,
    ) -> Result<(), ProvisionError> {
        if self.login != login || self.privileged || (self.inherits && !allow_inherit) {
            return Err(ProvisionError::RoleAttributesDiffer {
                step,
                role: name.to_owned(),
            });
        }
        if self.redirected {
            return Err(ProvisionError::RoleSettingsDiffer {
                step,
                role: name.to_owned(),
            });
        }
        if self.other_membership {
            return Err(ProvisionError::RoleMembershipDiffers {
                step,
                role: name.to_owned(),
            });
        }
        Ok(())
    }
}

async fn inspect_role(
    session: &Client,
    step: &'static str,
    name: &str,
    member_of: &BTreeSet<String>,
    derived_policy_role_prefixes: Option<&[String]>,
    database: &str,
    marker: Option<&str>,
) -> Result<Option<RoleInspection>, ProvisionError> {
    let members: Vec<String> = member_of.iter().cloned().collect();
    let prefixes: Option<Vec<String>> = derived_policy_role_prefixes.map(|p| p.to_vec());
    // The first EXISTS finds defaults for `role`, `search_path` or
    // `session_authorization` in every database or in the provisioned one.
    // The second finds any membership other than `member_of` (or an allowed
    // derived policy-role prefix) granted with exact `INHERIT FALSE, SET TRUE,
    // ADMIN FALSE`. Only a function role may keep INHERIT.
    let row = bounded_call(session.query_opt(
        "SELECT r.rolcanlogin, r.rolsuper OR r.rolcreatedb OR r.rolcreaterole \
                OR r.rolbypassrls OR r.rolreplication, r.rolinherit, \
                EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting s, \
                               unnest(s.setconfig) AS c \
                         WHERE s.setrole = r.oid \
                           AND (s.setdatabase = 0 \
                                OR s.setdatabase = (SELECT d.oid \
                                                      FROM pg_catalog.pg_database d \
                                                     WHERE d.datname = $3)) \
                           AND lower(split_part(c, '=', 1)) \
                               IN ('role', 'search_path', 'session_authorization')), \
                EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m \
                          JOIN pg_catalog.pg_roles g ON g.oid = m.roleid \
                         WHERE m.member = r.oid \
                           AND NOT (NOT m.inherit_option \
                                    AND m.set_option \
                                    AND NOT m.admin_option \
                                    AND (g.rolname = ANY($2::text[]) \
                                         OR ($5::text[] IS NOT NULL \
                                             AND EXISTS ( \
                                                 SELECT 1 FROM unnest($5::text[]) AS pfx \
                                                  WHERE pg_catalog.starts_with(g.rolname, pfx) \
                                                    AND pg_catalog.substr(g.rolname, pg_catalog.length(pfx) + 1) ~ '^[0-9a-f]{16}$' \
                                             ))))), \
                pg_catalog.shobj_description(r.oid, 'pg_authid') IS NOT DISTINCT FROM $4::text \
           FROM pg_catalog.pg_roles r WHERE r.rolname = $1",
        &[&name, &members, &database, &marker, &prefixes],
    ))
    .await
    .map_err(|failure| call_error(step, failure))?;
    row.map(|row| {
        let flag = |index: usize| row.try_get(index).map_err(|_| unreadable(step));
        Ok(RoleInspection {
            login: flag(0)?,
            privileged: flag(1)?,
            inherits: flag(2)?,
            redirected: flag(3)?,
            other_membership: flag(4)?,
            without_grant: false,
            marked: flag(5)?,
        })
    })
    .transpose()
}

async fn inspect_policy_role(
    session: &Client,
    step: &'static str,
    name: &str,
    set_grantee: &str,
    database: &str,
) -> Result<Option<RoleInspection>, ProvisionError> {
    // A derived policy role must hold no privilege bits, no session redirect,
    // no outgoing memberships, no membership for `set_grantee` other than
    // `(inherit=false, set=true, admin=false)`, only creator ADMIN-only
    // entries for any other grantee, and no INHERIT path from `set_grantee`.
    // The absence of the membership for `set_grantee` is reported apart.
    let row = bounded_call(session.query_opt(
        "SELECT r.rolcanlogin, \
                r.rolsuper OR r.rolcreatedb OR r.rolcreaterole \
                    OR r.rolbypassrls OR r.rolreplication, \
                r.rolinherit, \
                EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting s, \
                               unnest(s.setconfig) AS c \
                         WHERE s.setrole = r.oid \
                           AND (s.setdatabase = 0 \
                                OR s.setdatabase = (SELECT d.oid \
                                                      FROM pg_catalog.pg_database d \
                                                     WHERE d.datname = $3)) \
                           AND lower(split_part(c, '=', 1)) \
                               IN ('role', 'search_path', 'session_authorization')), \
                EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m \
                         WHERE m.member = r.oid) \
                OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m \
                             JOIN pg_catalog.pg_roles grantee ON grantee.oid = m.member \
                            WHERE m.roleid = r.oid \
                              AND NOT ((grantee.rolname = $2::text \
                                        AND NOT m.inherit_option \
                                        AND m.set_option \
                                        AND NOT m.admin_option) \
                                       OR (grantee.rolname <> $2::text \
                                           AND NOT m.inherit_option \
                                           AND NOT m.set_option \
                                           AND m.admin_option))) \
                OR (EXISTS (SELECT 1 FROM pg_catalog.pg_roles grantee \
                             WHERE grantee.rolname = $2::text) \
                    AND pg_catalog.pg_has_role($2::text, r.oid, 'USAGE')), \
                NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m \
                              JOIN pg_catalog.pg_roles grantee ON grantee.oid = m.member \
                             WHERE m.roleid = r.oid \
                               AND grantee.rolname = $2::text) \
           FROM pg_catalog.pg_roles r WHERE r.rolname = $1",
        &[&name, &set_grantee, &database],
    ))
    .await
    .map_err(|failure| call_error(step, failure))?;
    row.map(|row| {
        let flag = |index: usize| row.try_get(index).map_err(|_| unreadable(step));
        Ok(RoleInspection {
            login: flag(0)?,
            privileged: flag(1)?,
            inherits: flag(2)?,
            redirected: flag(3)?,
            other_membership: flag(4)?,
            without_grant: flag(5)?,
            marked: false,
        })
    })
    .transpose()
}

/// A derived policy role the provisioned package does not use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetiredRole {
    pub name: String,
    /// The schemas of the product database the role still holds `USAGE` on
    /// and the migration role does not own, so that no activation revokes it.
    pub granted_schemas: Vec<String>,
}

/// Lists derived policy roles granted to `runtime_role` matching any prefix in
/// `derived_prefixes` (followed by 16 lowercase hex digits) that are not in
/// `keep`, with what they still hold in the product database of `target`.
/// Never drops any role.
pub async fn list_retired_policy_roles(
    admin: &AdminConfig,
    target: &ProvisionTarget,
    derived_prefixes: &[String],
    keep: &BTreeSet<String>,
) -> Result<Vec<RetiredRole>, ProvisionError> {
    if derived_prefixes.is_empty() {
        return Ok(Vec::new());
    }
    let session = connect_database(admin, &target.database).await?;
    let rows = bounded_call(session.client.query(
        "SELECT DISTINCT g.rolname::text, \
                ARRAY(SELECT n.nspname::text \
                        FROM pg_catalog.pg_namespace n \
                       CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) x \
                       WHERE x.grantee = g.oid \
                         AND x.privilege_type = 'USAGE' \
                         AND pg_catalog.pg_get_userbyid(n.nspowner) <> $3::text::name \
                       ORDER BY 1) \
           FROM pg_catalog.pg_auth_members m \
           JOIN pg_catalog.pg_roles member ON member.oid = m.member \
           JOIN pg_catalog.pg_roles g ON g.oid = m.roleid \
          WHERE member.rolname = $1 \
            AND EXISTS ( \
                SELECT 1 FROM unnest($2::text[]) AS pfx \
                 WHERE pg_catalog.starts_with(g.rolname, pfx) \
                   AND pg_catalog.substr(g.rolname, pg_catalog.length(pfx) + 1) ~ '^[0-9a-f]{16}$' \
            ) \
          ORDER BY g.rolname::text",
        &[
            &target.runtime.name,
            &derived_prefixes,
            &target.migration.name,
        ],
    ))
    .await
    .map_err(|failure| call_error("role.policy.retired", failure))?;
    let mut retired = Vec::new();
    for row in rows {
        let name: String = row
            .try_get(0)
            .map_err(|_| unreadable("role.policy.retired"))?;
        if !keep.contains(&name) {
            retired.push(RetiredRole {
                name,
                granted_schemas: row
                    .try_get(1)
                    .map_err(|_| unreadable("role.policy.retired"))?,
            });
        }
    }
    Ok(retired)
}

struct DatabaseInspection {
    can_act: bool,
    template: bool,
    marked: bool,
    uncommented: bool,
    open: bool,
}

impl DatabaseInspection {
    fn check(&self, database: &str) -> Result<(), ProvisionError> {
        if self.template {
            Err(ProvisionError::DatabaseIsTemplate {
                database: database.to_owned(),
            })
        } else if self.can_act {
            Ok(())
        } else {
            Err(ProvisionError::DatabaseOwnerDiffers {
                database: database.to_owned(),
            })
        }
    }
}

async fn inspect_database(
    session: &Client,
    name: &str,
    marker: Option<&str>,
) -> Result<Option<DatabaseInspection>, ProvisionError> {
    const STEP: &str = "database.create";
    // Ownership privileges follow membership with INHERIT, which is
    // what `pg_has_role(..., 'USAGE')` tests, and are held by every
    // superuser. Compare shared comments on the server so catalog text
    // cannot reach a refusal.
    let row = bounded_call(session.query_opt(
        "SELECT pg_catalog.pg_has_role(current_user, datdba, 'USAGE'), datistemplate, \
                pg_catalog.shobj_description(oid, 'pg_database') IS NOT DISTINCT FROM $2::text, \
                pg_catalog.shobj_description(oid, 'pg_database') IS NULL, datallowconn \
           FROM pg_catalog.pg_database WHERE datname = $1",
        &[&name, &marker],
    ))
    .await
    .map_err(|failure| call_error(STEP, failure))?;
    row.map(|row| {
        let flag = |index: usize| row.try_get(index).map_err(|_| unreadable(STEP));
        Ok(DatabaseInspection {
            can_act: flag(0)?,
            template: flag(1)?,
            marked: flag(2)?,
            uncommented: flag(3)?,
            open: flag(4)?,
        })
    })
    .transpose()
}

/// Whether the probed object already exists in the shape the plan creates.
async fn probe_object(
    session: &Client,
    plan: &Plan,
    statement: &Statement,
    probe: &Probe,
    mode: Mode,
) -> Result<Found, ProvisionError> {
    let step = statement.step;
    match probe {
        Probe::Role {
            name,
            login,
            member_of,
            derived_policy_role_prefixes,
            policy_role,
        } => {
            let inspected = match policy_role {
                Some(constraint) => {
                    inspect_policy_role(
                        session,
                        step,
                        name,
                        &constraint.set_grantee,
                        plan.database(),
                    )
                    .await?
                }
                None => {
                    inspect_role(
                        session,
                        step,
                        name,
                        member_of,
                        derived_policy_role_prefixes.as_deref(),
                        plan.database(),
                        None,
                    )
                    .await?
                }
            };
            let Some(role) = inspected else {
                return Ok(Found::Absent);
            };
            role.check(step, name, *login, false)?;
            Ok(match policy_role {
                Some(constraint) if role.without_grant => Found::WithoutGrant {
                    sql: sql::grant_policy_role_sql(name, &constraint.set_grantee),
                },
                _ => Found::Present,
            })
        }
        Probe::Database { name } => {
            let Some(database) = inspect_database(session, name, None).await? else {
                return Ok(Found::Absent);
            };
            database.check(name)?;
            Ok(Found::Present)
        }
        Probe::Extension {
            name,
            minimum_version,
            setup,
        } => {
            let row = bounded_call(session.query_opt(
                "SELECT extversion::text FROM pg_catalog.pg_extension WHERE extname = $1",
                &[name],
            ))
            .await
            .map_err(|failure| call_error(step, failure))?;
            let Some(row) = row else {
                return Ok(Found::Absent);
            };
            let installed: String = row.try_get(0).map_err(|_| unreadable(step))?;
            if let Some(minimum) = minimum_version {
                if !version_at_least(&installed, *minimum) {
                    return Err(ProvisionError::ExtensionTooOld {
                        step,
                        extension: name.clone(),
                    });
                }
            }
            if let Some(setup) = setup {
                let row = bounded_call(session.query_one(
                    "SELECT coalesce((SELECT e.extnamespace = to_regnamespace($1::text)::oid \
                                        FROM pg_catalog.pg_extension e WHERE e.extname = $2), \
                                     false), \
                            pg_catalog.pg_has_role($3::text::name, $4::text::name, 'SET')",
                    &[&setup.schema, name, &setup.member, &setup.role],
                ))
                .await
                .map_err(|failure| call_error(step, failure))?;
                let in_schema: bool = row.try_get(0).map_err(|_| unreadable(step))?;
                let can_set: bool = row.try_get(1).map_err(|_| unreadable(step))?;
                if !in_schema {
                    return Err(ProvisionError::ExtensionIncomplete {
                        step,
                        extension: name.clone(),
                    });
                }
                // Reconciliation restores the grants of a present extension
                // anyway. The role probe has already refused membership with
                // different options.
                if !can_set && mode != Mode::ReconcileAccess {
                    return Ok(Found::WithoutMembership {
                        extension: name.clone(),
                    });
                }
            }
            Ok(Found::Present)
        }
        Probe::SchemaUsage { schema, roles } => {
            let row = bounded_call(session.query_one(
                "SELECT COALESCE(bool_and(pg_catalog.has_schema_privilege(r, $1::text, 'USAGE')), true) \
                   FROM unnest($2::text[]) AS r",
                &[schema, roles],
            ))
            .await
            .map_err(|failure| call_error(step, failure))?;
            Ok(Found::present(
                row.try_get(0).map_err(|_| unreadable(step))?,
            ))
        }
        Probe::Schema { name, owner } => {
            let row = bounded_call(session.query_opt(
                "SELECT pg_catalog.pg_get_userbyid(nspowner)::text \
                   FROM pg_catalog.pg_namespace WHERE nspname = $1",
                &[name],
            ))
            .await
            .map_err(|failure| call_error(step, failure))?;
            match row {
                None => Ok(Found::Absent),
                Some(row) => {
                    let actual: String = row.try_get(0).map_err(|_| unreadable(step))?;
                    if actual == *owner {
                        Ok(Found::Present)
                    } else {
                        Err(ProvisionError::SchemaOwnerDiffers {
                            step,
                            schema: name.clone(),
                            database: plan.database().to_owned(),
                        })
                    }
                }
            }
        }
    }
}

/// Compares the leading `major.minor` of an extension version such as
/// `3.5.2` or `3.6.0dev`.
fn version_at_least(version: &str, minimum: (u32, u32)) -> bool {
    let mut parts = version.split('.').map(|part| {
        part.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .ok()
    });
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor) >= minimum,
        _ => false,
    }
}

/// Opens one session per product role, in the provisioned database, and asks
/// each who it is. A role that already existed keeps its stored password, so
/// this is what tells an operator that the configured credential does not
/// open a session. The administrator URL supplies only the endpoint and TLS.
pub async fn verify_logins(
    admin: &AdminConfig,
    target: &ProvisionTarget,
) -> Result<(), ProvisionError> {
    let mut roles = vec![&target.migration];
    if target.runtime.name != target.migration.name {
        roles.push(&target.runtime);
    }
    for role in roles {
        verify_login(admin, &target.database, role).await?;
    }
    Ok(())
}

async fn verify_login(
    admin: &AdminConfig,
    database: &str,
    role: &crate::RoleCredential,
) -> Result<(), ProvisionError> {
    let failed = |sqlstate: Option<String>| ProvisionError::RoleLoginFailed {
        role: role.name.clone(),
        sqlstate,
    };
    let session = admin
        .connect_as(database, &role.name, role.password())
        .await
        .map_err(|failure| failed(failure.sqlstate))?;
    let row = bounded_call(session.client.query_one("SELECT current_user::text", &[]))
        .await
        .map_err(|failure| {
            failed(match failure {
                CallFailure::Server { sqlstate } => Some(sqlstate),
                CallFailure::Unconfirmed => None,
            })
        })?;
    let current: String = row.try_get(0).map_err(|_| failed(None))?;
    if current != role.name {
        return Err(failed(None));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_function_role_can_keep_inherit_and_neither_can_keep_a_membership() {
        let mut role = RoleInspection {
            login: true,
            privileged: false,
            inherits: true,
            redirected: false,
            other_membership: false,
            without_grant: false,
            marked: true,
        };
        assert!(role.check("role.function", "role", true, true).is_ok());
        assert!(matches!(
            role.check("role.runtime", "role", true, false),
            Err(ProvisionError::RoleAttributesDiffer { .. })
        ));
        role.inherits = false;
        role.other_membership = true;
        for (step, allow_inherit) in [("role.function", true), ("role.runtime", false)] {
            assert!(matches!(
                role.check(step, "role", true, allow_inherit),
                Err(ProvisionError::RoleMembershipDiffers { .. })
            ));
        }
    }

    #[test]
    fn extension_versions_compare_by_major_and_minor() {
        assert!(version_at_least("3.5.2", (3, 5)));
        assert!(version_at_least("3.6.0dev", (3, 5)));
        assert!(version_at_least("4.0.0", (3, 5)));
        assert!(!version_at_least("3.4.9", (3, 5)));
        assert!(!version_at_least("3", (3, 5)));
        assert!(!version_at_least("not a version", (3, 5)));
    }

    #[test]
    fn every_code_is_distinct_and_in_the_provision_family() {
        let errors = [
            ProvisionError::AdminConnectFailed { sqlstate: None },
            ProvisionError::UnsupportedPostgres,
            ProvisionError::StatementNeedsPrivilege {
                step: "database.create",
                needs: Needs::CreateDb,
                scope: Scope::Server,
                database: "d".to_owned(),
            },
            ProvisionError::RoleAttributesDiffer {
                step: "role.migration",
                role: "r".to_owned(),
            },
            ProvisionError::RoleSettingsDiffer {
                step: "role.runtime",
                role: "r".to_owned(),
            },
            ProvisionError::DatabaseConnectFailed {
                database: "d".to_owned(),
                sqlstate: Some("53300".to_owned()),
            },
            ProvisionError::RoleMembershipDiffers {
                step: "role.runtime",
                role: "r".to_owned(),
            },
            ProvisionError::DatabaseOwnerDiffers {
                database: "d".to_owned(),
            },
            ProvisionError::DatabaseIsTemplate {
                database: "d".to_owned(),
            },
            ProvisionError::SchemaOwnerDiffers {
                step: "schema.owned",
                schema: "s".to_owned(),
                database: "d".to_owned(),
            },
            ProvisionError::ExtensionTooOld {
                step: "extension.postgis",
                extension: "postgis".to_owned(),
            },
            ProvisionError::ExtensionIncomplete {
                step: "extension.postgis",
                extension: "postgis".to_owned(),
            },
            ProvisionError::RoleLoginFailed {
                role: "r".to_owned(),
                sqlstate: Some("28P01".to_owned()),
            },
            ProvisionError::EffectUnconfirmed {
                step: "role.runtime",
            },
            ProvisionError::StatementFailed {
                step: "role.runtime",
                sqlstate: "42710".to_owned(),
            },
        ];
        let mut codes: Vec<&str> = errors.iter().map(ProvisionError::code).collect();
        assert!(codes
            .iter()
            .all(|code| code.starts_with("platform.provision.")));
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), errors.len());
    }

    #[test]
    fn the_floor_error_uses_the_ledger_sentence() {
        assert!(ProvisionError::UnsupportedPostgres
            .to_string()
            .starts_with("PostgreSQL 17 or newer is required"));
    }
}

// SPDX-License-Identifier: Apache-2.0
//! The provisioning plan: which statements a product needs, in order, and the
//! rules that make running them again safe.

use std::collections::BTreeSet;
use std::fmt;

use zeroize::Zeroizing;

use crate::sql;

/// What one product needs from an empty server. Built by the product, never by
/// this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductDatabase {
    /// Names the product in reports only.
    pub product: &'static str,
    pub layout: SchemaLayout,
    pub btree_gist: bool,
    pub spatial: Option<Spatial>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaLayout {
    /// Tables live in `public`. The migration role gets USAGE and CREATE on it.
    PublicForMigration,
    /// Named schemas, each created with AUTHORIZATION the migration role.
    Owned(Vec<String>),
    /// `apply` creates the schema. The migration role gets CREATE on the database.
    CreatedByApply,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spatial {
    /// Schema holding PostGIS. Written unquoted, so it must be a plain lower-case identifier.
    pub schema: String,
    pub bbox_role: String,
    pub minimum_postgis: (u32, u32),
}

/// One derived per-profile PostgreSQL policy role to provision and grant
/// `SET`-only to the runtime role (or shared login in single-role mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedPolicyRole {
    pub kind: String,
    pub profile_id: String,
    pub role_name: String,
}

/// Optional derived policy-role specification passed alongside a product
/// database plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRolePlan {
    /// Required roles to create (if absent) and verify.
    pub roles: Vec<DerivedPolicyRole>,
    /// Allowed derived policy-role prefixes (each followed by 16 lowercase hex
    /// digits) tolerated on the runtime/shared login role so provisioning a
    /// predecessor or successor never trips over another package's policy roles.
    pub derived_prefixes: Vec<String>,
}

/// Extra constraints enforced when probing a derived policy role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRoleConstraint {
    /// The only role allowed to hold direct `SET` on this derived policy role.
    pub set_grantee: String,
}

/// A role name and its password. `Debug` prints the name only.
pub struct RoleCredential {
    pub name: String,
    password: Zeroizing<String>,
}

impl RoleCredential {
    pub fn new(name: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            password: Zeroizing::new(password.into()),
        }
    }

    /// For the login check, which opens a session as this role.
    pub(crate) fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for RoleCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoleCredential")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Role names, database name and passwords.
#[derive(Debug)]
pub struct ProvisionTarget {
    pub database: String,
    pub migration: RoleCredential,
    /// The same name as `migration` means single-role mode.
    pub runtime: RoleCredential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Server,
    Database,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    CreateRole,
    CreateDb,
    DatabaseOwner,
    Superuser,
}

/// The catalog fact that tells a converging run the object already exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Role {
        name: String,
        login: bool,
        /// Roles this plan itself grants to the role, with
        /// `INHERIT FALSE, SET TRUE, ADMIN FALSE`. Membership of any other
        /// role is refused unless matched by `derived_policy_role_prefixes`.
        member_of: BTreeSet<String>,
        /// Allowed prefixes for already-provisioned, staged, or retired
        /// derived policy roles (each followed by 16 lowercase hex digits)
        /// granted with exact `INHERIT FALSE, SET TRUE, ADMIN FALSE`.
        derived_policy_role_prefixes: Option<Vec<String>>,
        /// When `Some`, verifies derived policy-role invariants: creator
        /// `ADMIN`-only entries allowed, `set_grantee` is the only direct `SET`
        /// grantee, no `INHERIT` grantee, and no outgoing memberships.
        policy_role: Option<PolicyRoleConstraint>,
    },
    Database {
        name: String,
    },
    Extension {
        name: String,
        minimum_version: Option<(u32, u32)>,
        /// What the same statement block sets up beside the extension. An
        /// extension present without it was installed outside the plan.
        setup: Option<ExtensionSetup>,
    },
    Schema {
        name: String,
        owner: String,
    },
    /// Every role of `roles` holds `USAGE` on `schema`.
    SchemaUsage {
        schema: String,
        roles: Vec<String>,
    },
}

/// The schema an extension must live in and the role membership the
/// extension's statement block grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionSetup {
    pub schema: String,
    /// `member` must be able to `SET ROLE` to `role`.
    pub member: String,
    pub role: String,
}

pub struct Statement {
    pub step: &'static str,
    pub scope: Scope,
    pub needs: Needs,
    /// Never holds a password or a verifier.
    pub printable: String,
    /// `None`: re-applied on every run, a no-op when already true.
    pub probe: Option<Probe>,
    /// The role the printed script asks the administrator to set a password for.
    pub password_for: Option<String>,
    executable: Zeroizing<String>,
    pub(crate) present_access: Option<(&'static str, String)>,
}

impl Statement {
    /// The text an executor sends. Holds the SCRAM verifier, so it is never printed.
    pub(crate) fn executable(&self) -> &str {
        &self.executable
    }
}

impl fmt::Debug for Statement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Statement")
            .field("step", &self.step)
            .field("scope", &self.scope)
            .field("needs", &self.needs)
            .field("printable", &self.printable)
            .field("probe", &self.probe)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Plan {
    product: &'static str,
    database: String,
    single_role: bool,
    statements: Vec<Statement>,
}

impl Plan {
    pub fn product(&self) -> &'static str {
        self.product
    }
    pub fn database(&self) -> &str {
        &self.database
    }
    pub fn single_role(&self) -> bool {
        self.single_role
    }
    pub fn statements(&self) -> &[Statement] {
        &self.statements
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PlanError {
    /// Names the field, never its value.
    #[error("invalid {what}")]
    InvalidName { what: &'static str },
    #[error("an owned schema layout needs at least one schema")]
    NoSchemas,
    #[error("single-role mode needs one password for the one role")]
    SingleRolePasswordsDiffer,
}

/// The sentence is the activation ledger's own, so every product refuses an
/// old server in the same words.
#[derive(Debug, PartialEq, Eq)]
pub struct UnsupportedPostgres;

impl fmt::Display for UnsupportedPostgres {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&registry_platform_activation::Error::UnsupportedPostgres, f)
    }
}

impl std::error::Error for UnsupportedPostgres {}

/// Refuses a `server_version_num` below the shared PostgreSQL floor.
pub fn verify_server_version(version_num: i32) -> Result<(), UnsupportedPostgres> {
    if version_num < registry_platform_activation::MINIMUM_SERVER_VERSION_NUM {
        return Err(UnsupportedPostgres);
    }
    Ok(())
}

const MAX_NAME_BYTES: usize = 63;

/// Databases a product must never be provisioned into: PostgreSQL's own.
const RESERVED_DATABASES: [&str; 3] = ["postgres", "template0", "template1"];

/// A name reaches the printed `psql` script, where a line break would end a
/// meta-command and a backslash would start one, and a bidirectional override
/// would make a reviewed line read differently from what runs. So no control
/// character (C0, DEL or C1), backslash or bidirectional formatting character
/// is allowed in any name.
fn check_name(what: &'static str, name: &str) -> Result<(), PlanError> {
    let unsafe_char = |c: char| {
        c.is_control()
            || c == '\\'
            || matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    };
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(unsafe_char) {
        return Err(PlanError::InvalidName { what });
    }
    Ok(())
}

/// `public` and `none` are keywords in a `GRANT` list, and `pg_` names belong
/// to PostgreSQL.
fn check_role_name(what: &'static str, name: &str) -> Result<(), PlanError> {
    check_name(what, name)?;
    let lower = name.to_ascii_lowercase();
    if lower == "public" || lower == "none" || lower.starts_with("pg_") {
        return Err(PlanError::InvalidName { what });
    }
    Ok(())
}

/// `\connect` reads a database name holding `=`, or starting with a URI
/// scheme, as a connection string and so can reach another server.
fn check_database_name(what: &'static str, name: &str) -> Result<(), PlanError> {
    check_name(what, name)?;
    let lower = name.to_ascii_lowercase();
    if name.contains('=')
        || lower.starts_with("postgresql://")
        || lower.starts_with("postgres://")
        || RESERVED_DATABASES.contains(&name)
    {
        return Err(PlanError::InvalidName { what });
    }
    Ok(())
}

/// The PostGIS schema is written unquoted in the statement text.
fn check_plain_identifier(what: &'static str, name: &str) -> Result<(), PlanError> {
    check_name(what, name)?;
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b == b'_');
    if !first_ok || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        return Err(PlanError::InvalidName { what });
    }
    Ok(())
}

pub(crate) fn statement(
    step: &'static str,
    scope: Scope,
    needs: Needs,
    printable: String,
    probe: Option<Probe>,
) -> Statement {
    Statement {
        step,
        scope,
        needs,
        executable: Zeroizing::new(printable.clone()),
        printable,
        probe,
        password_for: None,
        present_access: None,
    }
}

fn login_role(
    step: &'static str,
    credential: &RoleCredential,
    member_of: BTreeSet<String>,
    derived_policy_role_prefixes: Option<Vec<String>>,
) -> Statement {
    let verifier = Zeroizing::new(postgres_protocol::password::scram_sha_256(
        credential.password.as_bytes(),
    ));
    let mut statement = statement(
        step,
        Scope::Server,
        Needs::CreateRole,
        sql::create_role_printable_sql(&credential.name),
        Some(Probe::Role {
            name: credential.name.clone(),
            login: true,
            member_of,
            derived_policy_role_prefixes,
            policy_role: None,
        }),
    );
    statement.executable = Zeroizing::new(sql::create_role_sql(&credential.name, &verifier));
    statement.password_for = Some(credential.name.clone());
    statement
}

/// Builds the ordered statements one product needs on an empty server.
///
/// A statement with a `probe` runs only when its object is absent. One
/// without is a grant, revoke or connection switch that is a no-op when it
/// already holds, so it runs every time. Passwords reach only the private
/// executable text, as SCRAM verifiers.
pub fn plan(product: &ProductDatabase, target: &ProvisionTarget) -> Result<Plan, PlanError> {
    plan_with_policy_roles(product, target, None)
}

/// Builds the ordered statements for a product database with optional derived
/// policy roles.
pub fn plan_with_policy_roles(
    product: &ProductDatabase,
    target: &ProvisionTarget,
    policy_roles: Option<&PolicyRolePlan>,
) -> Result<Plan, PlanError> {
    check_database_name("database name", &target.database)?;
    check_role_name("migration role name", &target.migration.name)?;
    check_role_name("runtime role name", &target.runtime.name)?;
    let single_role = target.migration.name == target.runtime.name;
    if single_role && *target.migration.password != *target.runtime.password {
        return Err(PlanError::SingleRolePasswordsDiffer);
    }
    if let SchemaLayout::Owned(schemas) = &product.layout {
        if schemas.is_empty() {
            return Err(PlanError::NoSchemas);
        }
        for schema in schemas {
            check_name("schema name", schema)?;
        }
    }
    if let Some(spatial) = &product.spatial {
        check_plain_identifier("PostGIS schema name", &spatial.schema)?;
        check_role_name("PostGIS bbox role name", &spatial.bbox_role)?;
    }

    let mut deduped_policy_roles: Vec<&DerivedPolicyRole> = Vec::new();
    let mut seen_policy_role_names: BTreeSet<String> = BTreeSet::new();
    let derived_prefixes = if let Some(policy) = policy_roles {
        for role in &policy.roles {
            check_name("policy role kind", &role.kind)?;
            check_name("policy role profile id", &role.profile_id)?;
            check_role_name("policy role name", &role.role_name)?;
            if seen_policy_role_names.insert(role.role_name.clone()) {
                deduped_policy_roles.push(role);
            }
        }
        for prefix in &policy.derived_prefixes {
            check_name("policy role prefix", prefix)?;
        }
        Some(policy.derived_prefixes.clone())
    } else {
        None
    };

    let database = target.database.as_str();
    let migration = target.migration.name.as_str();
    let runtime = target.runtime.name.as_str();
    let mut migration_members = BTreeSet::new();
    // The migration role is the one the plan makes a member of the bbox role.
    if let Some(spatial) = &product.spatial {
        migration_members.insert(spatial.bbox_role.clone());
    }
    let mut runtime_members = BTreeSet::new();
    if single_role {
        migration_members.extend(seen_policy_role_names.iter().cloned());
    } else {
        runtime_members.extend(seen_policy_role_names.iter().cloned());
    }
    let mut statements = vec![login_role(
        "role.migration",
        &target.migration,
        migration_members,
        single_role.then_some(derived_prefixes.clone()).flatten(),
    )];
    if !single_role {
        statements.push(login_role(
            "role.runtime",
            &target.runtime,
            runtime_members,
            derived_prefixes,
        ));
    }
    if let Some(spatial) = &product.spatial {
        statements.push(statement(
            "role.spatial-bbox",
            Scope::Server,
            Needs::CreateRole,
            sql::create_nologin_role_sql(&spatial.bbox_role),
            Some(Probe::Role {
                name: spatial.bbox_role.clone(),
                login: false,
                member_of: BTreeSet::new(),
                derived_policy_role_prefixes: None,
                policy_role: None,
            }),
        ));
    }
    let policy_role_names: Vec<String> = deduped_policy_roles
        .iter()
        .map(|role| role.role_name.clone())
        .collect();
    for role in deduped_policy_roles {
        statements.push(statement(
            "role.policy",
            Scope::Server,
            Needs::CreateRole,
            sql::create_policy_role_sql(&role.kind, &role.profile_id, &role.role_name, runtime),
            Some(Probe::Role {
                name: role.role_name.clone(),
                login: false,
                member_of: BTreeSet::new(),
                derived_policy_role_prefixes: None,
                policy_role: Some(PolicyRoleConstraint {
                    set_grantee: runtime.to_owned(),
                }),
            }),
        ));
    }
    let grantees: Vec<&str> = if single_role {
        vec![migration]
    } else {
        vec![migration, runtime]
    };
    append_database_statements(
        &mut statements,
        database,
        &grantees,
        (product.layout == SchemaLayout::CreatedByApply).then_some(migration),
        None,
    );

    let in_database = |step, printable, probe| {
        statement(
            step,
            Scope::Database,
            Needs::DatabaseOwner,
            printable,
            probe,
        )
    };
    if product.btree_gist {
        statements.push(in_database(
            "extension.btree-gist",
            sql::btree_gist_sql().to_owned(),
            Some(Probe::Extension {
                name: "btree_gist".to_owned(),
                minimum_version: None,
                setup: None,
            }),
        ));
    }
    match &product.layout {
        SchemaLayout::Owned(schemas) => {
            for schema in schemas {
                let mut owned = in_database(
                    "schema.owned",
                    sql::owned_schema_sql(schema, migration),
                    Some(Probe::Schema {
                        name: schema.clone(),
                        owner: migration.to_owned(),
                    }),
                );
                owned.present_access = Some((
                    "schema.owned-access",
                    sql::revoke_schema_public_sql(&sql::quote_identifier(schema)),
                ));
                statements.push(owned);
            }
        }
        SchemaLayout::PublicForMigration => {
            statements.push(in_database(
                "schema.public",
                sql::public_schema_sql(migration, runtime),
                None,
            ));
        }
        SchemaLayout::CreatedByApply => {}
    }
    if let Some(spatial) = &product.spatial {
        let mut postgis = in_database(
            "extension.postgis",
            sql::postgis_prerequisites_sql(&spatial.schema, migration, runtime, &spatial.bbox_role),
            Some(Probe::Extension {
                name: "postgis".to_owned(),
                minimum_version: Some(spatial.minimum_postgis),
                setup: Some(ExtensionSetup {
                    schema: spatial.schema.clone(),
                    member: migration.to_owned(),
                    role: spatial.bbox_role.clone(),
                }),
            }),
        );
        postgis.needs = Needs::Superuser;
        postgis.present_access = Some((
            "extension.postgis-access",
            format!(
                "{}; {}",
                sql::revoke_schema_public_sql(&spatial.schema),
                sql::postgis_grants_sql(&spatial.schema, migration, runtime, &spatial.bbox_role,),
            ),
        ));
        statements.push(postgis);
        if !policy_role_names.is_empty() {
            // A step of its own, so that an administrator who creates the
            // policy roles beside an existing PostGIS runs it with them.
            let mut usage = in_database(
                "role.policy-postgis",
                sql::policy_roles_postgis_sql(&spatial.schema, &policy_role_names),
                Some(Probe::SchemaUsage {
                    schema: spatial.schema.clone(),
                    roles: policy_role_names,
                }),
            );
            usage.needs = Needs::Superuser;
            statements.push(usage);
        }
    }

    Ok(Plan {
        product: product.product,
        database: target.database.clone(),
        single_role,
        statements,
    })
}

/// Keep the database closed until the administrator has set its access list.
pub(crate) fn append_database_statements(
    statements: &mut Vec<Statement>,
    database: &str,
    grantees: &[&str],
    create_for: Option<&str>,
    marker: Option<&str>,
) {
    let owner =
        |step, printable| statement(step, Scope::Server, Needs::DatabaseOwner, printable, None);
    statements.push(statement(
        "database.create",
        Scope::Server,
        Needs::CreateDb,
        sql::create_database_sql(database),
        Some(Probe::Database {
            name: database.to_owned(),
        }),
    ));
    if let Some(marker) = marker {
        statements.push(owner(
            "database.mark",
            sql::mark_database_sql(database, marker),
        ));
    }
    statements.push(owner(
        "database.revoke-public",
        sql::revoke_public_sql(database),
    ));
    statements.push(owner(
        "database.grant-connect",
        sql::grant_connect_sql(database, grantees),
    ));
    if let Some(migration) = create_for {
        statements.push(owner(
            "database.grant-create",
            sql::grant_create_sql(database, migration),
        ));
    }
    statements.push(owner(
        "database.allow-connections",
        sql::allow_connections_sql(database),
    ));
}

/// The script an administrator reviews and runs with `psql`. It holds no
/// password and no verifier: each login role is followed by a `\password`
/// line so `psql` prompts for it.
pub fn render_script(plan: &Plan) -> String {
    let mut script = script_header(plan.product);
    append_script(&mut script, &plan.database, &plan.statements);
    script
}

pub(crate) fn script_header(product: &str) -> String {
    format!(
        "-- provision script, product {product}. Nothing was run.\n\
         -- For a server where these objects do not exist yet. Review, then run with psql as an\n\
         -- administrator that has CREATEROLE and CREATEDB. It stops at the first error.\n\
         \\set ON_ERROR_STOP on\n"
    )
}

pub(crate) fn append_script(script: &mut String, database: &str, statements: &[Statement]) {
    // Each \connect starts a fresh session without the previous SET.
    script.push_str(&format!(
        "SET createrole_self_grant = {};\n",
        sql::quote_literal(sql::CREATEROLE_SELF_GRANT),
    ));
    let mut connected = false;
    for statement in statements {
        if statement.scope == Scope::Database && !connected {
            script.push_str(&format!("\\connect {}\n", sql::quote_identifier(database)));
            connected = true;
        }
        if statement.needs == Needs::Superuser {
            script.push_str("-- needs a superuser\n");
        }
        script.push_str(&statement.printable);
        if !statement.printable.ends_with(';') {
            script.push(';');
        }
        script.push('\n');
        if let Some(role) = &statement.password_for {
            script.push_str(&format!("\\password {}\n", sql::quote_identifier(role)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql::*;

    const PASSWORD_M: &str = "migration-pass-0123";
    const PASSWORD_R: &str = "runtime-pass-4567";

    fn target() -> ProvisionTarget {
        ProvisionTarget {
            database: "casework".to_owned(),
            migration: RoleCredential::new("casework_migration", PASSWORD_M),
            runtime: RoleCredential::new("casework_runtime", PASSWORD_R),
        }
    }

    fn product(layout: SchemaLayout) -> ProductDatabase {
        ProductDatabase {
            product: "casework",
            layout,
            btree_gist: false,
            spatial: None,
        }
    }

    fn breg_schemas() -> Vec<String> {
        [
            "registry_internal",
            "registry_data",
            "registry_source",
            "registry_derived",
            "registry_context",
        ]
        .map(str::to_owned)
        .to_vec()
    }

    fn breg_spatial() -> ProductDatabase {
        ProductDatabase {
            product: "breg",
            layout: SchemaLayout::Owned(breg_schemas()),
            btree_gist: true,
            spatial: Some(Spatial {
                schema: "registry_spatial_ext".to_owned(),
                bbox_role: "casework_runtime__spatial_bbox".to_owned(),
                minimum_postgis: (3, 5),
            }),
        }
    }

    fn steps(plan: &Plan) -> Vec<&'static str> {
        plan.statements().iter().map(|s| s.step).collect()
    }

    #[test]
    fn plan_lists_statements_in_order_for_public_layout() {
        let plan = plan(&product(SchemaLayout::PublicForMigration), &target()).unwrap();
        assert_eq!(
            steps(&plan),
            [
                "role.migration",
                "role.runtime",
                "database.create",
                "database.revoke-public",
                "database.grant-connect",
                "database.allow-connections",
                "schema.public",
            ]
        );
        assert!(!plan.single_role());
    }

    #[test]
    fn plan_lists_statements_in_order_for_owned_layout_with_spatial() {
        let plan = plan(&breg_spatial(), &target()).unwrap();
        assert_eq!(
            steps(&plan),
            [
                "role.migration",
                "role.runtime",
                "role.spatial-bbox",
                "database.create",
                "database.revoke-public",
                "database.grant-connect",
                "database.allow-connections",
                "extension.btree-gist",
                "schema.owned",
                "schema.owned",
                "schema.owned",
                "schema.owned",
                "schema.owned",
                "extension.postgis",
            ]
        );
        let postgis = plan.statements().last().unwrap();
        assert_eq!(postgis.needs, Needs::Superuser);
        assert_eq!(postgis.scope, Scope::Database);
    }

    #[test]
    fn plan_lists_statements_in_order_for_created_by_apply_layout() {
        let plan = plan(&product(SchemaLayout::CreatedByApply), &target()).unwrap();
        assert_eq!(
            steps(&plan),
            [
                "role.migration",
                "role.runtime",
                "database.create",
                "database.revoke-public",
                "database.grant-connect",
                "database.grant-create",
                "database.allow-connections",
            ]
        );
    }

    #[test]
    fn statements_carry_scope_needs_and_probe() {
        let plan = plan(&product(SchemaLayout::PublicForMigration), &target()).unwrap();
        let by_step = |step| plan.statements().iter().find(|s| s.step == step).unwrap();
        let role = by_step("role.migration");
        assert_eq!((role.scope, role.needs), (Scope::Server, Needs::CreateRole));
        assert_eq!(
            role.probe,
            Some(Probe::Role {
                name: "casework_migration".to_owned(),
                login: true,
                member_of: BTreeSet::new(),
                derived_policy_role_prefixes: None,
                policy_role: None,
            })
        );
        let create = by_step("database.create");
        assert_eq!(create.needs, Needs::CreateDb);
        assert_eq!(
            create.probe,
            Some(Probe::Database {
                name: "casework".to_owned()
            })
        );
        for step in [
            "database.revoke-public",
            "database.grant-connect",
            "database.allow-connections",
            "schema.public",
        ] {
            assert_eq!(by_step(step).probe, None, "{step}");
            assert_eq!(by_step(step).needs, Needs::DatabaseOwner, "{step}");
        }
        assert_eq!(by_step("schema.public").scope, Scope::Database);
        assert_eq!(by_step("database.revoke-public").scope, Scope::Server);
    }

    #[test]
    fn rendered_script_holds_no_password_and_no_verifier() {
        for product in [product(SchemaLayout::PublicForMigration), breg_spatial()] {
            let target = target();
            let plan = plan(&product, &target).unwrap();
            let script = render_script(&plan);
            for (label, secret) in [
                ("the migration password", PASSWORD_M),
                ("the runtime password", PASSWORD_R),
                ("a SCRAM verifier", "SCRAM-SHA-256"),
                ("a PASSWORD clause", "PASSWORD '"),
            ] {
                assert!(!script.contains(secret), "the script holds {label}");
            }
            for rendered in [format!("{plan:?}"), format!("{target:?}")] {
                assert!(!rendered.contains(PASSWORD_M) && !rendered.contains(PASSWORD_R));
                assert!(!rendered.contains("SCRAM-SHA-256"));
            }
            for statement in plan.statements() {
                assert!(!statement.printable.contains("SCRAM-SHA-256"));
                assert!(!statement.printable.contains(PASSWORD_M));
            }
        }
    }

    #[test]
    fn executable_role_statements_carry_a_verifier_never_the_password() {
        let plan = plan(&product(SchemaLayout::PublicForMigration), &target()).unwrap();
        for statement in plan
            .statements()
            .iter()
            .filter(|s| s.password_for.is_some())
        {
            let executable = statement.executable();
            assert!(
                executable.contains("PASSWORD 'SCRAM-SHA-256$"),
                "{}",
                statement.step
            );
            assert!(!executable.contains(PASSWORD_M) && !executable.contains(PASSWORD_R));
        }
    }

    #[test]
    fn rendered_script_asks_for_passwords_and_switches_database() {
        let script = render_script(&plan(&breg_spatial(), &target()).unwrap());
        assert!(script.contains("Nothing was run"), "{script}");
        assert!(
            script.contains("SET createrole_self_grant = 'set,inherit';"),
            "{script}"
        );
        assert!(
            script.contains("\\password \"casework_migration\""),
            "{script}"
        );
        assert!(
            script.contains("\\password \"casework_runtime\""),
            "{script}"
        );
        assert!(
            !script.contains("\\password \"casework_runtime__spatial_bbox\""),
            "{script}"
        );
        let connect = script.find("\\connect \"casework\"").expect("connect line");
        let allow = script.find("ALLOW_CONNECTIONS true").unwrap();
        let btree = script.find("CREATE EXTENSION btree_gist").unwrap();
        assert!(allow < connect && connect < btree, "{script}");
        let marker = script.find("-- needs a superuser").unwrap();
        assert!(script[marker..].contains("CREATE EXTENSION IF NOT EXISTS postgis"));
        assert_eq!(script.matches("-- needs a superuser").count(), 1);
    }

    #[test]
    fn single_role_target_plans_one_role() {
        let target = ProvisionTarget {
            database: "adapter".to_owned(),
            migration: RoleCredential::new("adapter", PASSWORD_M),
            runtime: RoleCredential::new("adapter", PASSWORD_M),
        };
        let plan = plan(&product(SchemaLayout::PublicForMigration), &target).unwrap();
        assert!(plan.single_role());
        let roles: Vec<_> = plan
            .statements()
            .iter()
            .filter(|s| s.step.starts_with("role."))
            .collect();
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].step, "role.migration");
        let grant = plan
            .statements()
            .iter()
            .find(|s| s.step == "database.grant-connect")
            .unwrap();
        assert_eq!(
            grant.printable.matches("\"adapter\"").count(),
            2,
            "{}",
            grant.printable
        );
        assert!(
            grant.printable.ends_with("TO \"adapter\""),
            "{}",
            grant.printable
        );
    }

    #[test]
    fn single_role_with_two_passwords_is_refused() {
        let target = ProvisionTarget {
            database: "adapter".to_owned(),
            migration: RoleCredential::new("adapter", PASSWORD_M),
            runtime: RoleCredential::new("adapter", PASSWORD_R),
        };
        assert!(matches!(
            plan(&product(SchemaLayout::PublicForMigration), &target),
            Err(PlanError::SingleRolePasswordsDiffer)
        ));
    }

    #[test]
    fn unusable_names_are_refused_without_echoing_them() {
        let mut bad = target();
        bad.database = String::new();
        let error = plan(&product(SchemaLayout::PublicForMigration), &bad).unwrap_err();
        assert_eq!(
            error,
            PlanError::InvalidName {
                what: "database name"
            }
        );

        let mut long = target();
        long.migration = RoleCredential::new("m".repeat(64), PASSWORD_M);
        assert!(plan(&product(SchemaLayout::PublicForMigration), &long).is_err());

        let mut nul = target();
        nul.runtime = RoleCredential::new("a\0b", PASSWORD_R);
        assert!(plan(&product(SchemaLayout::PublicForMigration), &nul).is_err());

        assert_eq!(
            plan(&product(SchemaLayout::Owned(Vec::new())), &target()).unwrap_err(),
            PlanError::NoSchemas
        );

        let mut spatial = breg_spatial();
        spatial.spatial.as_mut().unwrap().schema = "bad schema; DROP".to_owned();
        assert_eq!(
            plan(&spatial, &target()).unwrap_err(),
            PlanError::InvalidName {
                what: "PostGIS schema name"
            }
        );
    }

    fn invalid(what: &'static str) -> PlanError {
        PlanError::InvalidName { what }
    }

    fn plan_for(target: &ProvisionTarget) -> Result<Plan, PlanError> {
        plan(&product(SchemaLayout::PublicForMigration), target)
    }

    #[test]
    fn names_with_control_characters_or_backslashes_are_refused() {
        for bad in ["a\nb", "a\rb", "a\x1bb", "a\x7fb", "a\\b", "a\tb"] {
            let mut database = target();
            database.database = bad.to_owned();
            assert_eq!(
                plan_for(&database).unwrap_err(),
                invalid("database name"),
                "{bad:?}"
            );

            let mut migration = target();
            migration.migration = RoleCredential::new(bad, PASSWORD_M);
            assert_eq!(
                plan_for(&migration).unwrap_err(),
                invalid("migration role name"),
                "{bad:?}"
            );

            let mut runtime = target();
            runtime.runtime = RoleCredential::new(bad, PASSWORD_R);
            assert_eq!(
                plan_for(&runtime).unwrap_err(),
                invalid("runtime role name"),
                "{bad:?}"
            );

            let mut spatial = breg_spatial();
            spatial.spatial.as_mut().unwrap().bbox_role = bad.to_owned();
            assert_eq!(
                plan(&spatial, &target()).unwrap_err(),
                invalid("PostGIS bbox role name"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_database_name_with_an_equals_sign_is_refused_but_a_role_name_may_hold_one() {
        let mut database = target();
        database.database = "host=attacker.example dbname=x".to_owned();
        assert_eq!(plan_for(&database).unwrap_err(), invalid("database name"));

        let mut role = target();
        role.runtime = RoleCredential::new("app=runtime", PASSWORD_R);
        assert!(plan_for(&role).is_ok());
    }

    #[test]
    fn a_database_name_that_starts_with_a_connection_uri_scheme_is_refused() {
        for bad in [
            "postgresql://evil.example/x",
            "postgres://evil.example/x",
            "PostgreSQL://evil.example/x",
            "POSTGRES://evil.example/x",
        ] {
            let mut database = target();
            database.database = bad.to_owned();
            assert_eq!(
                plan_for(&database).unwrap_err(),
                invalid("database name"),
                "{bad}"
            );
        }
        // Only a leading scheme is read as a URI, and a role name may hold one.
        let mut inner = target();
        inner.database = "app-postgres://x".to_owned();
        assert!(plan_for(&inner).is_ok());
        let mut role = target();
        role.runtime = RoleCredential::new("postgres://runtime", PASSWORD_R);
        assert!(plan_for(&role).is_ok());
    }

    #[test]
    fn names_with_c1_controls_or_bidirectional_overrides_are_refused() {
        for bad in [
            "a\u{85}b",
            "a\u{9f}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{200f}b",
        ] {
            let mut database = target();
            database.database = bad.to_owned();
            assert_eq!(
                plan_for(&database).unwrap_err(),
                invalid("database name"),
                "{bad:?}"
            );
            let mut runtime = target();
            runtime.runtime = RoleCredential::new(bad, PASSWORD_R);
            assert_eq!(
                plan_for(&runtime).unwrap_err(),
                invalid("runtime role name"),
                "{bad:?}"
            );
        }
        let mut accented = target();
        accented.database = "cafe\u{301}".to_owned();
        assert!(plan_for(&accented).is_ok());
    }

    #[test]
    fn reserved_role_names_are_refused() {
        for reserved in [
            "public",
            "PUBLIC",
            "none",
            "None",
            "pg_read_all_data",
            "PG_x",
        ] {
            let mut migration = target();
            migration.migration = RoleCredential::new(reserved, PASSWORD_M);
            assert_eq!(
                plan_for(&migration).unwrap_err(),
                invalid("migration role name"),
                "{reserved}"
            );
            let mut runtime = target();
            runtime.runtime = RoleCredential::new(reserved, PASSWORD_R);
            assert_eq!(
                plan_for(&runtime).unwrap_err(),
                invalid("runtime role name"),
                "{reserved}"
            );
        }
        let mut spatial = breg_spatial();
        spatial.spatial.as_mut().unwrap().bbox_role = "public".to_owned();
        assert_eq!(
            plan(&spatial, &target()).unwrap_err(),
            invalid("PostGIS bbox role name")
        );
        let mut single = target();
        single.migration = RoleCredential::new("public", PASSWORD_M);
        single.runtime = RoleCredential::new("public", PASSWORD_M);
        assert!(plan_for(&single).is_err());
    }

    #[test]
    fn the_postgres_template_and_maintenance_databases_are_refused() {
        for reserved in ["postgres", "template0", "template1"] {
            let mut database = target();
            database.database = reserved.to_owned();
            assert_eq!(
                plan_for(&database).unwrap_err(),
                invalid("database name"),
                "{reserved}"
            );
        }
    }

    #[test]
    fn the_printed_script_stops_at_the_first_error_before_anything_else() {
        let script = render_script(&plan(&breg_spatial(), &target()).unwrap());
        let first = script
            .lines()
            .find(|line| !line.starts_with("--"))
            .expect("a statement line");
        assert_eq!(first, "\\set ON_ERROR_STOP on", "{script}");
    }

    #[test]
    fn the_runtime_role_gets_usage_on_public_from_the_plan() {
        let plan = plan(&product(SchemaLayout::PublicForMigration), &target()).unwrap();
        let public = plan
            .statements()
            .iter()
            .find(|statement| statement.step == "schema.public")
            .unwrap();
        assert_eq!(public.probe, None);
        assert_eq!(public.scope, Scope::Database);
        assert_eq!(
            public.printable,
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC; \
             GRANT USAGE, CREATE ON SCHEMA public TO \"casework_migration\"; \
             GRANT USAGE ON SCHEMA public TO \"casework_runtime\""
        );
        assert!(!public.printable.contains("GRANT OPTION"));
    }

    #[test]
    fn single_role_public_layout_grants_the_one_role_once() {
        let target = ProvisionTarget {
            database: "adapter".to_owned(),
            migration: RoleCredential::new("adapter", PASSWORD_M),
            runtime: RoleCredential::new("adapter", PASSWORD_M),
        };
        let plan = plan(&product(SchemaLayout::PublicForMigration), &target).unwrap();
        let public = plan
            .statements()
            .iter()
            .find(|statement| statement.step == "schema.public")
            .unwrap();
        assert_eq!(
            public.printable,
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC; \
             GRANT USAGE, CREATE ON SCHEMA public TO \"adapter\""
        );
    }

    #[test]
    fn literals_with_a_backslash_are_written_as_escape_strings() {
        assert_eq!(quote_literal("a\\b'c"), "E'a\\\\b''c'");
        assert_eq!(quote_literal("plain"), "'plain'");
    }

    #[test]
    fn server_below_the_floor_is_refused() {
        for version in [0, 90_600, 160_999, 169_999] {
            assert_eq!(
                verify_server_version(version),
                Err(UnsupportedPostgres),
                "{version}"
            );
        }
        for version in [170_000, 170_011, 180_000] {
            assert_eq!(verify_server_version(version), Ok(()), "{version}");
        }
        assert!(UnsupportedPostgres
            .to_string()
            .starts_with("PostgreSQL 17 or newer is required"));
        assert_eq!(
            registry_platform_activation::MINIMUM_SERVER_VERSION_NUM,
            170_000
        );
    }

    // Builder and quoting tests, carried over from `registry-rstack-dev`.

    #[test]
    fn identifiers_and_passwords_are_quoted_for_postgresql() {
        assert_eq!(quote_identifier("a\"b"), "\"a\"\"b\"");
        assert_eq!(quote_literal("a'b"), "'a''b'");
    }

    #[test]
    fn role_statement_carries_a_postgresql_scram_verifier_not_cleartext() {
        let password = "a-throwaway-credential";
        let verifier = postgres_protocol::password::scram_sha_256(password.as_bytes());
        let sql = create_role_sql("rstack_role", &verifier);
        let expected = format!(
            "CREATE ROLE \"rstack_role\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{verifier}'"
        );
        assert!(verifier.starts_with("SCRAM-SHA-256$"));
        assert!(sql == expected && !sql.contains(password));
    }

    #[test]
    fn nologin_role_statement_has_no_password_clause() {
        assert_eq!(
            create_nologin_role_sql("bbox"),
            "CREATE ROLE \"bbox\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
        );
    }

    #[test]
    fn database_creation_is_closed_to_connections() {
        assert_eq!(
            create_database_sql("db\"x"),
            "CREATE DATABASE \"db\"\"x\" WITH ALLOW_CONNECTIONS false"
        );
    }

    #[test]
    fn database_access_is_closed_to_public_before_connections_are_enabled() {
        let sql = database_access_sql("casework", "casework_migration", "casework_runtime");
        let revoke = sql.find("REVOKE ALL ON DATABASE").unwrap();
        let grant = sql.find("GRANT CONNECT ON DATABASE").unwrap();
        let enable = sql.find("ALLOW_CONNECTIONS true").unwrap();
        assert!(revoke < grant && grant < enable, "{sql}");
        assert!(sql.contains(&quote_identifier("casework_migration")));
        assert!(sql.contains(&quote_identifier("casework_runtime")));
        assert_eq!(
            sql,
            "REVOKE ALL ON DATABASE \"casework\" FROM PUBLIC; \
             GRANT CONNECT ON DATABASE \"casework\" TO \"casework_migration\", \"casework_runtime\"; \
             ALTER DATABASE \"casework\" ALLOW_CONNECTIONS true"
        );
    }

    #[test]
    fn grant_create_is_on_the_database_for_the_migration_role() {
        assert_eq!(
            grant_create_sql("coordinator", "coordinator_migration"),
            "GRANT CREATE ON DATABASE \"coordinator\" TO \"coordinator_migration\""
        );
    }

    #[test]
    fn breg_setup_installs_extension_and_all_owned_schemas() {
        let layout = SchemaLayout::Owned(breg_schemas());
        let sql = database_setup_sql("casework_migration", "casework_runtime", &layout, true);
        assert!(sql.starts_with("CREATE EXTENSION btree_gist;"), "{sql}");
        for schema in breg_schemas() {
            assert!(
                sql.contains(&format!(
                    "CREATE SCHEMA {} AUTHORIZATION {}",
                    quote_identifier(&schema),
                    quote_identifier("casework_migration")
                )),
                "{sql}"
            );
            assert!(
                sql.contains(&format!(
                    "REVOKE ALL ON SCHEMA {} FROM PUBLIC",
                    quote_identifier(&schema)
                )),
                "{sql}"
            );
        }
    }

    #[test]
    fn public_setup_restricts_create_and_grants_both_roles() {
        assert_eq!(
            database_setup_sql(
                "casework_migration",
                "casework_runtime",
                &SchemaLayout::PublicForMigration,
                false
            ),
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC; \
             GRANT USAGE, CREATE ON SCHEMA public TO \"casework_migration\"; \
             GRANT USAGE ON SCHEMA public TO \"casework_runtime\""
        );
        assert_eq!(
            database_setup_sql("m", "r", &SchemaLayout::CreatedByApply, false),
            ""
        );
    }

    #[test]
    fn postgis_prerequisites_name_the_schema_and_both_roles() {
        let sql = postgis_prerequisites_sql("registry_spatial_ext", "m", "r", "bbox");
        assert_eq!(
            sql,
            "CREATE SCHEMA IF NOT EXISTS registry_spatial_ext;\n\
             REVOKE ALL ON SCHEMA registry_spatial_ext FROM PUBLIC;\n\
             CREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA registry_spatial_ext;\n\
             GRANT USAGE ON SCHEMA registry_spatial_ext TO \"m\", \"r\";\n\
             GRANT \"bbox\" TO \"m\" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;\n\
             GRANT USAGE ON SCHEMA registry_spatial_ext TO \"bbox\";"
        );
    }

    fn policy_role(kind: &str, profile_id: &str, role_name: &str) -> DerivedPolicyRole {
        DerivedPolicyRole {
            kind: kind.to_owned(),
            profile_id: profile_id.to_owned(),
            role_name: role_name.to_owned(),
        }
    }

    #[test]
    fn plan_with_policy_roles_split_mode_grants_to_runtime_and_wraps_self_grant() {
        let roles = vec![
            policy_role("record", "reader", "casework_runtime__p_0123456789abcdef"),
            policy_role(
                "system",
                "system-record-timer",
                "casework_runtime__p_fedcba9876543210",
            ),
        ];
        let prefixes = vec!["casework_runtime__p_".to_owned(), "breg_p_".to_owned()];
        let policy = PolicyRolePlan {
            roles: roles.clone(),
            derived_prefixes: prefixes.clone(),
        };
        let planned =
            plan_with_policy_roles(&breg_spatial(), &target(), Some(&policy)).expect("valid plan");
        assert_eq!(
            steps(&planned),
            [
                "role.migration",
                "role.runtime",
                "role.spatial-bbox",
                "role.policy",
                "role.policy",
                "database.create",
                "database.revoke-public",
                "database.grant-connect",
                "database.allow-connections",
                "extension.btree-gist",
                "schema.owned",
                "schema.owned",
                "schema.owned",
                "schema.owned",
                "schema.owned",
                "extension.postgis",
                "role.policy-postgis",
            ]
        );
        let runtime_stmt = planned
            .statements()
            .iter()
            .find(|s| s.step == "role.runtime")
            .unwrap();
        assert_eq!(
            runtime_stmt.probe,
            Some(Probe::Role {
                name: "casework_runtime".to_owned(),
                login: true,
                member_of: roles.iter().map(|r| r.role_name.clone()).collect(),
                derived_policy_role_prefixes: Some(prefixes),
                policy_role: None,
            })
        );
        let migration_stmt = planned
            .statements()
            .iter()
            .find(|s| s.step == "role.migration")
            .unwrap();
        assert_eq!(
            migration_stmt.probe,
            Some(Probe::Role {
                name: "casework_migration".to_owned(),
                login: true,
                member_of: BTreeSet::from(["casework_runtime__spatial_bbox".to_owned()]),
                derived_policy_role_prefixes: None,
                policy_role: None,
            })
        );
        let policy_stmt = planned
            .statements()
            .iter()
            .find(|s| s.step == "role.policy")
            .unwrap();
        assert_eq!(
            policy_stmt.probe,
            Some(Probe::Role {
                name: "casework_runtime__p_0123456789abcdef".to_owned(),
                login: false,
                member_of: BTreeSet::new(),
                derived_policy_role_prefixes: None,
                policy_role: Some(PolicyRoleConstraint {
                    set_grantee: "casework_runtime".to_owned(),
                }),
            })
        );
        let script = render_script(&planned);
        assert!(
            script
                .contains("-- policy role: record:reader -> casework_runtime__p_0123456789abcdef"),
            "{script}"
        );
        assert!(
            script.contains("SET createrole_self_grant = '';"),
            "{script}"
        );
        assert!(
            script.contains(
                "CREATE ROLE \"casework_runtime__p_0123456789abcdef\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;"
            ),
            "{script}"
        );
        assert!(
            script.contains(
                "GRANT \"casework_runtime__p_0123456789abcdef\" TO \"casework_runtime\" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;"
            ),
            "{script}"
        );
        let empty = script.find("SET createrole_self_grant = '';").unwrap();
        let create = script
            .find("CREATE ROLE \"casework_runtime__p_0123456789abcdef\"")
            .unwrap();
        let restore = script[create..]
            .find("SET createrole_self_grant = 'set,inherit';")
            .unwrap()
            + create;
        assert!(empty < create && create < restore, "{script}");
        assert!(
            script.contains(
                "GRANT USAGE ON SCHEMA registry_spatial_ext TO \"casework_runtime__p_0123456789abcdef\", \"casework_runtime__p_fedcba9876543210\";"
            ),
            "{script}"
        );
    }

    #[test]
    fn plan_with_policy_roles_single_role_mode_grants_once_to_shared_login() {
        let single_target = ProvisionTarget {
            database: "breg".to_owned(),
            migration: RoleCredential::new("shared_login", PASSWORD_M),
            runtime: RoleCredential::new("shared_login", PASSWORD_M),
        };
        let roles = vec![policy_role(
            "record",
            "reader",
            "shared_login__p_0123456789abcdef",
        )];
        let prefixes = vec!["shared_login__p_".to_owned(), "breg_p_".to_owned()];
        let policy = PolicyRolePlan {
            roles,
            derived_prefixes: prefixes.clone(),
        };
        let planned =
            plan_with_policy_roles(&breg_spatial(), &single_target, Some(&policy)).unwrap();
        assert!(planned.single_role());
        let policy_stmts: Vec<_> = planned
            .statements()
            .iter()
            .filter(|s| s.step == "role.policy")
            .collect();
        assert_eq!(policy_stmts.len(), 1);
        assert!(policy_stmts[0]
            .printable
            .contains("TO \"shared_login\" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"));
        let login_stmt = planned
            .statements()
            .iter()
            .find(|s| s.step == "role.migration")
            .unwrap();
        assert_eq!(
            login_stmt.probe,
            Some(Probe::Role {
                name: "shared_login".to_owned(),
                login: true,
                member_of: BTreeSet::from([
                    "casework_runtime__spatial_bbox".to_owned(),
                    "shared_login__p_0123456789abcdef".to_owned(),
                ]),
                derived_policy_role_prefixes: Some(prefixes),
                policy_role: None,
            })
        );
    }

    #[test]
    fn plan_with_policy_roles_deduplicates_duplicate_role_entries() {
        let roles = vec![
            policy_role("record", "reader", "casework_runtime__p_0123456789abcdef"),
            policy_role("record", "reader", "casework_runtime__p_0123456789abcdef"),
        ];
        let policy = PolicyRolePlan {
            roles,
            derived_prefixes: vec!["casework_runtime__p_".to_owned()],
        };
        let planned = plan_with_policy_roles(
            &product(SchemaLayout::PublicForMigration),
            &target(),
            Some(&policy),
        )
        .unwrap();
        assert_eq!(
            planned
                .statements()
                .iter()
                .filter(|s| s.step == "role.policy")
                .count(),
            1
        );
    }

    #[test]
    fn plan_with_policy_roles_rejects_invalid_role_name() {
        let policy = PolicyRolePlan {
            roles: vec![policy_role("record", "reader", "pg_bad")],
            derived_prefixes: vec!["casework_runtime__p_".to_owned()],
        };
        assert_eq!(
            plan_with_policy_roles(
                &product(SchemaLayout::PublicForMigration),
                &target(),
                Some(&policy)
            )
            .unwrap_err(),
            PlanError::InvalidName {
                what: "policy role name"
            }
        );
    }
}

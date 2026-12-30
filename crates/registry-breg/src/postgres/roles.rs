// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest, Sha256};
use tokio_postgres::GenericClient;

use crate::generated_ddl::{DdlInventory, DdlPolicyRole, POSTGIS_EXTENSION_SCHEMA};
use crate::model::CompiledRegistry;
use crate::physical_names::hex_prefix;

use super::catalog::MANAGED_SCHEMAS;
use super::schema::verify_postgres_version;
use super::{PolicyRoleFault, PostgresKernelError, Result};

/// The major version of the oldest PostGIS the runtime accepts.
pub const MIN_POSTGIS_MAJOR: u32 = 3;
/// The minor version of the oldest PostGIS the runtime accepts.
pub const MIN_POSTGIS_MINOR: u32 = 5;

/// A validated PostgreSQL identifier used only for governed provisioning.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlIdentifier(String);

impl SqlIdentifier {
    pub fn parse(value: &str) -> Result<Self> {
        let mut characters = value.chars();
        let valid_start = characters
            .next()
            .is_some_and(|character| character == '_' || character.is_ascii_lowercase());
        let valid_rest = characters.all(|character| {
            character == '_' || character.is_ascii_lowercase() || character.is_ascii_digit()
        });
        if !valid_start || !valid_rest || value.len() > 63 {
            return Err(PostgresKernelError::Configuration(
                "PostgreSQL identifier is outside the governed identifier grammar",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn quoted(&self) -> QuotedIdentifier<'_> {
        QuotedIdentifier(self)
    }

    /// Build a disposable test login with the same restrictions as the BReg
    /// fixture. Only the SCRAM verifier belongs in the administrator's SQL.
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub fn login_sql_for_test(&self, password: &[u8]) -> zeroize::Zeroizing<String> {
        let verifier =
            zeroize::Zeroizing::new(postgres_protocol::password::scram_sha_256(password));
        zeroize::Zeroizing::new(format!(
            "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{}'",
            self.quoted(),
            verifier.as_str(),
        ))
    }
}

pub(crate) struct QuotedIdentifier<'a>(&'a SqlIdentifier);

impl fmt::Display for QuotedIdentifier<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "\"{}\"", self.0.as_str())
    }
}

/// The runtime grantee of a least-privilege `REVOKE`.
///
/// In single-role mode the connected migration role is also the runtime role.
/// It owns every managed object, so a `REVOKE` naming it would strip the owner
/// privileges that later migration statements rely on. Installers therefore
/// revoke from `PUBLIC` alone in that mode, and their grants to the runtime
/// role change nothing for the owner.
pub struct RuntimeRevoke<'a>(Option<&'a SqlIdentifier>);

impl<'a> RuntimeRevoke<'a> {
    pub async fn detect(
        client: &impl GenericClient,
        runtime_role: &'a SqlIdentifier,
    ) -> std::result::Result<Self, tokio_postgres::Error> {
        let current: String = client.query_one("SELECT current_user", &[]).await?.get(0);
        Ok(Self(
            (current != runtime_role.as_str()).then_some(runtime_role),
        ))
    }

    /// The grantee list `PUBLIC, "runtime"`, or `PUBLIC` in single-role mode.
    pub fn with_public(&self) -> String {
        match self.0 {
            Some(role) => format!("PUBLIC, {}", role.quoted()),
            None => "PUBLIC".to_owned(),
        }
    }

    /// A statement revoking every privilege on `objects` from the runtime
    /// role, or nothing in single-role mode.
    pub fn revoke_all_on(&self, objects: &str) -> String {
        match self.0 {
            Some(role) => format!("REVOKE ALL ON {objects} FROM {};", role.quoted()),
            None => String::new(),
        }
    }
}

/// Admin-only provisioning of the managed schemas.
pub async fn provision_managed_schemas(
    admin: &impl GenericClient,
    migration_role: &SqlIdentifier,
) -> Result<()> {
    for schema in [
        "registry_internal",
        "registry_data",
        "registry_source",
        "registry_derived",
        "registry_context",
    ] {
        admin
            .batch_execute(&format!(
                "CREATE SCHEMA {schema} AUTHORIZATION {};\n\
                 REVOKE ALL ON SCHEMA {schema} FROM PUBLIC;",
                migration_role.quoted(),
            ))
            .await?;
    }
    Ok(())
}

pub use crate::generated_ddl::{PolicyRoleKey, PolicyRoleKind};

pub fn spatial_bbox_role(runtime_role: &SqlIdentifier) -> SqlIdentifier {
    let candidate = format!("{}__spatial_bbox", runtime_role.as_str());
    if candidate.len() <= 63 {
        return SqlIdentifier::parse(&candidate)
            .expect("derived bbox role follows identifier grammar");
    }
    let digest =
        Sha256::digest(format!("breg/spatial-bbox-role/v1:{}", runtime_role.as_str()).as_bytes());
    SqlIdentifier::parse(&format!("breg_bbox_{}", hex_prefix(&digest, 8)))
        .expect("hashed bbox role follows identifier grammar")
}

/// Derive the PostgreSQL role identifier for one `(runtime_role, kind, profile_id)`.
pub fn policy_role_name(
    runtime_role: &SqlIdentifier,
    kind: PolicyRoleKind,
    profile_id: &str,
) -> SqlIdentifier {
    let name = crate::generated_ddl::policy_role_name_str(runtime_role.as_str(), kind, profile_id);
    SqlIdentifier::parse(&name).expect("derived policy role follows identifier grammar")
}

/// Whether `candidate` matches the derived policy-role naming shape for `runtime_role`.
pub fn is_derived_policy_role_name(runtime_role: &SqlIdentifier, candidate: &str) -> bool {
    crate::generated_ddl::is_derived_policy_role_name_str(runtime_role.as_str(), candidate)
}

/// Compute the exact set of derived policy roles referenced by `registry`.
pub fn required_policy_roles(
    registry: &CompiledRegistry,
    runtime_role: &SqlIdentifier,
) -> BTreeMap<PolicyRoleKey, SqlIdentifier> {
    required_policy_roles_from_ddl(
        registry.ddl(),
        registry.timers().next().is_some(),
        runtime_role,
    )
}

fn required_policy_roles_from_ddl(
    ddl: &DdlInventory,
    has_timers: bool,
    runtime_role: &SqlIdentifier,
) -> BTreeMap<PolicyRoleKey, SqlIdentifier> {
    let mut required = BTreeMap::new();
    for table in &ddl.tables {
        for policy in &table.policies {
            if let DdlPolicyRole::PolicyRoles(keys) = &policy.applies_to {
                for key in keys {
                    required.entry(key.clone()).or_insert_with(|| {
                        policy_role_name(runtime_role, key.kind, &key.profile_id)
                    });
                }
            }
        }
    }
    if has_timers {
        let key = PolicyRoleKey::system("system-record-timer");
        required
            .entry(key.clone())
            .or_insert_with(|| policy_role_name(runtime_role, key.kind, &key.profile_id));
    }
    required
}

/// Verify that every required derived policy role exists with safe flags, no
/// session redirect settings, no outgoing memberships, exact `SET`-only
/// membership for `runtime_role`, only creator `ADMIN`-only entries for other
/// roles, and no `INHERIT` path from `runtime_role`.
///
/// With `requires_postgis`, each role also holds `USAGE` on the PostGIS
/// schema: a request runs its bbox helper and its generated geometry columns
/// as its policy role. A PostGIS schema that does not exist is left to
/// `verify_postgis_prerequisites`, which every caller runs beside this check.
pub async fn verify_policy_roles(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    required: &BTreeMap<PolicyRoleKey, SqlIdentifier>,
    requires_postgis: bool,
) -> Result<()> {
    if required.is_empty() {
        return Ok(());
    }
    let _single_role = migration_role == runtime_role;
    for role in required.values() {
        let row = client
            .query_opt(
                "SELECT r.rolcanlogin,
                        r.rolsuper,
                        r.rolbypassrls,
                        r.rolcreatedb,
                        r.rolcreaterole,
                        r.rolinherit,
                        r.rolreplication,
                        EXISTS (
                            SELECT 1
                              FROM pg_catalog.pg_db_role_setting s,
                                   unnest(s.setconfig) AS c
                             WHERE s.setrole = r.oid
                               AND (s.setdatabase = 0
                                    OR s.setdatabase = (
                                        SELECT d.oid
                                          FROM pg_catalog.pg_database d
                                         WHERE d.datname = pg_catalog.current_database()
                                    ))
                               AND lower(split_part(c, '=', 1))
                                   IN ('role', 'search_path', 'session_authorization')
                        ),
                        EXISTS (
                            SELECT 1
                              FROM pg_catalog.pg_auth_members m
                             WHERE m.member = r.oid
                        ),
                        EXISTS (
                            SELECT 1
                              FROM pg_catalog.pg_auth_members m
                              JOIN pg_catalog.pg_roles grantee ON grantee.oid = m.member
                             WHERE m.roleid = r.oid
                               AND grantee.rolname = $2::text
                               AND NOT m.inherit_option
                               AND m.set_option
                               AND NOT m.admin_option
                        ),
                        EXISTS (
                            SELECT 1
                              FROM pg_catalog.pg_auth_members m
                              JOIN pg_catalog.pg_roles grantee ON grantee.oid = m.member
                             WHERE m.roleid = r.oid
                               AND NOT (
                                   (grantee.rolname = $2::text
                                    AND NOT m.inherit_option
                                    AND m.set_option
                                    AND NOT m.admin_option)
                                   OR
                                   (grantee.rolname <> $2::text
                                    AND NOT m.inherit_option
                                    AND NOT m.set_option
                                    AND m.admin_option)
                               )
                        ),
                        EXISTS (
                            SELECT 1
                              FROM pg_catalog.pg_auth_members m
                             WHERE m.roleid = r.oid
                               AND m.inherit_option
                        ),
                        (EXISTS (SELECT 1 FROM pg_catalog.pg_roles grantee WHERE grantee.rolname = $2::text)
                         AND pg_catalog.pg_has_role($2::text, r.oid, 'USAGE')),
                        NOT $3::boolean
                            OR pg_catalog.to_regnamespace($4::text) IS NULL
                            OR pg_catalog.has_schema_privilege(
                                r.oid, pg_catalog.to_regnamespace($4::text)::oid, 'USAGE')
                   FROM pg_catalog.pg_roles r
                  WHERE r.rolname = $1",
                &[
                    &role.as_str(),
                    &runtime_role.as_str(),
                    &requires_postgis,
                    &POSTGIS_EXTENSION_SCHEMA,
                ],
            )
            .await?;
        let refused = |fault| PostgresKernelError::PolicyRole {
            role: role.as_str().to_owned(),
            fault,
        };
        let Some(row) = row else {
            return Err(refused(PolicyRoleFault::Missing));
        };
        let any = |mut indexes: std::ops::RangeInclusive<usize>| {
            indexes.any(|index| row.get::<_, bool>(index))
        };
        if any(0..=6) {
            return Err(refused(PolicyRoleFault::Attributes));
        }
        if any(7..=7) {
            return Err(refused(PolicyRoleFault::SessionSetting));
        }
        // A membership that is too wide comes before a grant that is missing:
        // provisioning issues the second and refuses the first.
        if any(8..=8) || any(10..=12) {
            return Err(refused(PolicyRoleFault::Membership));
        }
        if !row.get::<_, bool>(9) {
            return Err(refused(PolicyRoleFault::NotGranted));
        }
        if !row.get::<_, bool>(13) {
            return Err(refused(PolicyRoleFault::PostgisUsage));
        }
    }
    Ok(())
}

/// Provision missing derived policy roles for test harnesses and `rstack dev`,
/// temporarily clearing `createrole_self_grant` and restoring its previous
/// value on both success and failure. A package that needs PostGIS also needs
/// [`grant_policy_roles_postgis_usage`].
pub async fn provision_policy_roles(
    admin: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    required: &BTreeMap<PolicyRoleKey, SqlIdentifier>,
) -> Result<()> {
    if required.is_empty() {
        return Ok(());
    }
    let previous: String = admin
        .query_one(
            "SELECT coalesce(pg_catalog.current_setting('createrole_self_grant', true), '')",
            &[],
        )
        .await?
        .get(0);
    admin
        .execute(
            "SELECT pg_catalog.set_config('createrole_self_grant', '', false)",
            &[],
        )
        .await
        .map_err(|error| PostgresKernelError::from_statement_error(&error))?;
    let result = async {
        for role in required.values() {
            let exists: bool = admin
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)",
                    &[&role.as_str()],
                )
                .await?
                .get(0);
            if !exists {
                admin
                    .batch_execute(&format!(
                        "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;",
                        role.quoted()
                    ))
                    .await
                    .map_err(|error| PostgresKernelError::from_statement_error(&error))?;
            }
            admin
                .batch_execute(&format!(
                    "GRANT {} TO {} WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;",
                    role.quoted(),
                    runtime_role.quoted()
                ))
                .await
                .map_err(|error| PostgresKernelError::from_statement_error(&error))?;
        }
        Ok::<(), PostgresKernelError>(())
    }
    .await;
    let restore = admin
        .execute(
            "SELECT pg_catalog.set_config('createrole_self_grant', $1, false)",
            &[&previous],
        )
        .await
        .map_err(|error| PostgresKernelError::from_statement_error(&error));
    match (result, restore) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(_)) => Ok(()),
    }
}

/// Grant the policy roles of a package that needs PostGIS `USAGE` on its
/// schema, as the `role.policy-postgis` step of `bregctl provision` does. The
/// administrator owns that schema.
pub async fn grant_policy_roles_postgis_usage(
    admin: &impl GenericClient,
    required: &BTreeMap<PolicyRoleKey, SqlIdentifier>,
) -> Result<()> {
    for role in required.values() {
        admin
            .batch_execute(&format!(
                "GRANT USAGE ON SCHEMA {POSTGIS_EXTENSION_SCHEMA} TO {}",
                role.quoted()
            ))
            .await
            .map_err(|error| PostgresKernelError::from_statement_error(&error))?;
    }
    Ok(())
}

/// List all derived policy roles currently granted to `runtime_role`.
pub async fn list_derived_policy_roles(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<Vec<String>> {
    let rows = client
        .query(
            "SELECT DISTINCT g.rolname::text
               FROM pg_catalog.pg_auth_members m
               JOIN pg_catalog.pg_roles member ON member.oid = m.member
               JOIN pg_catalog.pg_roles g ON g.oid = m.roleid
              WHERE member.rolname = $1
              ORDER BY g.rolname::text",
            &[&runtime_role.as_str()],
        )
        .await?;
    let mut roles = Vec::new();
    for row in rows {
        let name: String = row.get(0);
        if is_derived_policy_role_name(runtime_role, &name) {
            roles.push(name);
        }
    }
    Ok(roles)
}

/// Revoke all privileges on `schemas` and their objects from derived policy
/// roles for `runtime_role` that are not in `keep` and currently hold any ACL
/// there. Never drops any role.
///
/// The privileges name the roles to revoke from, not the membership of
/// `runtime_role`: an administrator may have dropped or renamed that login,
/// and its policy roles then keep their privileges but have no member.
///
/// The caller holds a transaction, as [`relation_revokes`] needs.
pub async fn revoke_retired_policy_roles(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
    keep: &BTreeSet<String>,
    schemas: &[&str],
) -> Result<Vec<String>> {
    if schemas.is_empty() {
        return Ok(Vec::new());
    }
    let holders = client
        .query(
            "SELECT DISTINCT r.rolname::text
               FROM (
                   SELECT x.grantee
                     FROM pg_catalog.pg_namespace n
                    CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) x
                    WHERE n.nspname = ANY($1::text[])
                    UNION ALL
                   SELECT x.grantee
                     FROM pg_catalog.pg_class c
                     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) x
                    WHERE n.nspname = ANY($1::text[])
                    UNION ALL
                   SELECT x.grantee
                     FROM pg_catalog.pg_attribute a
                     JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) x
                    WHERE n.nspname = ANY($1::text[])
                      AND a.attnum > 0
                      AND NOT a.attisdropped
                    UNION ALL
                   SELECT x.grantee
                     FROM pg_catalog.pg_proc p
                     JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                    CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) x
                    WHERE n.nspname = ANY($1::text[])
               ) AS acl
               JOIN pg_catalog.pg_roles r ON r.oid = acl.grantee
              ORDER BY 1",
            &[&schemas],
        )
        .await?;
    let mut retired = Vec::new();
    for row in holders {
        let role_name: String = row.get(0);
        if keep.contains(&role_name) || !is_derived_policy_role_name(runtime_role, &role_name) {
            continue;
        }
        let role = SqlIdentifier::parse(&role_name)?;
        revoke_every_privilege(client, &role, schemas).await?;
        retired.push(role_name);
    }
    Ok(retired)
}

/// Revoke every privilege `role` holds on `schemas` and their relations,
/// sequences, and routines. The role exists, and the caller holds a
/// transaction, as [`relation_revokes`] needs.
pub(super) async fn revoke_every_privilege(
    client: &impl GenericClient,
    role: &SqlIdentifier,
    schemas: &[&str],
) -> Result<()> {
    let mut statements = relation_revokes(client, role, schemas).await?;
    for schema in schemas {
        let schema_ident = SqlIdentifier::parse(schema)?;
        statements.push_str(&format!(
            "REVOKE ALL ON ALL SEQUENCES IN SCHEMA {} FROM {};\n\
             REVOKE ALL ON ALL ROUTINES IN SCHEMA {} FROM {};\n\
             REVOKE ALL ON SCHEMA {} FROM {};\n",
            schema_ident.quoted(),
            role.quoted(),
            schema_ident.quoted(),
            role.quoted(),
            schema_ident.quoted(),
            role.quoted(),
        ));
    }
    client
        .batch_execute(&statements)
        .await
        .map_err(|error| PostgresKernelError::from_statement_error(&error))
}

/// One `REVOKE` for each relation in `schemas` on which `role` holds a table or
/// column privilege. Revoking a table privilege also revokes the same
/// privilege on its columns.
///
/// PostgreSQL refuses a `REVOKE` from a role that neither owns a relation nor
/// holds a privilege on it, even where it would change nothing. A spatial bbox
/// role owns the candidate views, and the migration role holds it with `SET`
/// but not `INHERIT`, so a relation of another owner is revoked as that owner
/// with `SET LOCAL ROLE`.
async fn relation_revokes(
    client: &impl GenericClient,
    role: &SqlIdentifier,
    schemas: &[&str],
) -> Result<String> {
    let rows = client
        .query(
            "SELECT pg_catalog.format('%I.%I', n.nspname, c.relname),
                    CASE WHEN owner.rolname <> current_user THEN owner.rolname::text END
               FROM pg_catalog.pg_class c
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
               JOIN pg_catalog.pg_roles owner ON owner.oid = c.relowner
               JOIN pg_catalog.pg_roles r ON r.rolname = $1
              WHERE n.nspname = ANY($2::text[])
                AND c.relkind <> 'S'
                AND (EXISTS (
                         SELECT 1 FROM pg_catalog.aclexplode(c.relacl) x
                          WHERE x.grantee = r.oid
                     ) OR EXISTS (
                         SELECT 1
                           FROM pg_catalog.pg_attribute a
                          CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) x
                          WHERE a.attrelid = c.oid
                            AND a.attnum > 0
                            AND NOT a.attisdropped
                            AND x.grantee = r.oid
                     ))
              ORDER BY 1",
            &[&role.as_str(), &schemas],
        )
        .await?;
    let mut statements = String::new();
    for row in rows {
        let relation: String = row.get(0);
        let revoke = format!("REVOKE ALL ON TABLE {relation} FROM {};\n", role.quoted());
        match row.get::<_, Option<String>>(1) {
            Some(owner) => statements.push_str(&format!(
                "SET LOCAL ROLE {};\n{revoke}RESET ROLE;\n",
                SqlIdentifier::parse(&owner)?.quoted()
            )),
            None => statements.push_str(&revoke),
        }
    }
    Ok(statements)
}

/// Admin-only provisioning for one spatial runtime role. The migration role must
/// never own or create PostGIS objects; it only verifies that this bootstrap
/// happened before applying a spatial package.
pub async fn provision_postgis_prerequisites(
    admin: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<SqlIdentifier> {
    verify_postgres_version(admin).await?;
    admin
        .batch_execute(&format!(
            "CREATE SCHEMA IF NOT EXISTS {POSTGIS_EXTENSION_SCHEMA};\n\
             REVOKE ALL ON SCHEMA {POSTGIS_EXTENSION_SCHEMA} FROM PUBLIC;\n\
             CREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA {POSTGIS_EXTENSION_SCHEMA};\n\
             GRANT USAGE ON SCHEMA {POSTGIS_EXTENSION_SCHEMA} TO {}, {};",
            migration_role.quoted(),
            runtime_role.quoted(),
        ))
        .await
        .map_err(|error| PostgresKernelError::from_statement_error(&error))?;
    provision_spatial_bbox_role(admin, migration_role, runtime_role).await
}

/// Admin-only provisioning of the no-login bbox role that owns spatial
/// candidate views. The migration role may SET it only to create, replace, or
/// drop those views; runtime must never be a member.
pub async fn provision_spatial_bbox_role(
    admin: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<SqlIdentifier> {
    verify_postgres_version(admin).await?;
    let bbox_role = spatial_bbox_role(runtime_role);
    admin
        .batch_execute(&format!(
            "DO $breg_spatial$\n\
             BEGIN\n\
                 IF NOT EXISTS (\n\
                     SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{}'\n\
                 ) THEN\n\
                     CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;\n\
                 END IF;\n\
             END;\n\
             $breg_spatial$;\n\
             GRANT {} TO {} WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;\n\
             GRANT USAGE ON SCHEMA {POSTGIS_EXTENSION_SCHEMA} TO {};",
            bbox_role.as_str(),
            bbox_role.quoted(),
            bbox_role.quoted(),
            migration_role.quoted(),
            bbox_role.quoted(),
        ))
        .await
        .map_err(|error| PostgresKernelError::from_statement_error(&error))?;
    Ok(bbox_role)
}

pub async fn verify_postgis(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    verify_postgis_prerequisites(client, migration_role, runtime_role, true).await
}

pub(crate) async fn verify_postgis_prerequisites(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    requires_spatial_bbox: bool,
) -> Result<()> {
    verify_postgres_version(client).await?;
    // A missing extension is the first setup action, even when its dependent
    // bbox role has not been provisioned either. Check existence before the
    // role checks; the complete extension ownership and ACL check follows.
    let installed: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_extension WHERE extname = 'postgis')",
            &[],
        )
        .await?
        .get(0);
    if !installed {
        return Err(PostgresKernelError::CatalogInvariant(
            "administrator-installed PostGIS is required",
        ));
    }
    let bbox_role = requires_spatial_bbox.then(|| spatial_bbox_role(runtime_role));
    if let Some(bbox_role) = &bbox_role {
        verify_postgis_spatial_bbox_role(client, migration_role, runtime_role, bbox_role).await?;
    }
    let installed = client
        .query_opt(
            "WITH postgis AS (
                 SELECT e.extversion, e.extowner, n.oid AS namespace_oid, n.nspname, n.nspowner,
                        schema_owner.rolname AS schema_owner_name,
                        extension_owner.rolname AS extension_owner_name,
                        COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner)) AS acl
                   FROM pg_catalog.pg_extension e
                   JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
                   JOIN pg_catalog.pg_roles schema_owner ON schema_owner.oid = n.nspowner
                   JOIN pg_catalog.pg_roles extension_owner ON extension_owner.oid = e.extowner
                  WHERE e.extname = 'postgis'
             ), acl AS (
                 SELECT postgis.*, grant_acl.grantee, grant_acl.privilege_type
                   FROM postgis
                   CROSS JOIN LATERAL pg_catalog.aclexplode(postgis.acl) AS grant_acl
             )
             SELECT extversion,
                    nspname,
                    schema_owner_name,
                    EXISTS (SELECT 1 FROM acl WHERE grantee = 0 AND privilege_type = 'CREATE'),
                    pg_catalog.has_schema_privilege($1, nspname, 'CREATE'),
                    pg_catalog.has_schema_privilege($2, nspname, 'CREATE'),
                    pg_catalog.has_schema_privilege($3, nspname, 'CREATE'),
                    EXISTS (
                        SELECT 1
                          FROM acl
                         WHERE grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $3)
                           AND privilege_type = 'USAGE'
                    ),
                    EXISTS (
                        SELECT 1
                          FROM acl
                         WHERE grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1)
                           AND privilege_type = 'USAGE'
                    ),
                    EXISTS (
                        SELECT 1
                          FROM acl
                         WHERE grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $2)
                           AND privilege_type = 'USAGE'
                    ),
                    schema_owner_name = $1,
                    schema_owner_name = $2,
                    schema_owner_name = $3,
                    extension_owner_name = $1,
                    extension_owner_name = $2,
                    extension_owner_name = $3,
                    pg_catalog.pg_has_role($1, extowner, 'MEMBER'),
                    pg_catalog.pg_has_role($2, extowner, 'MEMBER'),
                    pg_catalog.pg_has_role($3, extowner, 'MEMBER')
               FROM postgis",
            &[
                &migration_role.as_str(),
                &runtime_role.as_str(),
                &bbox_role.as_ref().map(SqlIdentifier::as_str),
            ],
        )
        .await?;
    let Some(row) = installed else {
        return Err(PostgresKernelError::CatalogInvariant(
            "administrator-installed PostGIS is required",
        ));
    };
    let version: String = row.get(0);
    if !postgis_version_supported(&version)
        || row.get::<_, String>(1) != POSTGIS_EXTENSION_SCHEMA
        || (3..=6).any(|index| row.get::<_, Option<bool>>(index).unwrap_or(false))
        || requires_spatial_bbox && !row.get::<_, bool>(7)
        || !row.get::<_, bool>(8)
        || !row.get::<_, bool>(9)
        || (10..=18).any(|index| row.get::<_, Option<bool>>(index).unwrap_or(false))
    {
        return Err(PostgresKernelError::CatalogInvariant(
            "administrator-installed PostGIS does not match the governed prerequisite",
        ));
    }
    verify_required_postgis_symbols(client).await
}

async fn verify_postgis_spatial_bbox_role(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    bbox_role: &SqlIdentifier,
) -> Result<()> {
    verify_spatial_bbox_role_bits(client, bbox_role).await?;
    let row = client
        .query_opt(
            "SELECT pg_catalog.pg_has_role($1, bbox.oid, 'MEMBER'),
                    m.inherit_option,
                    m.set_option,
                    m.admin_option,
                    pg_catalog.pg_has_role(bbox.oid, runtime.oid, 'MEMBER'),
                    pg_catalog.pg_has_role($2, bbox.oid, 'MEMBER'),
                    EXISTS (
                        SELECT 1
                          FROM pg_catalog.pg_auth_members upstream
                         WHERE upstream.member = bbox.oid
                    )
               FROM pg_catalog.pg_roles migration
               JOIN pg_catalog.pg_roles runtime ON runtime.rolname = $2
               JOIN pg_catalog.pg_roles bbox ON bbox.rolname = $3
               JOIN pg_catalog.pg_auth_members m
                 ON m.member = migration.oid AND m.roleid = bbox.oid
              WHERE migration.rolname = $1",
            &[
                &migration_role.as_str(),
                &runtime_role.as_str(),
                &bbox_role.as_str(),
            ],
        )
        .await?;
    let Some(row) = row else {
        return Err(PostgresKernelError::RoleInvariant(
            "spatial bbox role membership is incomplete or invalid",
        ));
    };
    // In single-role mode the runtime role is the migration role, which holds
    // the bbox role for SET ROLE, so only split-role mode refuses that membership.
    let valid_membership = row.get::<_, bool>(0)
        && !row.get::<_, bool>(1)
        && row.get::<_, bool>(2)
        && !row.get::<_, bool>(3)
        && !row.get::<_, bool>(4)
        && (migration_role == runtime_role || !row.get::<_, bool>(5))
        && !row.get::<_, bool>(6);
    if !valid_membership {
        return Err(PostgresKernelError::RoleInvariant(
            "spatial bbox role membership is incomplete or invalid",
        ));
    }
    Ok(())
}

async fn verify_spatial_bbox_role_bits(
    client: &impl GenericClient,
    bbox_role: &SqlIdentifier,
) -> Result<()> {
    let row = client
        .query_opt(
            "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolinherit
               FROM pg_catalog.pg_roles
              WHERE rolname = $1",
            &[&bbox_role.as_str()],
        )
        .await?;
    let Some(row) = row else {
        return Err(PostgresKernelError::RoleInvariant(
            "spatial bbox role membership is incomplete or invalid",
        ));
    };
    if (0..=5).any(|index| row.get::<_, bool>(index)) {
        return Err(PostgresKernelError::RoleInvariant(
            "spatial bbox role membership is incomplete or invalid",
        ));
    }
    Ok(())
}

async fn verify_required_postgis_symbols(client: &impl GenericClient) -> Result<()> {
    let row = client
        .query_one(
            "SELECT to_regtype('registry_spatial_ext.geometry') IS NOT NULL,
                    to_regprocedure('registry_spatial_ext.st_makepoint(double precision,double precision)') IS NOT NULL,
                    to_regprocedure('registry_spatial_ext.st_setsrid(registry_spatial_ext.geometry,integer)') IS NOT NULL,
                    to_regprocedure('registry_spatial_ext.st_makeline(registry_spatial_ext.geometry,registry_spatial_ext.geometry)') IS NOT NULL,
                    to_regprocedure('registry_spatial_ext.st_makeenvelope(double precision,double precision,double precision,double precision,integer)') IS NOT NULL,
                    to_regprocedure('registry_spatial_ext.st_intersects(registry_spatial_ext.geometry,registry_spatial_ext.geometry)') IS NOT NULL,
                    to_regoperator('registry_spatial_ext.&&(registry_spatial_ext.geometry,registry_spatial_ext.geometry)') IS NOT NULL,
                    to_regprocedure('registry_spatial_ext.st_geomfromgeojson(jsonb)') IS NOT NULL,
                    to_regprocedure('registry_spatial_ext.st_multi(registry_spatial_ext.geometry)') IS NOT NULL,
                    to_regprocedure('registry_spatial_ext.st_isvalid(registry_spatial_ext.geometry,integer)') IS NOT NULL",
            &[],
        )
        .await?;
    if (0..row.len()).any(|index| !row.get::<_, bool>(index)) {
        return Err(PostgresKernelError::CatalogInvariant(
            "administrator-installed PostGIS does not expose the required spatial symbols",
        ));
    }
    Ok(())
}

fn postgis_version_supported(version: &str) -> bool {
    let mut parts = version.split('.');
    let Some(major) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
        return false;
    };
    major > MIN_POSTGIS_MAJOR || (major == MIN_POSTGIS_MAJOR && minor >= MIN_POSTGIS_MINOR)
}

pub async fn verify_btree_gist(client: &impl GenericClient) -> Result<()> {
    let installed = client
        .query_opt(
            "SELECT 1 FROM pg_catalog.pg_extension WHERE extname = 'btree_gist'",
            &[],
        )
        .await?
        .is_some();
    if !installed {
        return Err(PostgresKernelError::CatalogInvariant(
            "administrator-installed btree_gist is required",
        ));
    }
    Ok(())
}

pub async fn verify_migration_role(
    client: &impl GenericClient,
    expected_role: &SqlIdentifier,
) -> Result<()> {
    let row = client
        .query_one(
            "SELECT current_user,
                    rolsuper,
                    rolbypassrls,
                    rolcreatedb,
                    rolcreaterole,
                    has_database_privilege(current_user, current_database(), 'CREATE')
             FROM pg_catalog.pg_roles
             WHERE rolname = current_user",
            &[],
        )
        .await?;
    let role: String = row.get(0);
    if role != expected_role.as_str() {
        return Err(PostgresKernelError::RoleInvariant(
            "migration connection uses the wrong role",
        ));
    }
    let forbidden = (1..=5).any(|index| row.get::<_, bool>(index));
    if forbidden {
        return Err(PostgresKernelError::RoleInvariant(
            "migration role has database-level administrative authority",
        ));
    }
    verify_schema_owner(client, expected_role).await
}

/// The first database-level authority the runtime role holds that startup
/// refuses in either role mode, with the statement that removes it.
pub(crate) async fn runtime_role_attribute_finding(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<Option<String>> {
    let runtime = runtime_role.as_str();
    let row = client
        .query_opt(
            "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole,
                    has_database_privilege(oid, current_database(), 'CREATE'),
                    current_database()::text
             FROM pg_catalog.pg_roles
             WHERE rolname = $1",
            &[&runtime],
        )
        .await?;
    let Some(row) = row else {
        return Ok(Some(format!("the runtime role {runtime} does not exist")));
    };
    for (index, attribute) in ["SUPERUSER", "BYPASSRLS", "CREATEDB", "CREATEROLE"]
        .into_iter()
        .enumerate()
    {
        if row.get(index) {
            return Ok(Some(format!(
                "the runtime role {runtime} has the {attribute} attribute. Run `ALTER ROLE {runtime} NO{attribute}`"
            )));
        }
    }
    Ok(row.get::<_, bool>(4).then(|| {
        let database: String = row.get(5);
        format!(
            "the runtime role {runtime} holds CREATE on the database {database}. Revoke it from the role, and from PUBLIC if PUBLIC holds it"
        )
    }))
}

/// One way a split-role runtime role could write the activation ledger or the
/// registry state, with the statement that removes it.
///
/// Threat: an owner of a table apply touches can add a deferred constraint
/// trigger that runs as the migration role when an apply commits and writes
/// the ledger; a superuser, a member of the migration role, of another
/// superuser role, or of `pg_write_all_data`, a holder of CREATE on a
/// registry schema or TRIGGER on a registry table, or a holder of a write
/// privilege on the ledger or the state can write it directly or through an
/// object it adds. Enforcement: split-role apply and startup call
/// [`find_runtime_write_authority`] before any other database check and
/// refuse the first finding by name. Every fix names its grantee exactly, so
/// a privilege PUBLIC holds names `FROM PUBLIC`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeWriteAuthority {
    Superuser {
        runtime: String,
    },
    MigrationRoleMember {
        runtime: String,
        migration: String,
    },
    /// A member of a superuser role or of `pg_write_all_data`, either of
    /// which writes every table.
    PrivilegedRoleMember {
        runtime: String,
        role: String,
    },
    /// The runtime role owns registry objects. Each statement moves one
    /// object it owns in a registry schema to the migration role, so the fix
    /// leaves what the runtime role owns elsewhere in the database alone. The
    /// statements run in order: a schema, then its relations, then sequences,
    /// whose statement changes nothing once their table's has run, then
    /// routines. Moving ownership strips the runtime grants the objects
    /// carried, so the fix ends with the apply that reissues them.
    Owner {
        runtime: String,
        statements: Vec<String>,
    },
    OwnerMember {
        object: String,
        owner: String,
        runtime: String,
    },
    Privilege {
        grantee: String,
        privilege: String,
        object: String,
    },
    /// A write on the ledger or the state that no finding above names.
    TableWrite {
        runtime: String,
        table: String,
    },
    /// A trigger no compiled migration creates.
    ForeignTrigger {
        trigger: String,
        table: String,
    },
}

impl fmt::Display for RuntimeWriteAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        const RERUN: &str = "then rerun the refused command";
        match self {
            Self::Superuser { runtime } => write!(
                formatter,
                "the runtime role {runtime} is a superuser and can write the activation \
                 ledger; run `ALTER ROLE {runtime} NOSUPERUSER`, {RERUN}"
            ),
            Self::MigrationRoleMember { runtime, migration } => write!(
                formatter,
                "the runtime role {runtime} is a member of the migration role {migration} and \
                 can write the activation ledger; run `REVOKE {migration} FROM {runtime}`, \
                 {RERUN}"
            ),
            Self::PrivilegedRoleMember { runtime, role } => write!(
                formatter,
                "the runtime role {runtime} is a member of {role}, which can write the \
                 activation ledger; run `REVOKE {role} FROM {runtime}`, {RERUN}"
            ),
            Self::Owner {
                runtime,
                statements,
            } => write!(
                formatter,
                "the runtime role {runtime} owns registry objects and can write the activation \
                 ledger through them; run `{}` as a database administrator, then \
                 `bregctl apply --package DIR` to reissue the runtime grants",
                statements.join("; ")
            ),
            Self::OwnerMember {
                object,
                owner,
                runtime,
            } => write!(
                formatter,
                "the runtime role {runtime} is a member of {owner}, which owns {object}, and \
                 can write the activation ledger through it; run `REVOKE {owner} FROM \
                 {runtime}`, {RERUN}"
            ),
            Self::Privilege {
                grantee,
                privilege,
                object,
            } => write!(
                formatter,
                "{grantee} holds {privilege} on {object}, which lets the runtime role write \
                 the activation ledger; run `REVOKE {privilege} ON {object} FROM {grantee}`, \
                 {RERUN}"
            ),
            Self::TableWrite { runtime, table } => write!(
                formatter,
                "the runtime role {runtime} can write {table}, which holds the activation \
                 ledger or the registry state; run `REVOKE ALL ON TABLE {table} FROM {runtime}` \
                 and revoke the membership that grants the write, {RERUN}"
            ),
            Self::ForeignTrigger { trigger, table } => write!(
                formatter,
                "the registry table {table} carries the trigger {trigger}, which no compiled \
                 migration creates; run `DROP TRIGGER {trigger} ON {table}`, {RERUN}"
            ),
        }
    }
}

/// Every schema, relation, and routine in the registry schemas with its
/// owner, for the runtime role named by `$1` and the schemas named by `$2`.
/// `object` is the label an owner-member finding names. `target` is the object
/// an ownership change alters, in the form PostgreSQL accepts for its kind:
/// ALTER TABLE refuses a composite type, which takes ALTER TYPE, and ALTER
/// ROUTINE refuses an ordered-set aggregate's argument list, so every
/// aggregate takes ALTER AGGREGATE, which spells no arguments as `*`. `kind`,
/// `schema_name`, `object_name`, and `signature` order the changes so they run
/// as written: a schema, its relations, then sequences, so an identity or
/// serial sequence follows its table, then routines, each overload named by
/// its identity arguments.
const OWNED_REGISTRY_OBJECTS: &str = "WITH runtime AS (
         SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1
     ), owned(kind, schema_name, object_name, signature, object, target, owner) AS (
         SELECT 0, n.nspname, ''::name, '',
                'SCHEMA ' || pg_catalog.quote_ident(n.nspname),
                pg_catalog.format('SCHEMA %I', n.nspname),
                n.nspowner
           FROM pg_catalog.pg_namespace n
          WHERE n.nspname = ANY($2::text[])
         UNION ALL
         SELECT CASE c.relkind WHEN 'S' THEN 2 ELSE 1 END, n.nspname, c.relname, '',
                CASE c.relkind
                    WHEN 'v' THEN 'VIEW '
                    WHEN 'S' THEN 'SEQUENCE '
                    ELSE 'TABLE '
                END || pg_catalog.format('%I.%I', n.nspname, c.relname),
                pg_catalog.format('%s %I.%I',
                    CASE c.relkind
                        WHEN 'v' THEN 'VIEW'
                        WHEN 'm' THEN 'MATERIALIZED VIEW'
                        WHEN 'S' THEN 'SEQUENCE'
                        WHEN 'f' THEN 'FOREIGN TABLE'
                        WHEN 'c' THEN 'TYPE'
                        ELSE 'TABLE'
                    END,
                    n.nspname, c.relname),
                c.relowner
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = ANY($2::text[])
            -- An index always has its table's owner, so the table names the
            -- object an operator changes.
            AND c.relkind NOT IN ('i', 'I')
         UNION ALL
         SELECT 3, n.nspname, p.proname, a.signature,
                'FUNCTION ' || pg_catalog.format('%I.%I', n.nspname, p.proname)
                    || '(' || a.signature || ')',
                CASE p.prokind
                    WHEN 'a' THEN pg_catalog.format('AGGREGATE %I.%I(%s)',
                        n.nspname, p.proname, COALESCE(NULLIF(a.signature, ''), '*'))
                    ELSE pg_catalog.format('ROUTINE %I.%I(%s)',
                        n.nspname, p.proname, a.signature)
                END,
                p.proowner
           FROM pg_catalog.pg_proc p
           JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
          CROSS JOIN LATERAL (
                SELECT pg_catalog.pg_get_function_identity_arguments(p.oid) AS signature
          ) a
          WHERE n.nspname = ANY($2::text[])
     )";

/// The first way the split-role runtime role could write the activation
/// ledger or the registry state, or none. Callers run it only when the
/// configured roles differ; in single-role mode the runtime role is the
/// migration role and writes the ledger by design.
///
/// The catalog is read by role name, so the migration session of apply and
/// the runtime session of startup reach the same finding. A runtime role that
/// does not exist holds no authority; the grants apply issues name it.
pub async fn find_runtime_write_authority(
    client: &impl GenericClient,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<Option<RuntimeWriteAuthority>> {
    let runtime = runtime_role.as_str().to_owned();
    let migration = migration_role.as_str().to_owned();
    let Some(role) = client
        .query_opt(
            "SELECT runtime.rolsuper,
                    pg_catalog.pg_has_role(runtime.oid, migration.oid, 'MEMBER')
               FROM pg_catalog.pg_roles runtime
               CROSS JOIN pg_catalog.pg_roles migration
              WHERE runtime.rolname = $1 AND migration.rolname = $2",
            &[&runtime, &migration],
        )
        .await?
    else {
        return Ok(None);
    };
    if role.get::<_, bool>(0) {
        return Ok(Some(RuntimeWriteAuthority::Superuser { runtime }));
    }
    if role.get::<_, bool>(1) {
        return Ok(Some(RuntimeWriteAuthority::MigrationRoleMember {
            runtime,
            migration,
        }));
    }
    // A superuser role writes every table once the runtime role sets it, and
    // `pg_write_all_data` grants INSERT, UPDATE, and DELETE on every table
    // without an entry in any ACL the checks below read.
    if let Some(privileged) = client
        .query_opt(
            "SELECT pg_catalog.quote_ident(privileged.rolname)
               FROM pg_catalog.pg_roles runtime
               JOIN pg_catalog.pg_roles privileged
                 ON (privileged.rolsuper OR privileged.rolname = 'pg_write_all_data')
                AND privileged.oid <> runtime.oid
              WHERE runtime.rolname = $1
                AND pg_catalog.pg_has_role(runtime.oid, privileged.oid, 'MEMBER')
              ORDER BY privileged.rolsuper DESC, privileged.rolname
              LIMIT 1",
            &[&runtime],
        )
        .await?
    {
        return Ok(Some(RuntimeWriteAuthority::PrivilegedRoleMember {
            runtime,
            role: privileged.get(0),
        }));
    }
    let statements: Vec<String> = client
        .query(
            &format!(
                "{OWNED_REGISTRY_OBJECTS}
                 SELECT 'ALTER ' || o.target || ' OWNER TO ' || pg_catalog.quote_ident($3)
                   FROM owned o
                   CROSS JOIN runtime
                  WHERE o.owner = runtime.oid
                  ORDER BY o.kind, o.schema_name, o.object_name, o.signature COLLATE \"C\""
            ),
            &[&runtime, &MANAGED_SCHEMAS, &migration],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
    if !statements.is_empty() {
        return Ok(Some(RuntimeWriteAuthority::Owner {
            runtime,
            statements,
        }));
    }
    if let Some(owned) = client
        .query_opt(
            &format!(
                "{OWNED_REGISTRY_OBJECTS}
                 SELECT o.object, owner.rolname::text
                   FROM owned o
                   CROSS JOIN runtime
                   JOIN pg_catalog.pg_roles owner ON owner.oid = o.owner
                  WHERE pg_catalog.pg_has_role(runtime.oid, o.owner, 'MEMBER')
                  ORDER BY o.object
                  LIMIT 1"
            ),
            &[&runtime, &MANAGED_SCHEMAS],
        )
        .await?
    {
        return Ok(Some(RuntimeWriteAuthority::OwnerMember {
            object: owned.get(0),
            owner: owned.get(1),
            runtime,
        }));
    }
    if let Some(privilege) = client
        .query_opt(
            "WITH runtime AS (
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1
             ), held(object, privilege, grantee) AS (
                 SELECT 'SCHEMA ' || pg_catalog.quote_ident(n.nspname),
                        x.privilege_type,
                        x.grantee
                   FROM pg_catalog.pg_namespace n
                  CROSS JOIN LATERAL pg_catalog.aclexplode(
                        COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) x
                  WHERE n.nspname = ANY($2::text[])
                    AND x.privilege_type = 'CREATE'
                 UNION ALL
                 SELECT 'TABLE ' || pg_catalog.format('%I.%I', n.nspname, c.relname),
                        x.privilege_type,
                        x.grantee
                   FROM pg_catalog.pg_class c
                   JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                  CROSS JOIN LATERAL pg_catalog.aclexplode(
                        COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) x
                  WHERE n.nspname = ANY($2::text[])
                    AND c.relkind IN ('r', 'v', 'p', 'f')
                    AND (x.privilege_type = 'TRIGGER'
                         OR (n.nspname = 'registry_internal'
                             AND c.relname = ANY($3::text[])
                             AND x.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE')))
                 UNION ALL
                 SELECT 'TABLE ' || pg_catalog.format('%I.%I', n.nspname, c.relname),
                        x.privilege_type || ' (' || pg_catalog.quote_ident(a.attname) || ')',
                        x.grantee
                   FROM pg_catalog.pg_class c
                   JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                   JOIN pg_catalog.pg_attribute a
                     ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                  CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) x
                  WHERE n.nspname = 'registry_internal'
                    AND c.relname = ANY($3::text[])
                    AND x.privilege_type IN ('INSERT', 'UPDATE')
             )
             SELECT h.object,
                    h.privilege,
                    CASE WHEN h.grantee = 0 THEN 'PUBLIC'
                         ELSE pg_catalog.quote_ident(grantee.rolname) END
               FROM held h
               CROSS JOIN runtime
               LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid = h.grantee
              WHERE h.grantee = 0 OR pg_catalog.pg_has_role(runtime.oid, h.grantee, 'MEMBER')
              ORDER BY h.object, h.privilege, 3
              LIMIT 1",
            &[&runtime, &MANAGED_SCHEMAS, &LEDGER_AND_STATE_TABLES],
        )
        .await?
    {
        return Ok(Some(RuntimeWriteAuthority::Privilege {
            object: privilege.get(0),
            privilege: privilege.get(1),
            grantee: privilege.get(2),
        }));
    }
    // PostgreSQL's own answer, whatever grants it, for a write path no
    // finding above names.
    if let Some(table) = client
        .query_opt(
            "SELECT 'registry_internal.' || pg_catalog.quote_ident(c.relname)
               FROM pg_catalog.pg_class c
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
               CROSS JOIN pg_catalog.pg_roles runtime
              WHERE n.nspname = 'registry_internal'
                AND c.relname = ANY($2::text[])
                AND runtime.rolname = $1
                AND pg_catalog.has_table_privilege(
                        runtime.oid, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')
              ORDER BY c.relname
              LIMIT 1",
            &[&runtime, &LEDGER_AND_STATE_TABLES],
        )
        .await?
    {
        return Ok(Some(RuntimeWriteAuthority::TableWrite {
            runtime,
            table: table.get(0),
        }));
    }
    // Only compiler-owned triggers (executing migration-role-owned functions
    // in registry_internal with pinned search_path=pg_catalog) are allowed.
    if let Some(trigger) = client
        .query_opt(
            "SELECT pg_catalog.quote_ident(t.tgname),
                    pg_catalog.format('%I.%I', n.nspname, c.relname)
               FROM pg_catalog.pg_trigger t
               JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
               LEFT JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
               LEFT JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
               LEFT JOIN pg_catalog.pg_roles pr ON pr.oid = p.proowner
              WHERE n.nspname = ANY($1::text[])
                AND NOT t.tgisinternal
                AND NOT (
                    n.nspname = 'registry_data'
                    AND t.tgname ~ '^breg_(h_(ins|upd)|within_upd)_[0-9a-f]{16}$'
                    AND pn.nspname = 'registry_internal'
                    AND pr.rolname = $2
                    AND p.proconfig = ARRAY['search_path=pg_catalog']
                )
              ORDER BY 2, 1
              LIMIT 1",
            &[&MANAGED_SCHEMAS, &migration],
        )
        .await?
    {
        return Ok(Some(RuntimeWriteAuthority::ForeignTrigger {
            trigger: trigger.get(0),
            table: trigger.get(1),
        }));
    }
    Ok(None)
}

/// The tables that hold the activation ledger and the registry state.
const LEDGER_AND_STATE_TABLES: &[&str] = &[
    "registry_state",
    "registry_migrations",
    "registry_migration_steps",
    "registry_prepared_indexes",
];

async fn verify_schema_owner(
    client: &impl GenericClient,
    expected_role: &SqlIdentifier,
) -> Result<()> {
    let managed_schemas: &[&str] = &[
        "registry_data",
        "registry_derived",
        "registry_context",
        "registry_internal",
        "registry_source",
    ];
    let rows = client
        .query(
            "SELECT n.nspname, r.rolname
             FROM pg_catalog.pg_namespace n
             JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
             WHERE n.nspname = ANY($1::text[])
             ORDER BY n.nspname",
            &[&managed_schemas],
        )
        .await?;
    if rows.len() != managed_schemas.len()
        || rows
            .iter()
            .any(|row| row.get::<_, String>(1) != expected_role.as_str())
    {
        return Err(PostgresKernelError::RoleInvariant(
            "migration role does not own every managed schema",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn governed_identifier_grammar_refuses_sql_syntax_and_case_folding() {
        for invalid in [
            "",
            "Uppercase",
            "9prefix",
            "has-hyphen",
            "quoted\"",
            "role;drop",
        ] {
            assert!(
                SqlIdentifier::parse(invalid).is_err(),
                "accepted {invalid:?}"
            );
        }
        assert!(SqlIdentifier::parse(&"a".repeat(64)).is_err());
        assert_eq!(
            SqlIdentifier::parse("runtime_role_1")
                .expect("governed identifier parses")
                .as_str(),
            "runtime_role_1"
        );
    }

    #[test]
    fn owned_object_finding_names_each_ownership_change_then_the_reissuing_apply() {
        let finding = RuntimeWriteAuthority::Owner {
            runtime: "registry_runtime".to_owned(),
            statements: vec![
                "ALTER SCHEMA registry_data OWNER TO registry_migration".to_owned(),
                "ALTER TABLE registry_data.person OWNER TO registry_migration".to_owned(),
            ],
        };
        assert_eq!(
            finding.to_string(),
            "the runtime role registry_runtime owns registry objects and can write the \
             activation ledger through them; run `ALTER SCHEMA registry_data OWNER TO \
             registry_migration; ALTER TABLE registry_data.person OWNER TO \
             registry_migration` as a database administrator, then `bregctl apply --package \
             DIR` to reissue the runtime grants"
        );
    }

    #[test]
    fn required_policy_roles_collects_policy_role_keys_and_timer_system_role() {
        let project: serde_json::Value = serde_json::json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "policy-roles-unit",
                "canonicalBaseIri": "https://synthetic.example.test/policy-roles-unit",
                "version": "1",
                "defaultLanguage": "en"
            },
            "package": {"sourceRevision": "policy-roles-unit"},
            "datasets": {"notes": {}},
            "recordTypes": {"note": {
                "primaryDataset": "notes",
                "route": "notes",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [{
                    "id": "title",
                    "type": "string",
                    "required": true,
                    "maximumLength": 80,
                    "classification": "internal"
                }]
            }},
            "accessProfiles": {"reader": {
                "default": true,
                "principalClaim": "sub",
                "requiredScopes": ["notes:read"],
                "actorKind": "service",
                "requesterClients": ["reader-client"],
                "permissions": {"records": [{
                    "recordType": "note",
                    "operations": ["list"],
                    "readableFields": ["title"],
                    "rowBoundaries": "unrestricted"
                }]}
            }}
        });
        let project_bytes = serde_json::to_vec(&project).expect("serialize project");
        let project = crate::contract::parse_project_json(&project_bytes).expect("valid project");
        let compiled = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("project compiles");
        let runtime = SqlIdentifier::parse("breg_runtime").unwrap();
        let reader_key = PolicyRoleKey::record("reader");
        let mut ddl = compiled.ddl().clone();
        ddl.tables[0]
            .policies
            .push(crate::generated_ddl::DdlPolicy {
                name: "synthetic_policy".to_owned(),
                permissive: true,
                command: crate::generated_ddl::PolicyCommand::Select,
                access_profile: "reader".to_owned(),
                applies_to: crate::generated_ddl::DdlPolicyRole::policy_role(reader_key.clone()),
                using_expression: Some("true".to_owned()),
                check_expression: None,
            });
        let required = required_policy_roles_from_ddl(&ddl, false, &runtime);
        assert_eq!(
            required.get(&reader_key),
            Some(&policy_role_name(
                &runtime,
                PolicyRoleKind::Record,
                "reader"
            ))
        );
        assert!(is_derived_policy_role_name(
            &runtime,
            required.get(&reader_key).unwrap().as_str()
        ));
        let with_timer = required_policy_roles_from_ddl(&ddl, true, &runtime);
        let timer_key = PolicyRoleKey::system("system-record-timer");
        assert_eq!(
            with_timer.get(&timer_key),
            Some(&policy_role_name(
                &runtime,
                PolicyRoleKind::System,
                "system-record-timer"
            ))
        );
    }
}

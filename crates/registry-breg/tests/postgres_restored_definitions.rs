// SPDX-License-Identifier: Apache-2.0

//! An instance claim adoption after a logical restore, which changes the text
//! of some definitions and not their meaning.
//!
//! These tests give every definition the text a restore gives it, which is the
//! text PostgreSQL shows, read again. `products/breg/scripts/test-backup-restore.sh`
//! proves the same project with a real `pg_dump` and `pg_restore`.

#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use postgres_harness::TestDatabase;
use registry_breg::compiler::{compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_module_yaml, parse_project_yaml, ModuleAssetSource};
use registry_breg::instance_claim::{InstanceClaimError, InstanceClaimService};
use registry_breg::postgres::{
    grant_policy_roles_postgis_usage, initialize_registry_state_for_catalog_test,
    install_compiled_schema, provision_policy_roles, provision_postgis_prerequisites,
    required_policy_roles, ExpectedManagedCatalog, RegistryLockKey, RegistryStateTestIdentity,
    RewrittenDefinition,
};
use registry_breg::CompiledRegistry;
use registry_platform_audit::AuditProfile;
use serde::Serialize;
use serde_json::Value;
use tokio::task::JoinSet;

const PROJECT: &str = "breg/fixtures/restored-definitions";
const PACKAGE_ID: &str = "restored-package";

/// Gives every definition in the managed schemas the text PostgreSQL shows for
/// it, as `pg_restore` does with what `pg_dump` wrote.
const READ_AGAIN: &str = r#"
DO $read_again$
DECLARE
    statements text[];
    statement text;
BEGIN
    WITH managed AS (
        SELECT c.*, pg_catalog.format('%I.%I', n.nspname, c.relname) AS name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname IN ('registry_internal', 'registry_data', 'registry_source',
                             'registry_derived', 'registry_context')
    ), definitions(position, statement) AS (
        SELECT 1, pg_catalog.pg_get_functiondef(p.oid)
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname LIKE 'registry\_%' AND n.nspname <> 'registry_spatial_ext'
           AND p.prokind = 'f'
        UNION ALL
        SELECT 2, pg_catalog.format('CREATE OR REPLACE VIEW %s%s AS %s', name,
                   ' WITH (' || pg_catalog.array_to_string(reloptions, ', ') || ')',
                   pg_catalog.pg_get_viewdef(oid))
          FROM managed WHERE relkind = 'v'
        UNION ALL
        SELECT 3, pg_catalog.format(
                   'DROP POLICY %1$I ON %2$s; CREATE POLICY %1$I ON %2$s AS %3$s FOR %4$s TO %5$s%6$s%7$s',
                   p.policyname, managed.name, p.permissive, p.cmd,
                   (SELECT pg_catalog.string_agg(
                               CASE role WHEN 'public' THEN 'PUBLIC' ELSE pg_catalog.quote_ident(role) END, ', ')
                      FROM pg_catalog.unnest(p.roles) AS role),
                   ' USING (' || p.qual || ')', ' WITH CHECK (' || p.with_check || ')')
               || pg_catalog.format('; COMMENT ON POLICY %I ON %s IS %L',
                   p.policyname, managed.name, pg_catalog.obj_description(policy.oid, 'pg_policy'))
          FROM pg_catalog.pg_policies p
          JOIN managed ON managed.name = pg_catalog.format('%I.%I', p.schemaname, p.tablename)
          JOIN pg_catalog.pg_policy policy
            ON policy.polrelid = managed.oid AND policy.polname = p.policyname
        UNION ALL
        SELECT 4, pg_catalog.format('ALTER TABLE %1$s DROP CONSTRAINT %2$I; ALTER TABLE %1$s ADD CONSTRAINT %2$I %3$s',
                   managed.name, c.conname, pg_catalog.pg_get_constraintdef(c.oid))
          FROM pg_catalog.pg_constraint c JOIN managed ON managed.oid = c.conrelid
         WHERE c.contype IN ('c', 'x')
        UNION ALL
        SELECT 5, pg_catalog.format('DROP INDEX %s; %s', managed.name, pg_catalog.pg_get_indexdef(managed.oid))
          FROM managed
         WHERE relkind = 'i'
           AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conindid = managed.oid)
        UNION ALL
        SELECT 6, pg_catalog.format(
                   CASE a.attgenerated WHEN 's' THEN 'ALTER TABLE %s ALTER COLUMN %I SET EXPRESSION AS (%s)'
                                       ELSE 'ALTER TABLE %s ALTER COLUMN %I SET DEFAULT %s' END,
                   managed.name, a.attname, pg_catalog.pg_get_expr(d.adbin, d.adrelid))
          FROM pg_catalog.pg_attrdef d
          JOIN managed ON managed.oid = d.adrelid AND managed.relkind = 'r'
          JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
        UNION ALL
        SELECT 7, pg_catalog.format('DROP TRIGGER %I ON %s; %s', t.tgname, managed.name,
                   pg_catalog.pg_get_triggerdef(t.oid))
          FROM pg_catalog.pg_trigger t JOIN managed ON managed.oid = t.tgrelid
         WHERE NOT t.tgisinternal
    )
    SELECT pg_catalog.array_agg(definitions.statement ORDER BY position) INTO statements FROM definitions;
    FOREACH statement IN ARRAY statements LOOP
        EXECUTE statement;
    END LOOP;
END
$read_again$"#;

/// Every definition in the managed schemas with its kind, name, and text, and
/// the claim.
async fn texts(database: &TestDatabase) -> BTreeMap<String, String> {
    database
        .admin
        .query(
            r"SELECT 'policy ' || schemaname || '.' || tablename || '.' || policyname,
                     pg_catalog.concat_ws(' ', permissive, cmd, roles, qual, with_check)
                FROM pg_catalog.pg_policies WHERE schemaname LIKE 'registry\_%'
              UNION ALL
              SELECT 'constraint ' || nspname || '.' || relname || '.' || conname, pg_catalog.pg_get_constraintdef(c.oid)
                FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_namespace n ON n.oid = connamespace
                JOIN pg_catalog.pg_class t ON t.oid = conrelid
               WHERE nspname LIKE 'registry\_%'
              UNION ALL
              SELECT 'index ' || schemaname || '.' || indexname, indexdef
                FROM pg_catalog.pg_indexes WHERE schemaname LIKE 'registry\_%'
              UNION ALL
              SELECT 'view ' || nspname || '.' || relname,
                     pg_catalog.concat_ws(' ', reloptions, pg_catalog.pg_get_viewdef(c.oid))
                FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = relnamespace
               WHERE nspname LIKE 'registry\_%' AND relkind = 'v'
              UNION ALL
              SELECT 'function ' || p.oid::regprocedure, pg_catalog.pg_get_functiondef(p.oid)
                FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = pronamespace
               WHERE nspname LIKE 'registry\_%' AND nspname <> 'registry_spatial_ext' AND prokind = 'f'
              UNION ALL
              SELECT 'column ' || attrelid::regclass || '.' || attname,
                     pg_catalog.format_type(atttypid, atttypmod) || coalesce(' ' || pg_catalog.pg_get_expr(adbin, adrelid), '')
                FROM pg_catalog.pg_attribute
                JOIN pg_catalog.pg_class c ON c.oid = attrelid
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                LEFT JOIN pg_catalog.pg_attrdef ON adrelid = attrelid AND adnum = attnum
               WHERE nspname LIKE 'registry\_%' AND nspname <> 'registry_spatial_ext'
                 AND attnum > 0 AND NOT attisdropped
              UNION ALL
              SELECT 'claim', database_oid || ' ' || epoch FROM registry_internal.registry_state",
            &[],
        )
        .await
        .expect("administrator reads the definitions")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

/// The names of the definitions whose text differs.
fn changed(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) -> Vec<String> {
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>()
    );
    before
        .iter()
        .filter(|(name, text)| name.as_str() != "claim" && after[*name] != **text)
        .map(|(name, _)| name.clone())
        .collect()
}

fn products() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products")
}

/// The files under `root` that `source` names, as the compiler receives them.
fn assets(root: &Path, module: Option<&str>, source: &impl Serialize) -> Vec<ModuleAssetSource> {
    let mut found = BTreeMap::new();
    let mut open = vec![serde_json::to_value(source).expect("source serializes")];
    while let Some(value) = open.pop() {
        match value {
            Value::Object(members) => open.extend(members.into_iter().map(|(_, value)| value)),
            Value::Array(items) => open.extend(items),
            Value::String(path)
                if Path::new(&path).extension().is_some() && root.join(&path).is_file() =>
            {
                let bytes = fs::read(root.join(&path)).expect("asset reads");
                found.insert(path, bytes);
            }
            _ => {}
        }
    }
    found
        .into_iter()
        .map(|(path, bytes)| ModuleAssetSource {
            module: module.map(str::to_owned),
            path,
            bytes,
        })
        .collect()
}

fn compile(root: &Path) -> CompiledRegistry {
    let bytes = fs::read(root.join("registry.yaml")).expect("project reads");
    let project =
        parse_project_yaml(&bytes).unwrap_or_else(|error| panic!("{}: {error:?}", root.display()));
    let mut files = assets(root, None, &project);
    let modules: Vec<_> = project
        .modules
        .iter()
        .map(|locked| {
            let directory = root.join("modules").join(&locked.id);
            let bytes = fs::read(directory.join("module.yaml")).expect("module reads");
            let module = parse_module_yaml(&bytes).expect("module parses");
            files.extend(assets(&directory, Some(&locked.id), &module));
            module
        })
        .collect();
    compile_project_with_assets(&project, &modules, &files, CompileProfile::Authoring)
        .unwrap_or_else(|failure| panic!("{}: {:?}", root.display(), failure.diagnostics()))
}

/// A database of `registry` that another database's claim names, as a restored
/// copy is.
struct Copy {
    database: TestDatabase,
    claims: InstanceClaimService,
    installed: BTreeMap<String, String>,
}

impl Copy {
    async fn create(registry: &CompiledRegistry, single_role: bool) -> Self {
        let database = TestDatabase::create(1).await;
        let (runtime_role, runtime_config) = if single_role {
            (&database.migration_role, &database.migration_config)
        } else {
            (&database.runtime_role, &database.runtime_config)
        };
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("administrator installs the prerequisite");
        if registry.ddl().requires_postgis {
            provision_postgis_prerequisites(
                &database.admin,
                &database.migration_role,
                runtime_role,
            )
            .await
            .expect("administrator provisions PostGIS");
        }
        let policy_roles = required_policy_roles(registry, runtime_role);
        provision_policy_roles(&database.admin, runtime_role, &policy_roles)
            .await
            .expect("administrator provisions the policy roles");
        if registry.ddl().requires_postgis {
            grant_policy_roles_postgis_usage(&database.admin, &policy_roles)
                .await
                .expect("administrator grants the PostGIS schema");
        }
        let (migration, connection) = database.connect_migration().await;
        install_compiled_schema(&migration, registry, runtime_role)
            .await
            .expect("compiled schema installs");
        let catalog = ExpectedManagedCatalog::compiled(registry);
        let identity = initialize_registry_state_for_catalog_test(
            &migration,
            runtime_role,
            &catalog,
            RegistryStateTestIdentity {
                package_id: PACKAGE_ID,
                database_id: "restored-database",
                label: "restored-package-1",
            },
        )
        .await
        .expect("Registry state initializes");
        connection.abort();
        database
            .admin
            .batch_execute("UPDATE registry_internal.registry_state SET database_oid = 1")
            .await
            .expect("the claim names another database");
        let claims = InstanceClaimService::new_for_test(
            identity,
            catalog,
            RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
            database.migration_config.clone(),
            runtime_config.clone(),
            database.migration_role.clone(),
            runtime_role.clone(),
            database.audit(
                AuditProfile::production_from_secret_bytes([0x41; 32].to_vec().into())
                    .expect("audit profile is keyed"),
            ),
            registry.clone(),
        );
        let installed = texts(&database).await;
        Self {
            database,
            claims,
            installed,
        }
    }

    async fn run(&self, sql: &str) {
        self.database
            .admin
            .batch_execute(sql)
            .await
            .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
    }

    /// The refusal of an adoption that writes nothing.
    async fn refused_adoption(&self) -> String {
        let before = texts(&self.database).await;
        let refusal = self.claims.adopt().await.expect_err("adoption is refused");
        assert_eq!(texts(&self.database).await, before, "nothing is written");
        let InstanceClaimError::DatabaseRefused(message) = refusal else {
            panic!("the refusal names no cause: {refusal:?}");
        };
        message
    }
}

/// The names of the definitions an adoption reports, as [`texts`] has them.
fn reported(rewritten: &[RewrittenDefinition]) -> Vec<String> {
    let mut names: Vec<_> = rewritten
        .iter()
        .map(|definition| format!("{} {}", definition.kind, definition.name))
        .collect();
    names.sort();
    names
}

/// The project holds every form, so each kind of definition is written again,
/// with a separate runtime role and with one role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adoption_writes_again_the_definitions_a_restore_changed() {
    let registry = compile(&products().join(PROJECT));
    for single_role in [false, true] {
        let copy = Copy::create(&registry, single_role).await;
        copy.run(READ_AGAIN).await;
        let names = changed(&copy.installed, &texts(&copy.database).await);
        let count = |kind| names.iter().filter(|name| name.starts_with(kind)).count();
        assert!(count("policy ") > 0, "{names:?}");
        assert!(
            names
                .iter()
                .any(|name| copy.installed[name].starts_with("RESTRICTIVE ")),
            "the policy of the disclosure condition: {names:?}"
        );
        assert_eq!(
            (count("view "), count("constraint "), count("index ")),
            (1, 2, 1),
            "{names:?}"
        );

        let refusal = copy.claims.status().await.expect_err("status is strict");
        assert!(
            refusal
                .to_string()
                .contains("run `bregctl instance-claim adopt`"),
            "{refusal}"
        );
        let adoption = copy.claims.adopt().await.expect("the copy is adopted");
        assert_eq!(reported(&adoption.rewritten_definitions), names);
        assert_eq!(
            changed(&copy.installed, &texts(&copy.database).await),
            Vec::<String>::new()
        );
        assert!(copy.claims.status().await.expect("status reads").matches);
        let records: Vec<Value> = copy
            .database
            .audit_records()
            .into_iter()
            .filter(|record| record["event"] == "adopted")
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0]["rewrittenDefinitions"],
            serde_json::to_value(&adoption.rewritten_definitions).unwrap()
        );
        copy.database.cleanup().await;
    }
}

/// A policy, a field rule and the option of a view changed by hand hold the
/// package's definition again and are named. Any other change is refused by
/// name, and nothing of the adoption stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adoption_refuses_what_a_restore_does_not_change() {
    let registry = compile(&products().join(PROJECT));
    let copy = Copy::create(&registry, false).await;
    copy.run(READ_AGAIN).await;
    let table = format!(
        "registry_data.\"{}\"",
        registry.entities()["contact"].physical_table
    );
    let body: String = copy
        .database
        .admin
        .query_one(
            r"SELECT pg_catalog.pg_get_functiondef(p.oid)
                FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
               WHERE n.nspname LIKE 'registry\_%' AND p.prokind = 'f' AND p.prosrc LIKE '%BEGIN%'
               ORDER BY p.proname LIMIT 1",
            &[],
        )
        .await
        .expect("a managed function exists")
        .get(0);
    let changed_body = body.replacen("BEGIN", "BEGIN /* changed */", 1);
    let constraint = copy
        .database
        .admin
        .query_one(
            "SELECT conname::text, pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint
              WHERE conrelid = $1::text::regclass AND contype = 'c'
                AND pg_catalog.pg_get_constraintdef(oid) LIKE '%length%' ORDER BY conname LIMIT 1",
            &[&table],
        )
        .await
        .expect("a length constraint exists");
    let (name, definition): (String, String) = (constraint.get(0), constraint.get(1));
    let column = copy
        .database
        .admin
        .query_one(
            r"SELECT pg_catalog.format('%I.%I', n.nspname, c.relname),
                     pg_catalog.quote_ident(a.attname)
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = 1
               WHERE n.nspname LIKE 'registry\_%' AND c.relkind = 'v'
               ORDER BY c.relname LIMIT 1",
            &[],
        )
        .await
        .expect("a managed view exists");
    let (view, column): (String, String) = (column.get(0), column.get(1));
    let who = "Find out who changed the database";
    for (change, undo, cause) in [
        (
            format!("CREATE POLICY extra ON {table} USING (true)"),
            format!("DROP POLICY extra ON {table}"),
            who,
        ),
        (
            "CREATE TABLE registry_data.extra (id int)".to_owned(),
            "DROP TABLE registry_data.extra".to_owned(),
            who,
        ),
        (
            format!("ALTER TABLE {table} DROP CONSTRAINT \"{name}\", ADD CONSTRAINT \"{name}\" CHECK (true)"),
            format!("ALTER TABLE {table} DROP CONSTRAINT \"{name}\", ADD CONSTRAINT \"{name}\" {definition}"),
            who,
        ),
        (changed_body, body, who),
        (
            format!("ALTER VIEW {view} RENAME COLUMN {column} TO changed"),
            format!("ALTER VIEW {view} RENAME COLUMN changed TO {column}"),
            "could not be written again",
        ),
    ] {
        copy.run(&change).await;
        let message = copy.refused_adoption().await;
        assert!(
            message.contains(cause),
            "{change}: {message}"
        );
        copy.run(&undo).await;
    }

    // A policy and a view that no restore changes, so the report has them too.
    let restored = changed(&copy.installed, &texts(&copy.database).await);
    let policy = copy
        .installed
        .keys()
        .find(|name| {
            name.starts_with(&format!(
                "policy registry_data.{}.",
                registry.entities()["contact"].physical_table
            )) && !restored.contains(name)
                && copy.installed[*name].contains(" SELECT ")
        })
        .expect("a policy keeps its text")
        .rsplit('.')
        .next()
        .unwrap()
        .to_owned();
    let rule: String = copy
        .database
        .admin
        .query_one(
            "SELECT conname::text FROM pg_catalog.pg_constraint
              WHERE conrelid = $1::text::regclass AND contype = 'c'
                AND pg_catalog.pg_get_constraintdef(oid) LIKE '%depot%'",
            &[&table],
        )
        .await
        .expect("the allowedWhen constraint exists")
        .get(0);
    let view = copy
        .installed
        .keys()
        .filter(|name| !restored.contains(name))
        .find_map(|name| name.strip_prefix("view registry_source."))
        .expect("a view keeps its text")
        .to_owned();
    copy.run(&format!(
        "ALTER POLICY \"{policy}\" ON {table} USING (true);
         ALTER TABLE {table} DROP CONSTRAINT \"{rule}\", ADD CONSTRAINT \"{rule}\" CHECK (true);
         ALTER VIEW registry_source.\"{view}\" SET (security_invoker = false)"
    ))
    .await;
    let adoption = copy.claims.adopt().await.expect("the copy is adopted");
    let mut expected = restored;
    expected.push(format!(
        "policy registry_data.{}.{policy}",
        registry.entities()["contact"].physical_table
    ));
    expected.push(format!("view registry_source.{view}"));
    expected.sort();
    assert_eq!(reported(&adoption.rewritten_definitions), expected);
    assert_eq!(
        changed(&copy.installed, &texts(&copy.database).await),
        Vec::<String>::new()
    );
    copy.database.cleanup().await;
}

/// Every maintained project is adopted after a restore. A definition of
/// another kind whose text a restore changes fails here, and so does one that
/// the adoption does not write again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_project_is_adopted_after_a_restore() {
    let mut projects = Vec::new();
    let mut open = vec![products()];
    while let Some(directory) = open.pop() {
        for entry in fs::read_dir(&directory).expect("directory reads") {
            let path = entry.expect("entry reads").path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir()
                && !path.is_symlink()
                && !name.starts_with('.')
                && name != "node_modules"
            {
                open.push(path);
            } else if name == "registry.yaml"
                && fs::read_to_string(&path)
                    .expect("project reads")
                    .contains("\nkind: BRegProject\n")
            {
                projects.push(directory.clone());
            }
        }
    }
    projects.sort();
    let mut changing = Vec::new();
    for group in projects.chunks(6) {
        let mut adoptions = JoinSet::new();
        for root in group {
            let root = root.clone();
            adoptions.spawn(async move {
                let registry = compile(&root);
                let copy = Copy::create(&registry, false).await;
                copy.run(READ_AGAIN).await;
                let names = changed(&copy.installed, &texts(&copy.database).await);
                let adoption = copy
                    .claims
                    .adopt()
                    .await
                    .unwrap_or_else(|error| panic!("{}: {error}: {names:?}", root.display()));
                assert_eq!(
                    reported(&adoption.rewritten_definitions),
                    names,
                    "{}: {names:?}",
                    root.display()
                );
                copy.database.cleanup().await;
                (!names.is_empty())
                    .then(|| root.strip_prefix(products()).unwrap().display().to_string())
            });
        }
        changing.extend(adoptions.join_all().await.into_iter().flatten());
    }
    for project in [PROJECT, "breg/examples/minimal"] {
        assert!(changing.iter().any(|name| name == project), "{changing:?}");
    }
}

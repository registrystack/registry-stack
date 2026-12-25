// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use super::*;

/// Every step a test build knows, the stand-in included.
fn steps() -> impl Iterator<Item = &'static ReleaseStep> {
    RELEASE_STEPS.iter().chain([&STAND_IN_STEP])
}

/// Each step holds for one exact pair of releases, one PostgreSQL major version
/// and one role mode. The published releases have none.
#[test]
fn a_step_is_found_only_for_what_was_rehearsed() {
    let earlier = STAND_IN_STEP.from;
    let found = release_step(Some(earlier), 17, "split").expect("the stand-in step");
    assert_eq!(
        (found.from, found.to, found.postgres_major, found.role_mode),
        (earlier, env!("CARGO_PKG_VERSION"), 17, "split")
    );
    for (release, postgres_major, role_mode) in [
        (None, 17, "split"),
        (Some("0.61.0"), 17, "split"),
        (Some("0.62.0"), 17, "split"),
        (Some("0.62"), 17, "split"),
        (Some(env!("CARGO_PKG_VERSION")), 17, "split"),
        (Some(earlier), 16, "split"),
        (Some(earlier), 18, "split"),
        (Some(earlier), 17, "single"),
    ] {
        assert!(
            release_step(release, postgres_major, role_mode).is_none(),
            "{release:?} {postgres_major} {role_mode}"
        );
    }
}

/// An entry that no build of this release can use is left over from an earlier
/// one. Each entry says what a person learns, and names its table with a
/// digest.
#[test]
fn every_step_is_for_this_release_and_states_its_reasons() {
    let mut combinations = BTreeSet::new();
    for step in steps() {
        assert_eq!(step.to, env!("CARGO_PKG_VERSION"), "{step:?}");
        assert!(
            combinations.insert((step.from, step.postgres_major, step.role_mode)),
            "two rows for one combination: {step:?}"
        );
        let mut ids = BTreeSet::new();
        for named in step.tables {
            let table = named.table;
            assert!(table.starts_with("registry_internal."), "{table}");
            assert!(!named.runtime_privileges.is_empty(), "{table}");
            let digest = named.definition.strip_prefix("sha256:").unwrap_or_default();
            assert!(
                digest.len() == 64 && digest.chars().all(|digit| digit.is_ascii_hexdigit()),
                "{table}: {}",
                named.definition
            );
            assert!(ids.insert(named.id), "{} stands twice", named.id);
            assert!(!named.reason.is_empty(), "{}", named.id);
        }
    }
}

#[cfg(feature = "postgres-test")]
mod postgres {
    use std::path::PathBuf;

    use super::*;
    use crate::action_continuation::ACTION_CONTINUATIONS_TABLE;
    use crate::compiler::CompileProfile;
    use crate::member_coverage::generate::compile;
    use crate::postgres::{
        catalog::table_definition, install_compiled_schema, postgres_major,
        posture_test_support::TestDatabase,
    };

    /// A step names an engine table as this release installs it. A column, an
    /// index, a policy or a grant that changes needs a new decision.
    #[tokio::test(flavor = "current_thread")]
    async fn a_step_names_each_engine_table_as_it_is_installed() {
        let database = TestDatabase::create(1).await;
        let (migration, migration_task) = database.connect_migration().await;
        let project = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance/release-rebuild-mandates");
        let registry = compile(&project, CompileProfile::Production).unwrap();
        if registry.ddl().requires_btree_gist {
            database
                .admin
                .batch_execute("CREATE EXTENSION btree_gist")
                .await
                .expect("the administrator installs the extension");
        }
        database.provision_policy_roles(&registry).await;
        install_compiled_schema(&migration, &registry, &database.runtime_role)
            .await
            .expect("the migration role installs the compiled schema");
        let postgres_major = postgres_major(&migration).await.unwrap();

        // The test database has a runtime role of its own.
        let mut tables = Vec::new();
        for step in steps()
            .filter(|step| step.postgres_major == postgres_major && step.role_mode == "split")
        {
            for NamedTable {
                table,
                runtime_privileges,
                definition,
                ..
            } in step.tables
            {
                migration.batch_execute("BEGIN").await.unwrap();
                let measured = table_definition(&migration, table, &database.runtime_role)
                    .await
                    .unwrap();
                migration.batch_execute("ROLLBACK").await.unwrap();
                assert_eq!(measured.as_deref(), Some(*definition), "{table}");
                let granted: Option<String> = migration
                    .query_one(
                        "SELECT pg_catalog.string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type)
                           FROM pg_catalog.pg_class c
                          CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a
                           JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
                          WHERE c.oid = pg_catalog.to_regclass($1) AND r.rolname = $2",
                        &[table, &database.runtime_role.as_str()],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(granted.as_deref(), Some(*runtime_privileges), "{table}");
                tables.push(*table);
            }
        }
        // Only PostgreSQL 17 has the stand-in step.
        let expected = if postgres_major == 17 {
            vec![ACTION_CONTINUATIONS_TABLE]
        } else {
            Vec::new()
        };
        assert_eq!(tables, expected, "PostgreSQL {postgres_major}");
        migration_task.abort();
        database.cleanup().await;
    }
}

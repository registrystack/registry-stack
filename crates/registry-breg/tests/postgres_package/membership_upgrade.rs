// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_breg::generated_ddl::DdlStatement;
use registry_breg::package::{
    load_predecessor_rehearsal_baseline, VerifiedPackage, VerifiedPredecessorPackage,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, RegistryStateTestIdentity,
};
use registry_breg::CompiledRegistry;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_v058_proposal_membership_upgrades_directly() {
    upgrade_membership(
        "v0.58.0-membership-predecessor",
        "sha256:88a57d0530d2c204e2c09be1a60e380ec638cbe9e624225e41d0d0e97006adb3",
        None,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v058_proposal_membership_with_apply_replaces_the_boolean_lock() {
    upgrade_membership(
        "v0.58.0-membership-apply-predecessor",
        "sha256:e98ec942236adbba0b6b88160f022fb6a2852298c597da777d798e268d4f01a7",
        Some("boolean"),
    )
    .await;
}

async fn upgrade_membership(fixture: &str, fingerprint: &str, lock_result: Option<&str>) {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture)
        .join("package");
    let (predecessor, model) = load_predecessor_rehearsal_baseline(&archive, &local_context())
        .expect("the original v0.58.0 package is a supported predecessor");
    assert_eq!(predecessor.compiler_release(), Some("0.58.0"));
    assert_eq!(predecessor.schema_fingerprint(), fingerprint);

    let database = TestDatabase::create(1).await;
    let (target_archive, target) = successor(&database, &archive, &predecessor).await;
    install_predecessor(&database, &archive, &model, &predecessor).await;
    assert_eq!(
        membership_lock_result(&database).await.as_deref(),
        lock_result
    );

    let timeouts = ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(5)).unwrap();
    let recorded = read_recorded_registry_state(
        &database.migration_config,
        predecessor.package_id(),
        &database.migration_role,
        timeouts,
    )
    .await
    .unwrap()
    .expect("the predecessor is active");
    let current = &recorded.identity;
    assert_eq!(current.package_digest, predecessor.package_digest());
    assert_eq!(current.schema_fingerprint, predecessor.schema_fingerprint());

    let deployment = ActivationDeployment::new("local", INSTANCE, DATABASE);
    let roles = ApplyRoles::new(&database.migration_role, &database.runtime_role);
    let history = predecessor.history_schema_descriptor();
    let plan = plan_verified_package(
        ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            &target,
            deployment,
            ApplyPrecondition::Successor { current },
            roles,
            timeouts,
        )
        .with_verified_predecessor(&predecessor)
        .with_predecessor_history_descriptor(&history),
    )
    .await
    .expect("plan accepts the exact v0.58.0 catalog and fingerprint");
    assert_eq!(plan.activation, PlannedActivation::Successor);
    let activated = apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            &target,
            deployment,
            ApplyPrecondition::Successor { current },
            roles,
            timeouts,
            database.activation_audit(),
        )
        .with_verified_predecessor(&predecessor)
        .with_predecessor_history_descriptor(&history),
    )
    .await
    .expect("one activation upgrades the membership catalog");
    assert_eq!(activated.package_digest, target.package_digest());
    assert_eq!(
        activated.schema_fingerprint,
        target.manifest().schema_fingerprint
    );
    assert_eq!(
        membership_lock_result(&database).await.as_deref(),
        Some("TABLE(record_id uuid, record_revision bigint)")
    );

    let pool = database.runtime_config.build_pool().unwrap();
    let mut runtime = pool.get_for_test().await.unwrap();
    let startup = prepare_startup(
        target_archive.root.path(),
        &target_archive.context(),
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("startup verifies the exact successor catalog and fingerprint");
    assert_eq!(startup.expected_identity(), &activated);
    database.cleanup().await;
}

async fn successor(
    database: &TestDatabase,
    archive: &Path,
    predecessor: &VerifiedPredecessorPackage,
) -> (PackageFixture, VerifiedPackage) {
    let mut project = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(&fs::read(archive.join("source/registry.yaml")).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    project["recordTypes"]["membership"]["membership"]["profiles"] = json!(["clerk"]);
    project["package"]["sourceRevision"] = json!(SOURCE_REVISION);
    let bytes = serde_json::to_vec(&project).unwrap();
    let registry = compile_project(
        &parse_project_yaml(&bytes).unwrap(),
        &[],
        CompileProfile::Production,
    )
    .expect("the successor explicitly admits the clerk");
    let target = PackageFixture {
        root: TempRoot::create(),
    };
    prepare_package(PackageBuildRequest {
        from_package_digest: Some(predecessor.package_digest().to_owned()),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: measure_fresh_compiled_schema(database, &registry).await,
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes,
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: fs::read(archive.join("tests/journeys.yaml")).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(predecessor.migration_baseline().clone()),
        },
    })
    .expect("the successor binds the archived baseline")
    .publish_to_directory(target.root.path())
    .unwrap();
    let verified = load_package(target.root.path(), &target.context())
        .expect("the current reader verifies the successor");
    (target, verified)
}

fn archived_registry(
    archive: &Path,
    model: &CompiledRegistry,
) -> (CompiledRegistry, Option<DdlStatement>) {
    // Rehearsal projects today's DDL over the archived model. Install the
    // release's actual statements, including the original target probe.
    let mut ddl = model.ddl().clone();
    ddl.statements = read_envelope(archive).manifest.migration_plan.statements;
    assert!(ddl.script().as_bytes() == fs::read(archive.join("database/ddl.sql")).unwrap());
    // The state initializer checks the current lock return type. Install the
    // archived boolean function after initialization, before planning.
    let lock = ddl
        .statements
        .iter()
        .position(|s| s.id.starts_with("registry_context.membership_lock_"))
        .map(|index| ddl.statements.remove(index));
    ddl.functions
        .retain(|function| !function.name.starts_with("membership_lock_"));

    // Role-specific policies and grants are installed separately from ddl.sql.
    // Of these two v0.58 clerks, only the one with Apply had lock policies.
    let membership = ddl
        .tables
        .iter_mut()
        .find(|table| table.entity_id == "membership")
        .unwrap();
    membership.runtime_lock_column = lock.is_some();
    membership.policies.retain(|policy| {
        policy.name.starts_with("registry_membership_target_")
            || (lock.is_some() && policy.name.starts_with("registry_membership_lock_"))
    });
    assert_eq!(
        membership.policies.len(),
        if lock.is_some() { 3 } else { 1 }
    );
    let names = &model.physical_names().entities["membership"];
    let table = quote_identifier(&names.table);
    let principal = quote_identifier(&names.fields["principal"]);
    let active = quote_identifier(&names.fields["active"]);
    // Both lock policies use the same probe marker. The release predates
    // acting-for selection.
    for probe in &mut membership.policies {
        let name = probe.name.strip_prefix("registry_").unwrap();
        let marker = name.strip_suffix("_update").unwrap_or(name);
        probe.using_expression = Some(format!(
            "(NULLIF(current_setting('registry.membership_probe', true), '') = '{marker}' \
             AND NULLIF(current_setting('registry.access_profile', true), '') = 'clerk') \
             AND ({table}.record_lifecycle = 'active' \
             AND {table}.{principal} = NULLIF(current_setting('registry.principal', true), '') \
             AND {table}.{active} IS TRUE)"
        ));
    }
    let mut registry = serde_json::to_value(model).unwrap();
    registry["ddl"] = serde_json::to_value(ddl).unwrap();
    (serde_json::from_value(registry).unwrap(), lock)
}

async fn install_predecessor(
    database: &TestDatabase,
    archive: &Path,
    model: &CompiledRegistry,
    predecessor: &VerifiedPredecessorPackage,
) {
    let (registry, lock) = archived_registry(archive, model);
    let (migration, task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: predecessor.package_id(),
            database_id: DATABASE,
            label: predecessor.package_digest(),
        },
    )
    .await
    .unwrap();

    let role = quote_identifier(database.runtime_role.as_str());
    if let Some(lock) = lock {
        let name = lock.id;
        migration
            .batch_execute(&format!(
                "{};
                 REVOKE ALL ON FUNCTION {name}(uuid) FROM PUBLIC;
                 GRANT EXECUTE ON FUNCTION {name}(uuid) TO {role};",
                lock.sql
            ))
            .await
            .unwrap();
    }

    // The harness installs the current engine stores. Restore the empty v0.58.0
    // Proposal store and pre-retention hook privileges. Dropping party_scope
    // also removes its paired null check with acting_for_party.
    migration
        .batch_execute(&format!(
            "ALTER TABLE registry_internal.registry_proposal_state
                 DROP COLUMN party_scope,
                 DROP COLUMN party_refusal_binding,
                 DROP COLUMN acting_for_party,
                 DROP CONSTRAINT registry_proposal_state_blocked_reason_values,
                 ADD CONSTRAINT registry_proposal_state_blocked_reason_values
                 CHECK (blocked_reason IS NULL OR blocked_reason IN
                     ('package-changed','application-refused','application-rebase'));
             DROP FUNCTION registry_internal.prune_terminal_hook_deliveries(integer, integer);
             GRANT DELETE ON TABLE registry_internal.registry_outbox,
                 registry_internal.registry_webhook_deliveries,
                 registry_internal.registry_webhook_delivery_state TO {role};"
        ))
        .await
        .unwrap();
    // Record the fingerprint from the untouched seal. Planning independently
    // measures the restored catalog against it.
    assert_eq!(
        migration
            .execute(
                "UPDATE registry_internal.registry_state SET schema_fingerprint = $1 WHERE singleton",
                &[&predecessor.schema_fingerprint()],
            )
            .await
            .unwrap(),
        1
    );
    task.abort();
}

async fn membership_lock_result(database: &TestDatabase) -> Option<String> {
    database
        .admin
        .query_opt(
            "SELECT pg_catalog.pg_get_function_result(oid)
               FROM pg_catalog.pg_proc
              WHERE pronamespace = 'registry_context'::regnamespace
                AND starts_with(proname, 'membership_lock_')
                AND pg_catalog.pg_get_function_identity_arguments(oid) = 'uuid'",
            &[],
        )
        .await
        .unwrap()
        .map(|row| row.get(0))
}

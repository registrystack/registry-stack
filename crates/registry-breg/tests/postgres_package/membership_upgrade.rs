// SPDX-License-Identifier: Apache-2.0

use super::policy_upgrade_tests::fresh_fingerprint;
use super::reference_upgrade_tests::{destructive_backup_binding, reference_review_source};
use super::*;
use registry_breg::generated_ddl::DdlStatement;
use registry_breg::migration::{ActivationPlan, DestructiveBackupEvidence};
use registry_breg::migration_plan::{ReviewedMigrationObject, ReviewedMigrationObjectKind};
use registry_breg::package::{
    compiled_registry_change_set_from_baseline, load_predecessor_rehearsal_baseline,
    VerifiedPackage, VerifiedPredecessorPackage,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, RegistryStateTestIdentity, MANAGED_SCHEMAS,
};
use registry_breg::CompiledRegistry;

/// The membership lock this release installs.
const CURRENT_LOCK: &str = "TABLE(record_id uuid, record_revision bigint)";

/// What the successor of the v0.58.0 package changes.
#[derive(Clone, Copy)]
enum Successor {
    /// Admits the clerk to the membership source.
    AdmitClerk,
    /// Retires the membership record type and the boundaries that used it.
    RetireMembership,
}

/// Only v0.60.0 reads a v0.58.x seal directly. On any other release, reading
/// a committed v0.58 package must end in the reader's release refusal, and
/// the caller gets `None` so the test stops there.
fn read_v058_seal<T>(read: Result<T, PackageError>) -> Option<T> {
    if env!("CARGO_PKG_VERSION") == "0.60.0" {
        return Some(read.unwrap_or_else(|error| {
            panic!("v0.60.0 reads a v0.58.x seal directly, got {error:?}")
        }));
    }
    match read {
        Err(PackageError::PredecessorReleaseUnsupported {
            major: 0,
            minor: 58,
            ..
        }) => None,
        Err(error) => panic!("expected the v0.58.x release refusal, got {error:?}"),
        Ok(_) => panic!("only v0.60.0 reads a v0.58.x seal directly"),
    }
}

async fn empty_membership() -> Option<MembershipUpgrade> {
    empty_membership_to(Successor::AdmitClerk).await
}

async fn empty_membership_to(successor: Successor) -> Option<MembershipUpgrade> {
    prepare_upgrade(
        "v0.58.0-membership-predecessor",
        "sha256:88a57d0530d2c204e2c09be1a60e380ec638cbe9e624225e41d0d0e97006adb3",
        None,
        successor,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_v058_proposal_membership_upgrades_directly() {
    let Some(upgrade) = empty_membership().await else {
        return;
    };
    upgrade_membership(&upgrade, Some(CURRENT_LOCK)).await;
    upgrade.database.cleanup().await;
}

/// Amendment 2: the retirement drops the lock helper v0.58.0 never installed
/// with `IF EXISTS`, and the result is exactly the successor's catalog.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v058_proposal_membership_retirement_drops_the_absent_lock() {
    let Some(upgrade) = empty_membership_to(Successor::RetireMembership).await else {
        return;
    };
    let membership = &upgrade.predecessor.migration_baseline().entities["membership"];
    let table = membership.physical_table.clone();
    let lock = upgrade
        .target
        .manifest()
        .migration_plan
        .statements
        .iter()
        .filter(|statement| statement.id.contains(".membership_lock_"))
        .map(|statement| statement.sql.clone())
        .collect::<Vec<_>>();
    let [lock] = lock.as_slice() else {
        panic!("expected one membership lock statement, got {lock:?}");
    };
    assert!(
        lock.starts_with("DROP FUNCTION IF EXISTS registry_context.") && lock.ends_with("(uuid)"),
        "{lock}"
    );
    assert_eq!(membership_lock_result(&upgrade.database).await, None);

    upgrade_membership(&upgrade, None).await;
    assert!(
        !upgrade
            .database
            .admin
            .query_one(
                "SELECT to_regclass(format('registry_data.%I', $1::text)) IS NOT NULL",
                &[&table],
            )
            .await
            .unwrap()
            .get::<_, bool>(0),
        "the reviewed step dropped the membership table"
    );
    upgrade.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn populated_v058_proposal_membership_upgrades_directly() {
    let Some(upgrade) = empty_membership().await else {
        return;
    };
    let admin = &upgrade.database.admin;
    // The archived clerk can Start, Get and Cancel, but cannot create Records.
    // Seed through the archived views under the fixture administrator.
    admin
        .batch_execute(
            "SELECT set_config('registry.active_package_revision', active_activation_id::text, true)
               FROM registry_internal.registry_state WHERE singleton;
             INSERT INTO registry_source.organization (id, name)
                 VALUES (gen_random_uuid(), 'Directory');
             INSERT INTO registry_source.membership (id, organization, principal, active)
                 SELECT gen_random_uuid(), id, 'fixture-clerk', true FROM registry_source.organization;
             INSERT INTO registry_source.target (id, organization, name)
                 SELECT gen_random_uuid(), id, 'Existing' FROM registry_source.organization;",
        )
        .await
        .unwrap();

    // Bind the draft to the clerk using the stored v1 owner reference.
    let mut owner = Sha256::new();
    for part in [
        "breg-proposal-owner-v1",
        DATABASE,
        registry_breg::idempotency::EMBEDDED_CALLER_ISSUER,
        "fixture-clerk",
    ] {
        owner.update((part.len() as u64).to_be_bytes());
        owner.update(part.as_bytes());
    }
    let owner = format!("sha256:{}", hex(&owner.finalize()));
    let action = &upgrade.predecessor.migration_baseline().actions.actions[0];
    admin
        .execute(
            "INSERT INTO registry_internal.registry_proposal_state
                 (action_id, proposal_id, owner_reference, state, submission_version,
                  workflow_revision, action_revision, input, input_targets)
             SELECT $1, gen_random_uuid(), $2, 'draft', 1, 1, $3,
                    jsonb_build_object('organization', id, 'value', 'Proposed'),
                    jsonb_build_array(jsonb_build_array('organization', id))
               FROM registry_source.organization",
            &[&action.id, &owner, &action.definition_revision],
        )
        .await
        .unwrap();

    let before = populated_rows(&upgrade).await;
    upgrade_membership(&upgrade, Some(CURRENT_LOCK)).await;
    assert!(
        populated_rows(&upgrade).await == before,
        "activation changed the records or draft"
    );
    upgrade.database.cleanup().await;
}

async fn populated_rows(upgrade: &MembershipUpgrade) -> Vec<Value> {
    let admin = &upgrade.database.admin;
    let baseline = upgrade.predecessor.migration_baseline();
    let mut rows = Vec::new();
    // query_one checks the exact count in each table, including inactive rows.
    for names in baseline.physical_names.entities.values() {
        let table = quote_identifier(&names.table);
        let row = admin
            .query_one(
                &format!("SELECT to_jsonb(r) FROM registry_data.{table} r"),
                &[],
            )
            .await
            .expect("exactly one record of each type");
        rows.push(row.get(0));
    }
    // Activation touches updated_at and adds nullable party columns.
    let draft = admin
        .query_one(
            "SELECT jsonb_strip_nulls(to_jsonb(p) - 'updated_at')
               FROM registry_internal.registry_proposal_state p",
            &[],
        )
        .await
        .expect("exactly one Proposal");
    rows.push(draft.get(0));
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v058_proposal_membership_refuses_a_changed_owner() {
    let Some(upgrade) = empty_membership().await else {
        return;
    };
    let database = &upgrade.database;
    database
        .admin
        .batch_execute(&format!(
            "ALTER VIEW registry_source.membership OWNER TO {}",
            quote_identifier(database.intruder_role.as_str())
        ))
        .await
        .unwrap();
    assert_drift_refused(upgrade).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v058_proposal_membership_refuses_an_unexpected_object() {
    let Some(upgrade) = empty_membership().await else {
        return;
    };
    let (migration, task) = upgrade.database.connect_migration().await;
    migration
        .batch_execute("CREATE TABLE registry_data.unexpected (id uuid)")
        .await
        .unwrap();
    task.abort();
    assert_drift_refused(upgrade).await;
}

async fn assert_drift_refused(upgrade: MembershipUpgrade) {
    let database = &upgrade.database;
    let snapshot = || async {
        (
            registry_state_snapshot(&database.admin).await,
            migration_ledger_snapshot(&database.admin).await,
            managed_row_counts(database).await,
            membership_lock_result(database).await,
        )
    };
    let before = snapshot().await;
    let refusal =
        MigrationError::CatalogRefused("managed object ownership differs from the closed catalog");
    assert_eq!(upgrade.plan().await.unwrap_err(), refusal);
    assert_eq!(
        snapshot().await,
        before,
        "refused plan changed the predecessor"
    );
    assert_eq!(upgrade.apply().await.unwrap_err(), refusal);
    assert_eq!(
        snapshot().await,
        before,
        "refused apply changed the predecessor"
    );
    upgrade.database.cleanup().await;
}

async fn managed_row_counts(database: &TestDatabase) -> BTreeMap<String, i64> {
    let tables = database
        .admin
        .query(
            "SELECT format('%I.%I', schemaname, tablename)
             FROM pg_catalog.pg_tables WHERE schemaname = ANY($1::text[])",
            &[&MANAGED_SCHEMAS],
        )
        .await
        .unwrap();
    let mut counts = BTreeMap::new();
    for row in tables {
        let table: String = row.get(0);
        let count = database
            .admin
            .query_one(&format!("SELECT count(*) FROM {table}"), &[])
            .await
            .unwrap();
        counts.insert(table, count.get(0));
    }
    counts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v058_proposal_membership_with_apply_replaces_the_boolean_lock() {
    let Some(upgrade) = prepare_upgrade(
        "v0.58.0-membership-apply-predecessor",
        "sha256:e98ec942236adbba0b6b88160f022fb6a2852298c597da777d798e268d4f01a7",
        Some("boolean"),
        Successor::AdmitClerk,
    )
    .await
    else {
        return;
    };
    upgrade_membership(&upgrade, Some(CURRENT_LOCK)).await;
    upgrade.database.cleanup().await;
}

struct MembershipUpgrade {
    database: TestDatabase,
    predecessor: VerifiedPredecessorPackage,
    target_archive: PackageFixture,
    target: VerifiedPackage,
    current: ExpectedRegistryIdentity,
    timeouts: ApplyTimeouts,
    /// The reviewed migrations' backup binding paths, each needing evidence.
    backup_binding_paths: Vec<String>,
}

async fn prepare_upgrade(
    fixture: &str,
    fingerprint: &str,
    lock_result: Option<&str>,
    successor_kind: Successor,
) -> Option<MembershipUpgrade> {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture)
        .join("package");
    let (predecessor, model) = read_v058_seal(load_predecessor_rehearsal_baseline(
        &archive,
        &local_context(),
    ))?;
    assert_eq!(predecessor.compiler_release(), Some("0.58.0"));
    assert_eq!(predecessor.schema_fingerprint(), fingerprint);

    let database = TestDatabase::create(1).await;
    // The admitting successor measures its fingerprint in this database, so
    // it is built before the predecessor is installed.
    let admitted = match successor_kind {
        Successor::AdmitClerk => Some(successor(&database, &archive, &predecessor).await),
        Successor::RetireMembership => None,
    };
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
    let current = recorded.identity;
    assert_eq!(current.package_digest, predecessor.package_digest());
    assert_eq!(current.schema_fingerprint, predecessor.schema_fingerprint());

    let ((target_archive, target), backup_binding_paths) = match admitted {
        Some(admitted) => (admitted, Vec::new()),
        None => retiring_successor(&archive, &predecessor, &current).await,
    };
    Some(MembershipUpgrade {
        database,
        predecessor,
        target_archive,
        target,
        current,
        timeouts,
        backup_binding_paths,
    })
}

impl MembershipUpgrade {
    async fn plan(&self) -> Result<ActivationPlan, MigrationError> {
        let database = &self.database;
        let history = self.predecessor.history_schema_descriptor();
        plan_verified_package(
            ApplyVerifiedPackageRequest::plan(
                &database.migration_config,
                &self.target,
                ActivationDeployment::new("local", INSTANCE, DATABASE),
                ApplyPrecondition::Successor {
                    current: &self.current,
                },
                ApplyRoles::new(&database.migration_role, &database.runtime_role),
                self.timeouts,
            )
            .with_verified_predecessor(&self.predecessor)
            .with_predecessor_history_descriptor(&history),
        )
        .await
    }

    async fn apply(&self) -> Result<ExpectedRegistryIdentity, MigrationError> {
        let database = &self.database;
        let history = self.predecessor.history_schema_descriptor();
        let (_backup_root, binding_file) = destructive_backup_binding(&self.current);
        let evidence = self
            .backup_binding_paths
            .iter()
            .map(|path| DestructiveBackupEvidence::new(path, &binding_file))
            .collect::<Vec<_>>();
        apply_verified_package(
            ApplyVerifiedPackageRequest::new(
                &database.migration_config,
                &self.target,
                ActivationDeployment::new("local", INSTANCE, DATABASE),
                ApplyPrecondition::Successor {
                    current: &self.current,
                },
                ApplyRoles::new(&database.migration_role, &database.runtime_role),
                self.timeouts,
                database.activation_audit(),
            )
            .with_verified_predecessor(&self.predecessor)
            .with_predecessor_history_descriptor(&history)
            .with_destructive_backup_evidence(&evidence),
        )
        .await
    }
}

async fn upgrade_membership(upgrade: &MembershipUpgrade, lock_result: Option<&str>) {
    let plan = upgrade
        .plan()
        .await
        .expect("plan accepts the exact v0.58.0 catalog and fingerprint");
    assert_eq!(plan.activation, PlannedActivation::Successor);
    let activated = upgrade
        .apply()
        .await
        .expect("one activation upgrades the membership catalog");
    let MembershipUpgrade {
        database,
        target_archive,
        target,
        ..
    } = upgrade;
    assert_eq!(activated.package_digest, target.package_digest());
    assert_eq!(
        activated.schema_fingerprint,
        target.manifest().schema_fingerprint
    );
    assert_eq!(
        membership_lock_result(database).await.as_deref(),
        lock_result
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

/// The reviewed successor that retires the membership record type and its
/// row boundaries, with the backup binding path its destructive step needs.
async fn retiring_successor(
    archive: &Path,
    predecessor: &VerifiedPredecessorPackage,
    current: &ExpectedRegistryIdentity,
) -> ((PackageFixture, VerifiedPackage), Vec<String>) {
    let mut project = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(&fs::read(archive.join("source/registry.yaml")).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    project["recordTypes"]
        .as_object_mut()
        .unwrap()
        .remove("membership");
    let unrestricted = json!([
        {"recordType": "target", "rowBoundaries": "unrestricted"},
        {"recordType": "organization", "rowBoundaries": "unrestricted"}
    ]);
    let clerk = &mut project["accessProfiles"]["clerk"]["permissions"];
    clerk["actions"][0]["targets"] = unrestricted.clone();
    clerk["proposals"][0]["targets"] = unrestricted;
    project["package"]["sourceRevision"] = json!(SOURCE_REVISION);
    let bytes = serde_json::to_vec(&project).unwrap();
    let registry = compile_project(
        &parse_project_yaml(&bytes).unwrap(),
        &[],
        CompileProfile::Production,
    )
    .expect("the successor retires the membership source");
    let fingerprint = fresh_fingerprint(&registry).await;

    let baseline = predecessor.migration_baseline();
    let changes = compiled_registry_change_set_from_baseline(
        baseline,
        &registry,
        predecessor.package_digest(),
    )
    .changes;
    let of_class = |class| {
        changes
            .iter()
            .filter(|change| change.class == class)
            .cloned()
            .collect::<Vec<_>>()
    };
    let access = metadata_only_review_source(
        &of_class(CompiledRegistryChangeClass::AccessOrDisclosureChange),
        predecessor.package_digest(),
        predecessor.schema_fingerprint(),
        &fingerprint,
    );
    let membership_table = baseline.entities["membership"].physical_table.clone();
    let retire = reference_review_source(
        "retire-membership",
        CompiledRegistryChangeClass::DestructiveOrIrreversible,
        &of_class(CompiledRegistryChangeClass::DestructiveOrIrreversible),
        current,
        &fingerprint,
        vec![(
            "drop-membership",
            format!("DROP TABLE registry_data.{membership_table}"),
            ReviewedMigrationObject {
                schema: "registry_data".to_owned(),
                table: membership_table.clone(),
                entity_id: "membership".to_owned(),
                kind: ReviewedMigrationObjectKind::RecordType,
                member_id: None,
                physical_name: membership_table,
            },
        )],
        // The step drops the membership table, so both assertions read a
        // table the successor keeps.
        &baseline.entities["target"].physical_table,
    );

    let target = PackageFixture {
        root: TempRoot::create(),
    };
    prepare_package(PackageBuildRequest {
        from_package_digest: Some(predecessor.package_digest().to_owned()),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: fingerprint,
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes,
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: fs::read(archive.join("tests/journeys.yaml")).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::ReviewedSuccessorFromBaseline {
            prior_baseline: Box::new(baseline.clone()),
            prior_schema_fingerprint: predecessor.schema_fingerprint().to_owned(),
            migrations: vec![access, retire],
        },
    })
    .expect("the reviewed retirement binds the archived baseline")
    .publish_to_directory(target.root.path())
    .unwrap();
    let verified = load_package(target.root.path(), &target.context())
        .expect("the current reader verifies the reviewed retirement");
    (
        (target, verified),
        vec!["modules/core/migrations/retire-membership/backup.json".to_owned()],
    )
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

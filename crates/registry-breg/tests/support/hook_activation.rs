// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_breg::migration::{
    apply_verified_package, apply_verified_package_with_report, plan_verified_package,
    ActivationDeployment, ApplyOutcome, ApplyPrecondition, ApplyRoles, ApplyTimeouts,
    ApplyVerifiedPackageRequest, MigrationError,
};
use registry_breg::migration_plan::{
    rehearsed_plan_digest, MigrationRehearsalReceipt, ReviewedChangeCover,
    ReviewedMigrationDescriptor, ReviewedMigrationFile, ReviewedMigrationRecovery,
    ReviewedMigrationSource,
};
use registry_breg::package::{
    compiled_registry_change_set_from_baseline, load_package, load_predecessor_package,
    prepare_package_with_project_assets, CompiledRegistryChangeClass,
    CompiledRegistryMigrationBaseline, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageSourceFile, VerifiedPackage, VerifiedPredecessorPackage,
};
use registry_breg::postgres::{
    managed_schema_fingerprint, ExpectedManagedCatalog, RetainedHookDestinations,
};

fn project(local: bool) -> (Value, Vec<ModuleAssetSource>) {
    let handler = if local {
        PROPOSING_RHAI_HANDLER
    } else {
        r#"{"type":"url","destinationId":"case-operations"}"#
    };
    let mut project: Value = serde_json::from_str(&hook_project_json(
        &format!("[{}]", hook_json("case-created", true, handler)),
        "[]",
        r#""results":["followup"]"#,
        "",
    ))
    .unwrap();
    project["package"] = json!({"sourceRevision":"hook-activation-fixture"});
    let mut assets = vec![rhai_asset(
        "scripts/open-followup.rhai",
        ACTION_HANDLER_SCRIPT,
    )];
    if local {
        assets.push(rhai_asset("hooks/propose.rhai", PROPOSAL_HOOK_SCRIPT));
    }
    (project, assets)
}

async fn package(
    project: &Value,
    assets: &[ModuleAssetSource],
    prior: Option<(&CompiledRegistry, &ExpectedRegistryIdentity)>,
) -> VerifiedPackage {
    package_and_archive(project, assets, prior).await.0
}

/// A package, and the same package verified as the predecessor archive of the
/// next activation.
async fn package_and_archive(
    project: &Value,
    assets: &[ModuleAssetSource],
    prior: Option<(&CompiledRegistry, &ExpectedRegistryIdentity)>,
) -> (VerifiedPackage, VerifiedPredecessorPackage) {
    let bytes = serde_json::to_vec(project).unwrap();
    let compiled = compile_project_with_assets(
        &parse_project_json(&bytes).unwrap(),
        &[],
        assets,
        CompileProfile::Production,
    )
    .expect("activation fixture compiles for production");
    let database = TestDatabase::create(2).await;
    database.provision_policy_roles(&compiled).await;
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration.transaction().await.unwrap();
    install_compiled_schema(&transaction, &compiled, &database.runtime_role)
        .await
        .unwrap();
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(&compiled),
    )
    .await
    .unwrap();
    transaction.rollback().await.unwrap();
    drop(migration);
    task.abort();
    database.cleanup().await;
    let prepared = prepare_package_with_project_assets(
        PackageBuildRequest {
            from_package_digest: prior.map(|(_, identity)| identity.package_digest.clone()),
            compiler_source_revision: "hook-activation-fixture".to_owned(),
            schema_fingerprint: fingerprint.clone(),
            project: PackageSourceFile {
                path: "source/registry.yaml".to_owned(),
                bytes,
            },
            modules: vec![],
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".to_owned(),
                bytes: br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: empty-cases
    steps:
      - id: list-cases
        recordType: case
        accessProfile: operator
        claims: {principal: operator-principal, purpose: case-management, jurisdiction: zone-a}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#
                .to_vec(),
            },
            migration_plan: prior.map_or(
                PackageMigrationPlanInput::InitialCompiledDdl,
                |(registry, identity)| successor_plan(registry, identity, &compiled, &fingerprint),
            ),
        },
        assets
            .iter()
            .map(|asset| PackageSourceFile {
                path: asset.path.clone(),
                bytes: asset.bytes.clone(),
            })
            .collect(),
    )
    .expect("activation package prepares");
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let path = root.path().join("package");
    prepared.publish_to_directory(&path).unwrap();
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    (
        load_package(&path, &context).unwrap(),
        load_predecessor_package(&path, &context).unwrap(),
    )
}

/// The plan of a successor. A changed Action needs a reviewed migration,
/// which here runs no statement.
fn successor_plan(
    prior: &CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    compiled: &CompiledRegistry,
    fingerprint: &str,
) -> PackageMigrationPlanInput {
    let baseline =
        CompiledRegistryMigrationBaseline::from_compiled(&identity.package_digest, prior);
    let changes =
        compiled_registry_change_set_from_baseline(&baseline, compiled, &identity.package_digest);
    if changes.migration_plan.is_some() {
        return PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(prior.clone()),
        };
    }
    let canonical = |value: Value| {
        registry_platform_canonical_json::canonicalize_json(&value).expect("canonical JSON")
    };
    let base = "modules/core/migrations/action-contract";
    let descriptor = ReviewedMigrationDescriptor {
        id: "action-contract".to_owned(),
        change_class: CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers: changes
            .changes
            .iter()
            .filter(|change| change.class != CompiledRegistryChangeClass::CompatibleAdditive)
            .map(ReviewedChangeCover::from)
            .collect(),
        open_work: vec![],
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 2000,
        statement_timeout_ms: 10000,
        steps: vec![],
        pre_assertions: vec![],
        post_assertions: vec![],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
        history: None,
    };
    let receipt = MigrationRehearsalReceipt {
        prior_package_digest: identity.package_digest.clone(),
        prior_schema_fingerprint: identity.schema_fingerprint.clone(),
        plan_sha256: rehearsed_plan_digest(serde_json::to_value(&descriptor).unwrap()).unwrap(),
        sql_sha256: vec![],
        assertion_sha256: vec![],
        fixture_inventory: vec![],
        postgres_major: 17,
        row_assertions: vec![],
        final_schema_fingerprint: fingerprint.to_owned(),
    };
    PackageMigrationPlanInput::ReviewedSuccessorFromBaseline {
        prior_baseline: Box::new(baseline),
        prior_schema_fingerprint: identity.schema_fingerprint.clone(),
        migrations: vec![ReviewedMigrationSource {
            module_id: "core".to_owned(),
            files: vec![ReviewedMigrationFile {
                path: descriptor.rehearsal_receipt_path.clone(),
                bytes: canonical(serde_json::to_value(&receipt).unwrap()),
            }],
            descriptor: ReviewedMigrationFile {
                path: format!("{base}/descriptor.json"),
                bytes: canonical(serde_json::to_value(&descriptor).unwrap()),
            },
        }],
    }
}

fn request<'a>(
    database: &'a TestDatabase,
    package: &'a VerifiedPackage,
    precondition: ApplyPrecondition<'a>,
    plan: bool,
) -> ApplyVerifiedPackageRequest<'a> {
    let deployment =
        ActivationDeployment::new("local", "hook-proposal-instance", "hook-proposal-database");
    let roles = ApplyRoles::new(&database.migration_role, &database.runtime_role);
    let timeouts = ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60)).unwrap();
    if plan {
        ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            package,
            deployment,
            precondition,
            roles,
            timeouts,
        )
    } else {
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            package,
            deployment,
            precondition,
            roles,
            timeouts,
            database.activation_audit(),
        )
    }
}

async fn activated_setup(
    package: &VerifiedPackage,
    receiver: &HttpsReceiver,
    local: bool,
) -> Setup {
    let database = TestDatabase::create(8).await;
    database.provision_policy_roles(package.registry()).await;
    let identity = apply_verified_package(request(
        &database,
        package,
        ApplyPrecondition::InitialActivation,
        false,
    ))
    .await
    .expect("initial hook package activates");
    let compiled = package.registry().clone();
    let fixture = DestinationFixture::new(receiver);
    let destinations = Arc::new(if local {
        fixture.activate_without_destinations(&compiled)
    } else {
        fixture.activate(&compiled)
    });
    let pool = database.runtime_config.build_pool().unwrap();
    let audit =
        database.audit(AuditProfile::production_from_secret_bytes(vec![0x5a; 32].into()).unwrap());
    let lock_key = RegistryLockKey::derive("hook-proposal-registry")
        .unwrap()
        .for_posture(package.posture());
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "hook-proposal-instance",
        audit.clone(),
        Some(destinations.clone()),
    );
    let service = HookDeliveryService::new(
        pool.clone(),
        destinations,
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "hook-proposal-instance",
        lock_key,
        Duration::from_secs(2),
        audit,
    );
    Setup {
        database,
        compiled,
        pool,
        identity,
        coordinator,
        service,
        fixture,
    }
}

async fn successor(
    setup: &Setup,
    project: &mut Value,
    assets: &[ModuleAssetSource],
) -> VerifiedPackage {
    project["recordTypes"]["case"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"note","type":"string","maximumLength":64,"classification":"internal"
        }));
    package(project, assets, Some((&setup.compiled, &setup.identity))).await
}

/// The same assets with other bytes in the hook's program, which an
/// unfinished delivery of the captured program cannot be carried into.
fn changed_program(assets: &[ModuleAssetSource]) -> Vec<ModuleAssetSource> {
    let mut changed = assets.to_vec();
    let program = changed
        .iter_mut()
        .find(|asset| asset.path == "hooks/propose.rhai")
        .expect("the fixture has a local hook program");
    program.bytes.extend_from_slice(b"\n// changed\n");
    changed
}

async fn assert_ready(setup: &Setup) {
    let row = setup.database.admin.query_one("SELECT active_package_digest, active_activation_id::text, maintenance_status, maintenance_target_package_digest FROM registry_internal.registry_state WHERE singleton", &[]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), setup.identity.package_digest);
    assert_eq!(row.get::<_, String>(1), setup.identity.activation_id);
    assert_eq!(row.get::<_, String>(2), "ready");
    assert_eq!(row.get::<_, Option<String>>(3), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_local_hooks_refuse_plan_and_apply_before_maintenance() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(true);
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "local-before-go-live").await;
    drop(client);
    let delivery_id = single_delivery(&event);
    let target = successor(&setup, &mut project, &changed_program(&assets)).await;
    let inventory = setup
        .fixture
        .activate_without_destinations(target.registry())
        .compatibility_inventory();
    let before = setup.database.activation_audit_entries().len();
    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    let planned = plan_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            true,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap_err();
    assert_ready(&setup).await;
    assert_eq!(
        setup.database.activation_audit_entries().len(),
        before,
        "plan writes no audit"
    );
    let applied = apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap_err();
    assert_ready(&setup).await;
    assert_eq!(planned, applied, "plan and apply report the same refusal");
    let audit_outcome =
        setup.database.activation_audit_entries().last().unwrap()["record"]["outcome"].clone();
    assert!(
        format!("{planned:?}").contains("RetainedLocalHooks"),
        "named pre-maintenance refusal: {planned:?}; audit outcome: {audit_outcome}"
    );
    assert!(
        format!("{planned:?}").contains(delivery_id),
        "the refusal identifies the compiled delivery"
    );
    let entries = setup.database.activation_audit_entries();
    assert_eq!(entries.last().unwrap()["record"]["outcome"], "refused");
    let drained = setup
        .service
        .drain_local(10, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(drained.delivered, 1);
    assert_eq!(drained.remaining.retained_deliveries, 0);
    assert_eq!(drained.activation_id, setup.identity.activation_id);
    assert_eq!(record_count(&setup, "followup").await, 1);
    plan_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            true,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap();
    apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap();
    setup.teardown().await;
    receiver.stop().await;
}

/// Unfinished work of a program the successor holds unchanged stops no
/// activation: it runs under the successor, once, and `hook drain` still
/// settles it before a later activation that changes the program.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_local_hook_spans_an_activation_that_keeps_its_program() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(true);
    let (initial, archive) = package_and_archive(&project, &assets, None).await;
    let mut setup = activated_setup(&initial, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let worked = create_case(&setup, &mut client, "carried-to-the-worker").await;
    create_case(&setup, &mut client, "carried-to-the-drain").await;
    drop(client);
    let delivery_id = single_delivery(&worked);
    let target = successor(&setup, &mut project, &assets).await;
    let inventory = setup
        .fixture
        .activate_without_destinations(target.registry())
        .compatibility_inventory();
    for plan in [true, false] {
        let requested = request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            plan,
        )
        .with_event_destination_compatibility_inventory(&inventory)
        .with_verified_predecessor(&archive);
        if plan {
            plan_verified_package(requested).await.unwrap();
        } else {
            let active = apply_verified_package(requested)
                .await
                .expect("the pending local work stops no activation");
            let predecessor = setup.service.clone();
            setup.compiled = target.registry().clone();
            setup.service = setup.service_for_identity(active.clone());
            setup.identity = active;
            assert_eq!(
                predecessor.deliver_once().await,
                Err(HookDeliveryError::Unavailable),
                "the superseded process claims nothing"
            );
        }
    }
    setup.service.verify_retained_bindings().await.unwrap();
    assert_eq!(
        setup.service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered)
    );
    let row = delivery_row(&setup, worked.event_id, delivery_id).await;
    assert_eq!(row.state, "delivered");
    assert_eq!(row.attempt, 1);
    assert_eq!(row.disposition.as_deref(), Some("applied"));
    assert_eq!(record_count(&setup, "followup").await, 1);

    // The other delivery is still bound to the program, so a successor that
    // changes it is refused until a drain settles the carried work.
    let changed = package(
        &project,
        &changed_program(&assets),
        Some((&setup.compiled, &setup.identity)),
    )
    .await;
    let inventory = setup
        .fixture
        .activate_without_destinations(changed.registry())
        .compatibility_inventory();
    let plan = || {
        plan_verified_package(
            request(
                &setup.database,
                &changed,
                ApplyPrecondition::Successor {
                    current: &setup.identity,
                },
                true,
            )
            .with_event_destination_compatibility_inventory(&inventory),
        )
    };
    assert!(matches!(
        plan().await,
        Err(registry_breg::migration::MigrationError::RetainedLocalHooks(retained))
            if retained.retained_deliveries == 1
    ));
    let drained = setup
        .service
        .drain_local(10, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(drained.delivered, 1);
    assert_eq!(drained.remaining.retained_deliveries, 0);
    assert_eq!(record_count(&setup, "followup").await, 2);
    plan().await.unwrap();
    setup.teardown().await;
    receiver.stop().await;
}

/// Installing the row policies of the active package again is an activation
/// of the same package, so a pending delivery stays exactly as it is and runs
/// once afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_policy_repair_leaves_a_pending_delivery_as_it_is() {
    let receiver = HttpsReceiver::start().await;
    let (project, assets) = project(true);
    let active = package(&project, &assets, None).await;
    let mut setup = activated_setup(&active, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "pending-across-a-repair").await;
    drop(client);
    let stored = || async {
        setup
            .database
            .admin
            .query_one(
                "SELECT pg_catalog.concat_ws(E'\\n',
                    (SELECT pg_catalog.jsonb_agg(to_jsonb(o)) FROM registry_internal.registry_outbox o),
                    (SELECT pg_catalog.jsonb_agg(to_jsonb(d)) FROM registry_internal.registry_webhook_deliveries d),
                    (SELECT pg_catalog.jsonb_agg(to_jsonb(s)) FROM registry_internal.registry_webhook_delivery_state s))",
                &[],
            )
            .await
            .unwrap()
            .get::<_, String>(0)
    };
    let before = stored().await;
    let policy = setup.database.outdate_a_row_policy(active.registry()).await;
    let inventory = setup
        .fixture
        .activate_without_destinations(active.registry())
        .compatibility_inventory();
    let ApplyOutcome::Activated(repaired) = apply_verified_package_with_report(
        request(
            &setup.database,
            &active,
            ApplyPrecondition::RoleChange {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .expect("the active package installs its row policies again") else {
        panic!("installing a policy is an activation");
    };
    assert_eq!(repaired.repaired_row_policies, [policy]);
    assert_eq!(stored().await, before, "no delivery was touched");

    setup.service = setup.service_for_identity(repaired.identity.clone());
    setup.identity = repaired.identity;
    setup.service.verify_retained_bindings().await.unwrap();
    assert_eq!(
        setup.service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered)
    );
    let row = delivery_row(&setup, event.event_id, single_delivery(&event)).await;
    assert_eq!((row.state.as_str(), row.attempt), ("delivered", 1));
    assert_eq!(record_count(&setup, "followup").await, 1);
    setup.teardown().await;
    receiver.stop().await;
}

/// A carried delivery answers under the principal of the package that runs it,
/// so a successor that lets it change more than the package that captured it
/// gets no unfinished work: it settles under the old authority first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_local_hook_is_never_carried_into_wider_authority() {
    let receiver = HttpsReceiver::start().await;
    let (project, assets) = project(true);
    let (initial, archive) = package_and_archive(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    create_case(&setup, &mut client, "captured-under-the-old-authority").await;
    drop(client);

    // The same program, hook and principal, which may now use one Action more.
    let mut another_action = project.clone();
    another_action["actions"]["open-second"] = project["actions"]["open-followup"].clone();
    let mut grant = project["accessProfiles"]["case-hook"]["permissions"]["actions"][0].clone();
    grant["action"] = json!("open-second");
    another_action["accessProfiles"]["case-hook"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(grant);
    // The same principal and permission, over an Action that writes more.
    let mut wider_action = project.clone();
    let field =
        json!({"id":"reason","type":"string","maximumLength":64,"classification":"internal"});
    wider_action["recordTypes"]["followup"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(field);
    wider_action["actions"]["open-followup"]["plan"]["writes"][0]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!("reason"));
    // The hook answers as another principal.
    let mut another_principal = project.clone();
    another_principal["accessProfiles"]["wide-hook"] =
        project["accessProfiles"]["case-hook"].clone();
    another_principal["recordTypes"]["case"]["hooks"][0]["principal"] = json!("wide-hook");
    // No hook answers as the first profile now, so HTTP callers can reach it.
    another_principal["accessProfiles"]["case-hook"]["requiredScopes"] = json!(["records:write"]);

    for (change, project, carried) in [
        ("another Action", another_action, false),
        ("an Action that writes more", wider_action, false),
        ("another principal", another_principal, false),
        ("the same authority", project, true),
    ] {
        let mut project = project;
        let target = successor(&setup, &mut project, &assets).await;
        let inventory = setup
            .fixture
            .activate_without_destinations(target.registry())
            .compatibility_inventory();
        setup
            .database
            .provision_policy_roles(target.registry())
            .await;
        let planned = plan_verified_package(
            request(
                &setup.database,
                &target,
                ApplyPrecondition::Successor {
                    current: &setup.identity,
                },
                true,
            )
            .with_event_destination_compatibility_inventory(&inventory)
            .with_verified_predecessor(&archive),
        )
        .await;
        match planned {
            Ok(_) => assert!(carried, "{change} is not carried"),
            Err(registry_breg::migration::MigrationError::RetainedLocalHooks(retained)) => {
                assert!(!carried, "{change} is carried");
                assert_eq!(retained.retained_deliveries, 1, "{change}");
            }
            Err(error) => panic!("{change}: {error:?}"),
        }
        assert_ready(&setup).await;
    }
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayable_retired_local_delivery_blocks_activation_before_maintenance() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(true);
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "retired-local").await;
    drop(client);
    // Model an upgraded database whose old handler can only be settled
    // on the previous release. No new package may supersede the binding.
    setup
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_deliveries
         SET handler_kind = 'wasm', operator_replay = true WHERE event_id = $1",
            &[&event.event_id],
        )
        .await
        .unwrap();
    setup
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
         SET state = 'dead-lettered', attempt = 5, next_attempt_at = NULL,
             dead_lettered_at = transaction_timestamp(), dead_letter_reason = 'handler-execution'
         WHERE event_id = $1",
            &[&event.event_id],
        )
        .await
        .unwrap();
    let target = successor(&setup, &mut project, &assets).await;
    let inventory = setup
        .fixture
        .activate_without_destinations(target.registry())
        .compatibility_inventory();
    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    let refusal = apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap_err();
    let registry_breg::migration::MigrationError::RetainedLocalHooks(retained) = refusal else {
        panic!("expected a local delivery interlock, got {refusal:?}")
    };
    assert_eq!(retained.retained_deliveries, 1);
    assert_eq!(
        retained.compiled_delivery_ids,
        vec![single_delivery(&event)]
    );
    assert_ready(&setup).await;
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_activation_hook_answer_is_terminal_and_names_both_activations() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(false);
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, false).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "old-answer").await;
    drop(client);
    let delivery_id = single_delivery(&event);
    let target = successor(&setup, &mut project, &assets).await;
    let inventory = setup
        .fixture
        .activate(target.registry())
        .compatibility_inventory();
    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    plan_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            true,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap();
    let active = apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap();
    let active_id = active.activation_id.clone();
    let mut setup = setup;
    setup.compiled = target.registry().clone();
    let service = setup.service_for_identity(active);
    receiver
        .enqueue(ResponsePlan::Answer {
            body: HOOK_PROPOSAL_MESSAGE.to_vec(),
        })
        .await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    let row = delivery_row(&setup, event.event_id, delivery_id).await;
    assert_eq!(
        row.code.as_deref(),
        Some("hook.proposal.package-unavailable")
    );
    assert_eq!(record_count(&setup, "followup").await, 0);
    let summary = row.summary.unwrap();
    let listed = service.list(10).await.unwrap();
    let listed = listed
        .iter()
        .find(|row| row.event_id == event.event_id)
        .unwrap();
    assert!(listed.binding_active && listed.payload_available);
    assert_eq!(listed.generation, 1);
    let configured_replay: bool = setup
        .database
        .admin
        .query_one(
            "SELECT operator_replay FROM registry_internal.registry_webhook_deliveries
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&event.event_id, &delivery_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(configured_replay);
    assert!(!listed.replay_eligible);
    assert!(listed.discard_eligible);
    assert_eq!(
        listed.proposal_code.as_deref(),
        Some("hook.proposal.package-unavailable")
    );
    assert_eq!(listed.proposal_summary.as_deref(), Some(summary.as_str()));
    let replay = service.replay(event.event_id, delivery_id, 1).await;
    assert!(summary.contains(&setup.identity.activation_id) && summary.contains(&active_id) && replay == Err(HookDeliveryError::Unavailable), "old-activation refusal must name both activations and forbid replay; summary: {summary}; replay: {replay:?}");
    // Model a terminal row retained across the spelling change.
    let updated = setup
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
         SET proposal_code = $1 WHERE event_id = $2 AND compiled_delivery_id = $3",
            &[
                &"hook.proposal.package_unavailable",
                &event.event_id,
                &delivery_id,
            ],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1);
    let retained = service.list(10).await.unwrap();
    let retained = retained
        .iter()
        .find(|row| row.event_id == event.event_id)
        .unwrap();
    assert!(!retained.replay_eligible);
    assert_eq!(
        retained.proposal_code.as_deref(),
        Some("hook.proposal.package-unavailable")
    );
    assert_eq!(retained.proposal_summary.as_deref(), Some(summary.as_str()));
    assert_eq!(
        service.replay(event.event_id, delivery_id, 1).await,
        Err(HookDeliveryError::Unavailable)
    );
    assert_eq!(record_count(&setup, "followup").await, 0);
    assert_eq!(service.discard(event.event_id, delivery_id, 1).await, Ok(2));
    drop(service);
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_predecessor_answer_is_terminal_after_activation() {
    predecessor_answer_across_activation(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_predecessor_answer_recovers_committed_receipt_after_activation() {
    predecessor_answer_across_activation(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_predecessor_answer_keeps_unreadable_activation_uncertain() {
    predecessor_answer_across_activation(false, true).await;
}

async fn predecessor_answer_across_activation(committed: bool, unreadable_state: bool) {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(false);
    let initial = package(&project, &assets, None).await;
    let mut setup = activated_setup(&initial, &receiver, false).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "in-flight-answer").await;
    drop(client);
    let delivery_id = single_delivery(&event);
    if committed {
        let payload = outbox_payload(&setup, &event).await;
        receiver
            .enqueue(ResponsePlan::Answer {
                body: HOOK_PROPOSAL_MESSAGE.to_vec(),
            })
            .await;
        assert_eq!(
            setup.service.deliver_once().await,
            Ok(HookWorkOutcome::Delivered)
        );
        assert_eq!(record_count(&setup, "followup").await, 1);
        rewind_to_crashed_lease(&setup, &event, delivery_id, &payload).await;
        assert_eq!(
            setup.service.deliver_once().await,
            Ok(HookWorkOutcome::Idle)
        );
        wait_until_delivery_is_due(&setup, &event, delivery_id).await;
    }
    // Exercise the final allowed attempt so a known late answer settles
    // with its specific result. The unreadable-state control stays uncertain
    // until lease recovery, then exercises a separate explicit replay.
    setup
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state AS state
            SET attempt = delivery.deployed_maximum_attempts - 1
           FROM registry_internal.registry_webhook_deliveries AS delivery
          WHERE state.event_id = $1 AND state.compiled_delivery_id = $2
            AND delivery.event_id = state.event_id
            AND delivery.compiled_delivery_id = state.compiled_delivery_id
            AND state.state = 'pending'",
            &[&event.event_id, &delivery_id],
        )
        .await
        .unwrap();
    let target = successor(&setup, &mut project, &assets).await;
    let inventory = setup
        .fixture
        .activate(target.registry())
        .compatibility_inventory();
    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    plan_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            true,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap();
    let (request_seen_tx, request_seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    receiver
        .enqueue(ResponsePlan::GatedAnswer {
            body: HOOK_PROPOSAL_MESSAGE.to_vec(),
            request_seen: request_seen_tx,
            release: release_rx,
        })
        .await;
    let predecessor = setup.service.clone();
    let worker = tokio::spawn(async move { predecessor.deliver_once().await });
    tokio::time::timeout(Duration::from_secs(30), request_seen_rx)
        .await
        .expect("the predecessor sends before activation")
        .expect("the receiver holds the answer");
    let active = apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .expect("successor activates while the predecessor awaits its answer");
    let active_id = active.activation_id.clone();
    if unreadable_state {
        make_registry_state_unreadable(&setup).await;
    }
    release_tx.send(()).unwrap();
    let outcome = worker.await.unwrap();
    let row = delivery_row(&setup, event.event_id, delivery_id).await;
    assert_eq!(record_count(&setup, "case").await, 1);
    assert_eq!(record_count(&setup, "followup").await, i64::from(committed));
    if unreadable_state {
        assert_eq!(outcome, Err(HookDeliveryError::Unavailable));
        assert_eq!(row.state, "leased");
        assert_eq!(row.disposition, None);
        assert_eq!(row.code, None);
        setup
            .database
            .admin
            .batch_execute(&format!(
                "GRANT SELECT ON registry_internal.registry_state TO \"{}\"",
                setup.database.runtime_role.as_str(),
            ))
            .await
            .unwrap();
        setup.compiled = target.registry().clone();
        let active_service = setup.service_for_identity(active);
        expire_lease(&setup, &event, delivery_id).await;
        assert_eq!(
            active_service.deliver_once().await,
            Ok(HookWorkOutcome::Idle)
        );
        let recovered = delivery_row(&setup, event.event_id, delivery_id).await;
        assert_eq!(recovered.state, "dead-lettered");
        assert_eq!(recovered.disposition, None);
        assert_eq!(recovered.code, None);
        let listed = active_service.list(10).await.unwrap();
        let listed = listed
            .iter()
            .find(|row| row.event_id == event.event_id)
            .unwrap();
        assert_eq!(
            listed.dead_letter_reason.map(|reason| reason.as_str()),
            Some("worker-interrupted")
        );
        assert!(listed.payload_available);
        assert!(listed.replay_eligible);
        assert_eq!(listed.proposal_code, None);
        assert_eq!(record_count(&setup, "followup").await, 0);

        let (replay_seen_tx, replay_seen_rx) = oneshot::channel();
        let (replay_release_tx, replay_release_rx) = oneshot::channel();
        receiver
            .enqueue(ResponsePlan::GatedAnswer {
                body: HOOK_PROPOSAL_MESSAGE.to_vec(),
                request_seen: replay_seen_tx,
                release: replay_release_rx,
            })
            .await;
        assert_eq!(
            active_service.replay(event.event_id, delivery_id, 1).await,
            Ok(2)
        );
        let replay_service = active_service.clone();
        let replay_worker = tokio::spawn(async move { replay_service.deliver_once().await });
        tokio::time::timeout(Duration::from_secs(30), replay_seen_rx)
            .await
            .expect("explicit replay sends a second HTTP request")
            .expect("the receiver observes the replay before answering");
        assert_eq!(record_count(&setup, "followup").await, 0);
        replay_release_tx.send(()).unwrap();
        assert_eq!(
            replay_worker.await.unwrap(),
            Ok(HookWorkOutcome::DeadLettered)
        );
        let replayed = delivery_row(&setup, event.event_id, delivery_id).await;
        assert_eq!(
            replayed.code.as_deref(),
            Some("hook.proposal.package-unavailable")
        );
        let summary = replayed.summary.unwrap();
        assert!(summary.contains(&setup.identity.activation_id));
        assert!(summary.contains(&active_id));
        assert_eq!(record_count(&setup, "followup").await, 0);
        let listed = active_service.list(10).await.unwrap();
        let listed = listed
            .iter()
            .find(|row| row.event_id == event.event_id)
            .unwrap();
        assert_eq!(listed.generation, 2);
        assert!(!listed.replay_eligible);
        assert_eq!(
            active_service.replay(event.event_id, delivery_id, 2).await,
            Err(HookDeliveryError::Unavailable)
        );
        drop(active_service);
        setup.teardown().await;
        receiver.stop().await;
        return;
    }
    assert_eq!(
        outcome,
        Ok(if committed {
            HookWorkOutcome::Delivered
        } else {
            HookWorkOutcome::DeadLettered
        }),
        "the same predecessor worker must settle its late answer; state: {}; code: {:?}",
        row.state,
        row.code,
    );
    setup.compiled = target.registry().clone();
    let active_service = setup.service_for_identity(active);
    if committed {
        assert_eq!(row.state, "delivered");
        assert_eq!(row.disposition.as_deref(), Some("applied"));
        assert_eq!(row.resulting_revision, Some(1));
        assert_eq!(row.code, None);
    } else {
        assert_eq!(row.state, "dead-lettered");
        assert_eq!(
            row.code.as_deref(),
            Some("hook.proposal.package-unavailable")
        );
        let summary = row.summary.unwrap();
        assert!(summary.contains(&setup.identity.activation_id));
        assert!(summary.contains(&active_id));
        let listed = active_service.list(10).await.unwrap();
        let listed = listed
            .iter()
            .find(|row| row.event_id == event.event_id)
            .unwrap();
        assert!(!listed.replay_eligible);
        assert!(listed.discard_eligible);
        assert_eq!(
            active_service.replay(event.event_id, delivery_id, 1).await,
            Err(HookDeliveryError::Unavailable)
        );
    }
    assert_eq!(
        setup.service.deliver_once().await,
        Err(HookDeliveryError::Unavailable),
        "the predecessor cannot claim any further work after activation"
    );
    drop(active_service);
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn classified_proposal_refusal_finishes_after_activation() {
    classified_proposal_across_activation(CompletionKind::Refused, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn classified_proposal_dead_letter_finishes_after_activation() {
    classified_proposal_across_activation(CompletionKind::DeadLettered, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn classified_proposal_application_finishes_after_activation_once() {
    classified_proposal_across_activation(CompletionKind::Applied, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn classified_proposal_completion_preserves_registry_and_lease_fences() {
    for fault in [
        CompletionFault::LeaseToken,
        CompletionFault::Generation,
        CompletionFault::Database,
        CompletionFault::Package,
        CompletionFault::Maintenance,
        CompletionFault::Posture,
        CompletionFault::UnreadableState,
    ] {
        classified_proposal_across_activation(CompletionKind::Refused, Some(fault)).await;
    }
}

#[derive(Clone, Copy)]
enum CompletionKind {
    Applied,
    Refused,
    DeadLettered,
}

#[derive(Clone, Copy, Debug)]
enum CompletionFault {
    LeaseToken,
    Generation,
    Database,
    Package,
    Maintenance,
    Posture,
    UnreadableState,
}

async fn make_registry_state_unreadable(setup: &Setup) {
    setup
        .database
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON registry_internal.registry_state FROM \"{}\"",
            setup.database.runtime_role.as_str(),
        ))
        .await
        .unwrap();
}

async fn classified_proposal_across_activation(
    kind: CompletionKind,
    fault: Option<CompletionFault>,
) {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(false);
    if matches!(kind, CompletionKind::DeadLettered) {
        assert!(project["recordTypes"]["case"]["hooks"][0]
            .as_object_mut()
            .unwrap()
            .remove("principal")
            .is_some());
        project["accessProfiles"]["case-hook"]["requiredScopes"] = json!(["records:write"]);
    }
    let initial = package(&project, &assets, None).await;
    let mut setup = activated_setup(&initial, &receiver, false).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "classified-before-activation").await;
    drop(client);
    let delivery_id = single_delivery(&event);
    let target = successor(&setup, &mut project, &assets).await;
    let inventory = setup
        .fixture
        .activate(target.registry())
        .compatibility_inventory();
    let (classified, resume) = setup.service.pause_proposal_completion_for_test().await;
    let body = if matches!(kind, CompletionKind::Refused) {
        HOOK_PROPOSAL_STR
            .replace("\"id\":\"followup\"", "\"id\":\"nonexistent-slot\"")
            .into_bytes()
    } else {
        HOOK_PROPOSAL_MESSAGE.to_vec()
    };
    receiver.enqueue(ResponsePlan::Answer { body }).await;
    let service = setup.service.clone();
    let worker = tokio::spawn(async move { service.deliver_once().await });
    tokio::time::timeout(Duration::from_secs(30), classified)
        .await
        .expect("classification completes before activation")
        .expect("the test barrier observes a settled proposal");
    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    let active = apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .expect("activation completes after classification has released its locks");
    assert_ne!(active.activation_id, setup.identity.activation_id);
    match fault {
        Some(CompletionFault::LeaseToken | CompletionFault::Generation) => {
            let assignment = if matches!(fault, Some(CompletionFault::LeaseToken)) {
                "lease_token = gen_random_uuid()"
            } else {
                "generation = generation + 1"
            };
            assert_eq!(setup.database.admin.execute(
                &format!("UPDATE registry_internal.registry_webhook_delivery_state
                    SET {assignment} WHERE event_id = $1 AND compiled_delivery_id = $2 AND state = 'leased'"),
                &[&event.event_id, &delivery_id],
            ).await.unwrap(), 1);
        }
        Some(CompletionFault::Database) => {
            setup
                .database
                .admin
                .batch_execute(
                    "UPDATE registry_internal.registry_state
                SET database_id = 'other-database-canary' WHERE singleton",
                )
                .await
                .unwrap();
        }
        Some(CompletionFault::Package) => {
            setup
                .database
                .admin
                .batch_execute(
                    "UPDATE registry_internal.registry_state
                SET package_id = 'other-package-canary' WHERE singleton",
                )
                .await
                .unwrap();
        }
        Some(CompletionFault::Maintenance) => {
            setup.database.admin.batch_execute("UPDATE registry_internal.registry_state
                SET maintenance_status = 'failed', maintenance_target_package_digest = active_package_digest
                WHERE singleton").await.unwrap();
        }
        Some(CompletionFault::Posture) => {
            setup.database.admin.execute(
                "UPDATE registry_internal.registry_state SET posture = 'production' WHERE singleton",
                &[],
            ).await.unwrap();
        }
        Some(CompletionFault::UnreadableState) => make_registry_state_unreadable(&setup).await,
        None => {}
    }
    resume.send(()).unwrap();
    let result = worker.await.unwrap();
    let row = delivery_row(&setup, event.event_id, delivery_id).await;
    assert_eq!(record_count(&setup, "case").await, 1);
    assert_eq!(
        record_count(&setup, "followup").await,
        i64::from(matches!(kind, CompletionKind::Applied))
    );
    if let Some(fault) = fault {
        assert_eq!(result, Err(HookDeliveryError::Unavailable), "{fault:?}");
        assert_eq!(row.state, "leased", "{fault:?}");
        assert_eq!(row.disposition, None, "{fault:?}");
        assert_eq!(row.code, None, "{fault:?}");
    } else {
        let (expected_outcome, state, disposition, code) = match kind {
            CompletionKind::Applied => (HookWorkOutcome::Delivered, "delivered", "applied", None),
            CompletionKind::Refused => (
                HookWorkOutcome::Delivered,
                "delivered",
                "refused",
                Some("hook.proposal.outcome-refused"),
            ),
            CompletionKind::DeadLettered => (
                HookWorkOutcome::DeadLettered,
                "dead-lettered",
                "dead-lettered",
                Some("hook.proposal.no-principal"),
            ),
        };
        assert_eq!(
            result,
            Ok(expected_outcome),
            "the classified proposal must finish across activation; state: {}; code: {:?}",
            row.state,
            row.code
        );
        assert_eq!(row.state, state);
        assert_eq!(row.disposition.as_deref(), Some(disposition));
        assert_eq!(row.code.as_deref(), code);
        if matches!(kind, CompletionKind::Applied) {
            assert_eq!(row.resulting_revision, Some(1));
        }
        setup.compiled = target.registry().clone();
        let active_service = setup.service_for_identity(active);
        if matches!(kind, CompletionKind::DeadLettered) {
            let listed = active_service.list(10).await.unwrap();
            let listed = listed
                .iter()
                .find(|row| row.event_id == event.event_id)
                .unwrap();
            // This deployment-defect dead letter keeps its ordinary replay policy.
            assert!(listed.replay_eligible);
        } else {
            assert_eq!(
                active_service.replay(event.event_id, delivery_id, 1).await,
                Err(HookDeliveryError::Unavailable),
                "a delivered decision cannot be replayed"
            );
        }
    }
    assert_eq!(
        setup.service.deliver_once().await,
        Err(HookDeliveryError::Unavailable)
    );
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_drain_limits_attempts_and_leaves_url_work_and_live_leases_untouched() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(true);
    project["recordTypes"]["case"]["hooks"]
        .as_array_mut()
        .unwrap()
        .push(
            serde_json::from_str(&hook_json(
                "remote-created",
                true,
                r#"{"type":"url","destinationId":"case-operations"}"#,
            ))
            .unwrap(),
        );
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, false).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let first = create_case(&setup, &mut client, "drain-first").await;
    let second = create_case(&setup, &mut client, "drain-second").await;
    create_case(&setup, &mut client, "drain-leased").await;
    drop(client);
    let leased = setup.database.admin.query_one("SELECT delivery.event_id FROM registry_internal.registry_webhook_deliveries AS delivery
        JOIN registry_internal.registry_outbox AS outbox USING (event_id)
        WHERE delivery.handler_kind = 'rhai' ORDER BY outbox.outbox_id DESC LIMIT 1", &[]).await.unwrap().get::<_, Uuid>(0);
    let changed = setup.database.admin.execute("UPDATE registry_internal.registry_webhook_delivery_state AS state
        SET state = 'leased', attempt = 1, next_attempt_at = NULL,
            attempt_started_at = transaction_timestamp(), lease_expires_at = transaction_timestamp() + interval '60 seconds', lease_token = gen_random_uuid()
        FROM registry_internal.registry_webhook_deliveries AS delivery
        WHERE state.event_id = delivery.event_id AND state.compiled_delivery_id = delivery.compiled_delivery_id
          AND state.event_id = $1 AND delivery.handler_kind = 'rhai'", &[&leased]).await.unwrap();
    assert_eq!(changed, 1, "the newest local hook has a live lease");
    let report = setup
        .service
        .drain_local(1, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(report.completed_attempts, 1);
    assert_eq!(report.delivered, 1);
    assert_eq!(
        report.stop_reason,
        registry_breg::hooks::HookDrainStopReason::AttemptBudget
    );
    assert_eq!(report.remaining.retained_deliveries, 2);
    assert_eq!(record_count(&setup, "followup").await, 1);
    let report = setup
        .service
        .drain_local(10, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(
        report.stop_reason,
        registry_breg::hooks::HookDrainStopReason::Idle
    );
    assert_eq!(report.remaining.retained_deliveries, 1);
    let rows = setup.database.admin.query("SELECT state.state, state.attempt FROM registry_internal.registry_webhook_delivery_state AS state
        JOIN registry_internal.registry_webhook_deliveries AS delivery USING (event_id, compiled_delivery_id)
        WHERE delivery.handler_kind = 'url'", &[]).await.unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        assert_eq!(row.get::<_, String>(0), "pending");
        assert_eq!(row.get::<_, i16>(1), 0);
    }
    for event in [first, second] {
        let rows = setup.service.list(20).await.unwrap();
        assert!(rows.iter().any(|row| row.event_id == event.event_id
            && row.state == registry_breg::hooks::HookDeliveryStatusKind::Pending));
    }
    assert_ready(&setup).await;
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_local_hooks_stay_retained_until_explicit_discard() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, mut assets) = project(true);
    assets[1].bytes = br#"fn handle(ctx) { throw "canary failure"; }"#.to_vec();
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "failing-local").await;
    drop(client);
    let delivery_id = single_delivery(&event);
    for attempt in 1..=5 {
        setup.database.admin.execute("UPDATE registry_internal.registry_webhook_delivery_state SET next_attempt_at = transaction_timestamp() - interval '1 second' WHERE event_id = $1 AND state = 'pending'", &[&event.event_id]).await.unwrap();
        let report = setup
            .service
            .drain_local(1, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(report.completed_attempts, 1);
        assert_eq!(report.remaining.retained_deliveries, 1);
        if attempt < 5 {
            assert_eq!(report.retry_scheduled, 1);
            setup
                .database
                .admin
                .execute(
                    "UPDATE registry_internal.registry_webhook_delivery_state SET next_attempt_at = transaction_timestamp() + interval '1 hour' WHERE event_id = $1 AND state = 'pending'",
                    &[&event.event_id],
                )
                .await
                .unwrap();
            let idle = setup
                .service
                .drain_local(1, Duration::from_secs(10))
                .await
                .unwrap();
            assert_eq!(
                idle.completed_attempts, 0,
                "future retry is not made due by drain"
            );
        } else {
            assert_eq!(report.dead_lettered, 1);
        }
    }
    let row = delivery_row(&setup, event.event_id, delivery_id).await;
    assert_eq!(row.state, "dead-lettered");
    assert_eq!(row.attempt, 5);
    let idle = setup
        .service
        .drain_local(10, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(
        idle.completed_attempts, 0,
        "drain does not replay dead letters"
    );
    let target = successor(&setup, &mut project, &changed_program(&assets)).await;
    let inventory = setup
        .fixture
        .activate_without_destinations(target.registry())
        .compatibility_inventory();
    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    let planned = plan_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            true,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap_err();
    let applied = apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap_err();
    assert_eq!(planned, applied);
    let registry_breg::migration::MigrationError::RetainedLocalHooks(retained) = applied else {
        panic!("named local refusal")
    };
    assert_eq!(retained.retained_deliveries, 1);
    assert_eq!(retained.compiled_delivery_ids, vec![delivery_id]);
    assert_ready(&setup).await;
    assert_eq!(
        setup.database.activation_audit_entries().last().unwrap()["record"]["outcome"],
        "refused"
    );
    assert!(
        setup.service.list(10).await.unwrap()[0].replay_eligible,
        "ordinary execution failure still permits explicit replay"
    );
    setup
        .service
        .discard(event.event_id, delivery_id, 1)
        .await
        .unwrap();
    apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap();
    assert_eq!(record_count(&setup, "followup").await, 0);
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_drain_stops_at_the_time_budget_and_preserves_an_unfinished_lease() {
    let receiver = HttpsReceiver::start().await;
    let (project, assets) = project(true);
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "deadline-first").await;
    create_case(&setup, &mut client, "deadline-second").await;
    drop(client);
    let (mut blocker, task) = setup.database.connect_migration().await;
    let transaction = blocker.transaction().await.unwrap();
    let table = &setup.compiled.entities()["followup"].physical_table;
    transaction
        .batch_execute(&format!(
            "LOCK TABLE registry_data.{table} IN ACCESS EXCLUSIVE MODE"
        ))
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let report = setup
        .service
        .drain_local(100, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        report.stop_reason,
        registry_breg::hooks::HookDrainStopReason::TimeBudget
    );
    assert_eq!(report.completed_attempts, 0);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(report.remaining.retained_deliveries, 2);
    let row = delivery_row(&setup, event.event_id, single_delivery(&event)).await;
    assert_eq!(row.state, "leased");
    assert_eq!(row.attempt, 1);
    transaction.rollback().await.unwrap();
    drop(blocker);
    task.abort();
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_local_hook_diagnostics_are_bounded_and_deduplicate_compiled_ids() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(true);
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    for index in 0..101 {
        create_case(&setup, &mut client, &format!("retained-{index}")).await;
    }
    drop(client);
    let target = successor(&setup, &mut project, &changed_program(&assets)).await;
    let inventory = setup
        .fixture
        .activate_without_destinations(target.registry())
        .compatibility_inventory();
    let error = plan_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            true,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .unwrap_err();
    let registry_breg::migration::MigrationError::RetainedLocalHooks(retained) = error else {
        panic!("named local refusal")
    };
    assert_eq!(retained.retained_deliveries, 100);
    assert!(retained.truncated);
    assert_eq!(retained.compiled_delivery_ids.len(), 1);
    assert_ready(&setup).await;
    setup.teardown().await;
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_hook_refusal_audit_failures_preserve_ready_state() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(true);
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, true).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    create_case(&setup, &mut client, "refusal-audit").await;
    drop(client);
    let target = successor(&setup, &mut project, &changed_program(&assets)).await;
    let inventory = setup
        .fixture
        .activate_without_destinations(target.registry())
        .compatibility_inventory();
    let before = setup.database.activation_audit_entries().len();
    let apply = || {
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory)
    };

    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    setup.database.activation_audit_capture().fail_after(0);
    let refused = apply_verified_package(apply()).await.unwrap_err();
    assert_eq!(
        refused,
        registry_breg::migration::MigrationError::ActivationAuditUnavailable
    );
    assert_ready(&setup).await;
    assert_eq!(setup.database.activation_audit_entries().len(), before);

    setup.database.activation_audit_capture().restore();
    setup.database.activation_audit_capture().fail_after(1);
    let refused = apply_verified_package(apply()).await.unwrap_err();
    assert_ready(&setup).await;
    let entries = setup.database.activation_audit_entries();
    assert_eq!(entries.len(), before + 1, "only the request was accepted");
    let accepted = &entries[before];
    assert_eq!(
        accepted["schema"],
        registry_breg::migration::ACTIVATION_AUDIT_SCHEMA
    );
    assert_eq!(accepted["phase"], "request");
    assert_eq!(accepted["record"]["phase"], "attempt");
    assert_eq!(accepted["record"]["outcome"], "started");
    assert_eq!(
        accepted["record"]["priorActivationId"],
        setup.identity.activation_id
    );
    assert_eq!(accepted["record"]["packageDigest"], target.package_digest());
    assert_eq!(
        refused,
        registry_breg::migration::MigrationError::ActivationRefusalAuditIncomplete
    );
    setup.teardown().await;
    receiver.stop().await;
}

/// An apply over a database at the target reports a response entry the audit
/// destination refused, and changes nothing. The same apply answers again once
/// the destination accepts entries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unchanged_apply_reports_a_refused_response_entry() {
    let receiver = HttpsReceiver::start().await;
    let (project, assets) = project(true);
    let active = package(&project, &assets, None).await;
    let setup = activated_setup(&active, &receiver, true).await;
    let inventory = setup
        .fixture
        .activate_without_destinations(active.registry())
        .compatibility_inventory();
    let apply = || {
        apply_verified_package_with_report(
            request(
                &setup.database,
                &active,
                ApplyPrecondition::RoleChange {
                    current: &setup.identity,
                },
                false,
            )
            .with_event_destination_compatibility_inventory(&inventory),
        )
    };
    let before = setup.database.activation_audit_entries().len();
    setup.database.activation_audit_capture().fail_after(1);
    assert_eq!(
        apply().await.unwrap_err(),
        MigrationError::UnchangedAuditIncomplete
    );
    assert_ready(&setup).await;
    let entries = setup.database.activation_audit_entries();
    assert_eq!(entries.len(), before + 1, "only the request was accepted");
    assert_eq!(entries[before]["record"]["outcome"], "started");
    assert_eq!(
        entries[before]["record"]["activeActivationId"],
        setup.identity.activation_id
    );

    setup.database.activation_audit_capture().restore();
    assert!(matches!(
        apply().await,
        Ok(ApplyOutcome::Unchanged(unchanged)) if unchanged.identity == setup.identity
    ));
    setup.teardown().await;
    receiver.stop().await;
}

/// The refusal of an activation that would strand one event of the fixture's
/// destination.
fn one_event_holds_the_destination() -> MigrationError {
    MigrationError::RetainedHookBindings(RetainedHookDestinations {
        retained_deliveries: 1,
        logical_destination_ids: vec![DESTINATION_ID.to_owned()],
    })
}

/// The only hook of a destination moves away, so the runtime file can no longer
/// name that destination. Activation waits for the events saved for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moving_the_last_hook_of_a_destination_waits_for_its_events() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(false);
    let initial = package(&project, &assets, None).await;
    let setup = activated_setup(&initial, &receiver, false).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    create_case(&setup, &mut client, "saved-before-the-move").await;
    drop(client);
    project["recordTypes"]["case"]["hooks"][0]["handler"]["destinationId"] =
        json!("moved-operations");
    let target = successor(&setup, &mut project, &assets).await;
    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    let inventory = setup
        .fixture
        .activate_destination(target.registry(), "moved-operations")
        .compatibility_inventory();
    let apply = || {
        apply_verified_package(
            request(
                &setup.database,
                &target,
                ApplyPrecondition::Successor {
                    current: &setup.identity,
                },
                false,
            )
            .with_event_destination_compatibility_inventory(&inventory),
        )
    };
    assert_eq!(
        apply().await.unwrap_err(),
        one_event_holds_the_destination()
    );

    assert_eq!(
        setup.service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered)
    );
    apply()
        .await
        .expect("the same package activates once the event is delivered");
    setup.teardown().await;
    receiver.stop().await;
}

/// One edit of the runtime file names the new package and changes the attempt
/// budget while an event waits. The event is still sent to the receiver it was
/// saved for, with the budget it was saved with, also after a replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_event_outlives_a_new_attempt_budget_but_no_other_change() {
    let receiver = HttpsReceiver::start().await;
    let (mut project, assets) = project(false);
    let initial = package(&project, &assets, None).await;
    let mut setup = activated_setup(&initial, &receiver, false).await;
    let mut client = setup.pool.get_for_test().await.unwrap();
    let event = create_case(&setup, &mut client, "saved-under-the-old-budget").await;
    drop(client);
    let delivery_id = single_delivery(&event).to_owned();
    let target = successor(&setup, &mut project, &assets).await;
    setup
        .database
        .provision_policy_roles(target.registry())
        .await;
    for (copy, original) in [("other-key", KEY_REF_CANARY), ("other-ca", CA_REF_CANARY)] {
        let secrets = &setup.fixture.secret_root;
        write_secret(
            &secrets.join(copy),
            &fs::read(secrets.join(original)).unwrap(),
        );
    }

    let stated = setup.fixture.destination_text(DESTINATION_ID);
    let port = format!("localhost:{}/", receiver.address.port());
    let key = format!("secret:file/{KEY_REF_CANARY}");
    let ca = format!("secret:file/{CA_REF_CANARY}");
    let path = format!("path: {DELIVERY_PATH}");
    let budget = "attemptTimeoutMilliseconds: 5000\n        maximumAttempts: 2\n";
    for (from, to, accepted) in [
        (port.as_str(), "localhost:1/", false),
        (path.as_str(), "path: /other", false),
        ("ipv4-only", "dual-stack-strict", false),
        ("Cidrs: []", "Cidrs: [10.42.0.0/24]", false),
        (key.as_str(), "secret:file/other-key", false),
        (ca.as_str(), "secret:file/other-ca", false),
        ("Ceiling: restricted", "Ceiling: internal", false),
        ("        maximumAttempts: 2\n", "", true),
        ("Milliseconds: 5000", "Milliseconds: 1500", true),
        (budget, "attemptTimeoutMilliseconds: 1500\n", true),
    ] {
        let text = stated.replacen(from, to, 1);
        assert_ne!(text, stated, "{from}");
        let start = setup
            .service_with_destinations(
                setup.identity.clone(),
                setup.fixture.activate_text(&setup.compiled, &text),
            )
            .verify_retained_bindings()
            .await;
        let inventory = setup
            .fixture
            .activate_text(target.registry(), &text)
            .compatibility_inventory();
        let planned = plan_verified_package(
            request(
                &setup.database,
                &target,
                ApplyPrecondition::Successor {
                    current: &setup.identity,
                },
                true,
            )
            .with_event_destination_compatibility_inventory(&inventory),
        )
        .await;
        if accepted {
            assert_eq!(start.unwrap(), [], "{to}");
            planned.unwrap_or_else(|error| panic!("{to}: {error:?}"));
        } else {
            // The deployment starts, holds the event and names its destination.
            let [held] = &start.unwrap()[..] else {
                panic!("{to}: one held destination")
            };
            assert_eq!(held.logical_destination_id.as_deref(), Some(DESTINATION_ID));
            assert_eq!((held.unfinished, held.dead_lettered), (1, 0), "{to}");
            assert_eq!(
                planned.err(),
                Some(one_event_holds_the_destination()),
                "{to}"
            );
        }
        assert_ready(&setup).await;
    }

    let text = stated.replacen(budget, "attemptTimeoutMilliseconds: 1500\n", 1);
    let inventory = setup
        .fixture
        .activate_text(target.registry(), &text)
        .compatibility_inventory();
    let active = apply_verified_package(
        request(
            &setup.database,
            &target,
            ApplyPrecondition::Successor {
                current: &setup.identity,
            },
            false,
        )
        .with_event_destination_compatibility_inventory(&inventory),
    )
    .await
    .expect("a new attempt budget does not strand the waiting event");
    setup.compiled = target.registry().clone();
    let service = setup
        .service_with_destinations(active, setup.fixture.activate_text(&setup.compiled, &text));
    let listed = |state: HookDeliveryStatusKind| {
        let (service, delivery_id) = (&service, &delivery_id);
        async move {
            let [listed] = &service.list(10).await.unwrap()[..] else {
                panic!("one retained delivery")
            };
            assert_eq!(&listed.compiled_delivery_id, delivery_id);
            assert_eq!(listed.state, state);
            assert!(listed.binding_active);
            assert_eq!(listed.blocked_reason, None);
            listed.clone()
        }
    };
    listed(HookDeliveryStatusKind::Pending).await;

    // Both generations stop at the two attempts the event was saved with.
    for generation in [1_i64, 2] {
        for outcome in [
            HookWorkOutcome::RetryScheduled,
            HookWorkOutcome::DeadLettered,
        ] {
            wait_until_delivery_is_due(&setup, &event, &delivery_id).await;
            receiver.enqueue(ResponsePlan::NonSuccess).await;
            assert_eq!(service.deliver_once().await, Ok(outcome));
        }
        let letter = listed(HookDeliveryStatusKind::DeadLettered).await;
        assert_eq!(letter.attempt, 2);
        assert!(letter.replay_eligible);
        assert_eq!(
            service
                .replay(event.event_id, &delivery_id, generation)
                .await,
            Ok(generation + 1)
        );
    }
    receiver
        .enqueue(ResponsePlan::Answer { body: Vec::new() })
        .await;
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Delivered));
    drop(service);
    setup.teardown().await;
    receiver.stop().await;
}

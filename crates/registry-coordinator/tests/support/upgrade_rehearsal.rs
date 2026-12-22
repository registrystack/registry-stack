// SPDX-License-Identifier: Apache-2.0
//! A namespace that lost its activation history or its migration ledger still
//! holds work. Coordinator refuses it and never treats it as a new installation.
use super::{
    await_service_exit, deployment, local_cli, local_cli_args, spawn_service, TwoFlowFixture,
    DELAYED,
};
use chrono::Utc;
use serde_json::{json, Value};

/// Every table in the namespace with its rows. A table that is recreated or
/// filled in again appears here.
async fn contents(f: &TwoFlowFixture) -> Value {
    f.admin
        .query_one(
            "SELECT jsonb_object_agg(tablename, query_to_xml(
                 format('SELECT * FROM %I.%I t ORDER BY t::text', schemaname, tablename),
                 true, false, '')::text)
             FROM pg_tables WHERE schemaname=$1",
            &[&f.namespace],
        )
        .await
        .unwrap()
        .get(0)
}

async fn ledger(f: &TwoFlowFixture) -> Vec<i64> {
    let sql = format!(
        "SELECT version FROM {}.coordinator_migrations ORDER BY version",
        f.namespace
    );
    let rows = f.admin.query(&sql, &[]).await.unwrap();
    rows.iter().map(|row| row.get(0)).collect()
}

/// Install once, admit a waiting run and apply again. Then `damage` the
/// namespace and check that nothing reads it as new or repairs it.
async fn assert_refused_and_unchanged(damage: &str) {
    use super::GOVERNED;
    let f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let (path, runtime, flows) = f.runtime("runtime.yaml", json!([pin]));
    local_cli_args(&path, &["apply", "--initial-only"], true);
    let installed = ledger(&f).await;
    assert!(!installed.is_empty());

    let store = deployment::open(&runtime, false).await.unwrap();
    let flow = &flows.get(DELAYED).unwrap().definition;
    let send_after = Utc::now() + chrono::Duration::minutes(20);
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001",
        "sendAfter":send_after.to_rfc3339()});
    let binding = runtime.binding_digest_for(&flow.workflow).unwrap();
    store
        .admit(flow, input, "producer", "first", &binding)
        .await
        .unwrap();
    drop(store);

    // The intact namespace accepts each command. Applying again adds one
    // activation and leaves the ledger alone.
    local_cli(&path, "plan", true);
    local_cli(&path, "apply", true);
    local_cli(&path, "deployment-status", true);
    assert_eq!(f.activations().await, 2);
    assert_eq!(ledger(&f).await, installed);

    f.admin
        .batch_execute(&format!("SET search_path TO {}; {damage}", f.namespace))
        .await
        .unwrap();
    let before = contents(&f).await;
    // The replacement is valid in its own right. A damaged workflow key
    // must not let it silently retire the workflow that owns the waiting run.
    let other = f.pin(&TwoFlowFixture::governed_project(), "governed");
    let (replacement, _, other_flows) = f.runtime("replacement.yaml", json!([other]));
    assert!(other_flows.get(GOVERNED).is_some());
    for (config, command) in [
        (&replacement, &["plan"][..]),
        (&replacement, &["apply"]),
        (&path, &["plan"]),
        (&path, &["deployment-status"]),
        (&path, &["apply", "--initial-only"]),
        (&path, &["apply"]),
    ] {
        let refused = local_cli_args(config, command, false);
        assert_eq!(
            refused["diagnostics"][0]["code"], "coordinator.deployment.refused",
            "{command:?}: {refused}"
        );
        let action = refused["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap();
        assert!(
            action.to_ascii_lowercase().contains("restore"),
            "{command:?}: {action}"
        );
        assert_eq!(contents(&f).await, before, "{command:?}");
    }
    for recovery_only in [false, true] {
        let mut child = spawn_service(&path, recovery_only);
        assert!(!await_service_exit(&mut child).await.success());
        let mut stderr = String::new();
        std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
        assert!(
            stderr.to_ascii_lowercase().contains("restore"),
            "recovery_only={recovery_only}"
        );
        assert_eq!(contents(&f).await, before, "recovery_only={recovery_only}");
    }
    f.stop().await;
}

#[tokio::test]
async fn a_missing_activation_history_is_not_a_new_installation() {
    for damage in [
        "DROP TABLE coordinator_activations",
        "DELETE FROM coordinator_activations",
    ] {
        assert_refused_and_unchanged(damage).await;
    }
}

#[tokio::test]
async fn losing_the_last_reapply_cannot_reactivate_the_first() {
    assert_refused_and_unchanged("DELETE FROM coordinator_activations WHERE apply_order=2").await;
}

#[tokio::test]
async fn an_activation_needs_its_predecessor_and_the_correct_plan_kind() {
    for damage in [
        "DELETE FROM coordinator_activations WHERE apply_order=1",
        "UPDATE coordinator_activations SET predecessor_package_digest=NULL WHERE apply_order=2",
        "UPDATE coordinator_activations SET plan_kind='initial' WHERE apply_order=2",
        "UPDATE coordinator_activations SET apply_order=3 WHERE apply_order=2",
    ] {
        assert_refused_and_unchanged(damage).await;
    }
}

#[tokio::test]
async fn the_package_digest_cannot_move_to_a_different_workflow_key() {
    assert_refused_and_unchanged(
        "UPDATE control SET active_flows=jsonb_build_object('governed-action-follow-up', active_flows->'delayed-follow-up')",
    )
    .await;
}

#[tokio::test]
async fn a_missing_replacement_needs_restore_but_an_unapplied_package_does_not() {
    let f = TwoFlowFixture::start().await;
    let a = f.pin(&f.delayed_project, "delayed");
    let b = f.pin(&TwoFlowFixture::governed_project(), "governed");
    let (first, _, _) = f.runtime("first.yaml", json!([a]));
    let (both, _, _) = f.runtime("both.yaml", json!([a, b]));
    local_cli(&first, "apply", true);
    let advice = || {
        local_cli(&both, "deployment-status", false)["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
    };
    assert!(advice().contains("plan/apply"));
    local_cli(&both, "apply", true);
    f.admin
        .execute(
            &format!(
                "DELETE FROM {}.coordinator_activations WHERE apply_order=2",
                f.namespace
            ),
            &[],
        )
        .await
        .unwrap();
    let action = advice();
    assert!(
        action.contains("restore") && !action.contains("plan/apply"),
        "{action}"
    );
    f.stop().await;
}

#[tokio::test]
async fn an_unchanged_reapply_between_the_ledger_and_control_reads_is_safe() {
    let f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let (path, runtime, flows) = f.runtime("one.yaml", json!([pin]));
    local_cli(&path, "apply", true);
    let ns = &f.namespace;
    // Save both records from real applies. Replay the second commit below
    // with a lock between reads, without installing a trigger on the ledger.
    f.admin
        .batch_execute(&format!(
            "SET search_path TO {ns};
         CREATE TEMP TABLE first_control AS TABLE control"
        ))
        .await
        .unwrap();
    local_cli(&path, "apply", true);
    f.admin
        .batch_execute(
            "CREATE TEMP TABLE next_control AS TABLE control;
         CREATE TEMP TABLE second AS SELECT * FROM coordinator_activations WHERE apply_order=2;
         DELETE FROM coordinator_activations WHERE apply_order=2;
         UPDATE control SET activation_digest=(SELECT activation_digest FROM first_control)",
        )
        .await
        .unwrap();
    let reader = deployment::open(&runtime, false).await.unwrap();
    let planner = deployment::open_ctl(&runtime, false).await.unwrap();
    assert_eq!(
        deployment::check(&reader, &runtime, flows.digest())
            .await
            .unwrap()
            .apply_order,
        1
    );

    f.admin
        .batch_execute(
            "BEGIN;
         LOCK TABLE control IN ACCESS EXCLUSIVE MODE;
         INSERT INTO coordinator_activations TABLE second;
         UPDATE control SET activation_digest=(SELECT activation_digest FROM next_control)",
        )
        .await
        .unwrap();
    let commit = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: i64 = f
                    .admin
                    .query_one(
                        "SELECT count(*) FROM pg_locks WHERE relation='control'::regclass
                     AND mode='AccessShareLock' AND NOT granted
                     AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both readers have reached the control row");
        f.admin.batch_execute("COMMIT").await.unwrap();
    };
    let (check, plan, ()) = tokio::join!(
        deployment::check(&reader, &runtime, flows.digest()),
        deployment::plan(&planner, &runtime, &flows, &[]),
        commit,
    );
    assert_eq!(check.unwrap().apply_order, 1);
    assert_eq!(plan.unwrap()["active"]["applyOrder"], 1);
    assert_eq!(
        deployment::check(&reader, &runtime, flows.digest())
            .await
            .unwrap()
            .apply_order,
        2
    );
    drop((reader, planner));
    f.stop().await;
}

#[tokio::test]
async fn a_missing_migration_ledger_is_not_a_new_installation() {
    for damage in [
        "DROP TABLE coordinator_migrations",
        "DELETE FROM coordinator_migrations",
    ] {
        assert_refused_and_unchanged(damage).await;
    }
}

#[tokio::test]
async fn a_namespace_without_history_and_ledger_is_not_a_new_installation() {
    assert_refused_and_unchanged("DROP TABLE coordinator_activations, coordinator_migrations")
        .await;
}

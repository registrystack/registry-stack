// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "postgres-test")]
#[allow(dead_code)]
#[path = "support/office_answer/mod.rs"]
mod office_answer;
mod support;
use support::failed_fixture;

use registry_coordinator::{
    adapters::HttpAdapters,
    protocol::{AdapterSet, CallOutcome, CallRequest, Operation},
};
use support::{config, issuer, messaging::Messaging, submission};

/// This also tests PostgreSQL's backup tooling, so it is run explicitly with a
/// client matching the disposable server, using scripts/test-restore.sh.
#[tokio::test]
#[ignore = "requires matching pg_dump and psql; run products/coordinator/scripts/test-restore.sh"]
async fn restoring_an_older_backup_cannot_repeat_a_real_accepted_message() {
    use registry_coordinator::{
        definition::Definition,
        store::{Actor, Store},
        worker::Worker,
    };
    use std::sync::Arc;

    let url =
        std::env::var("COORDINATOR_TEST_DATABASE_URL").expect("disposable Coordinator database");
    let dump_tool = std::env::var("COORDINATOR_PG_DUMP").unwrap_or_else(|_| "pg_dump".into());
    let psql_tool = std::env::var("COORDINATOR_PSQL").unwrap_or_else(|_| "psql".into());
    let issuer = issuer().await;
    let messaging = Messaging::start(&issuer).await;
    let root = failed_fixture::FixtureDirectory::new(
        tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap(),
    );
    let config = config(
        root.path(),
        &issuer,
        "http://127.0.0.1:1",
        &messaging.base_url,
    );
    std::fs::write(
        root.path().join("workflow.yaml"),
        r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project:
  id: restore-proof
  version: v1
operations:
  send-message:
    uses: messaging.submit-message/v1
    connection: notices
workflow:
  input: {operationInput: send-message}
  deadlineSeconds: 3600
  start: send
  steps:
    send:
      type: call
      operation: send-message
      input: {type: input}
      next: done
    done: {type: finish, outcome: accepted}
  outcomes: {accepted: {type: 'null'}}
"#,
    )
    .unwrap();
    std::fs::write(
        root.path().join("functions.rhai"),
        "fn request(input) { input }",
    )
    .unwrap();
    let definition = Definition::load(root.path()).unwrap();
    let adapters = Arc::new(HttpAdapters::new(&config).unwrap());
    let binding = adapters.binding_digest_for(&definition.workflow);
    let store = Arc::new(Store::connect(&url, &config.namespace).await.unwrap());
    store.migrate().await.unwrap();
    let owner = Actor {
        issuer: "https://institution.example.invalid".into(),
        subject: "producer".into(),
        client_id: "producer-client".into(),
        operator: false,
    };
    let operator = Actor {
        operator: true,
        ..owner.clone()
    };
    let run = store
        .admit_owned(
            &definition,
            submission(),
            &owner,
            "original-start",
            &binding,
        )
        .await
        .unwrap();
    let backup = root.path().join("before-send.sql");
    let dump = support::postgres_tool::command(&dump_tool, &url)
        .args([
            "--no-password",
            "--no-owner",
            "--no-acl",
            "--schema",
            &config.namespace,
            "--file",
        ])
        .arg(&backup)
        .output()
        .expect("start matching pg_dump");
    assert!(dump.status.success(), "isolated namespace backup failed");
    let worker = Worker::new(store.clone(), adapters.clone());
    for _ in 0..3 {
        worker.tick().await.unwrap();
    }
    assert_eq!(
        store.status_owned(run, &owner).await.unwrap().state,
        "finished"
    );
    assert_eq!(messaging.count().await, 1);

    // This is the externally enforced fence in this test: the only old worker
    // is stopped and discarded before the Coordinator namespace is replaced.
    drop(worker);
    drop(store);
    let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", config.namespace))
        .await
        .unwrap();
    let restore = support::postgres_tool::command(&psql_tool, &url)
        .args([
            "--no-password",
            "--no-psqlrc",
            "--set",
            "ON_ERROR_STOP=1",
            "--file",
        ])
        .arg(&backup)
        .output()
        .expect("start matching psql");
    assert!(
        restore.status.success(),
        "isolated namespace restore failed"
    );
    let restore_reason = |code: registry_coordinator::reason::CoordinatorReasonCode,
                          reference: &str| {
        registry_coordinator::reason::CoordinatorReason {
            reason_code: code,
            operator_reference: Some(
                registry_coordinator::reason::OperatorReference::parse(reference).unwrap(),
            ),
        }
    };
    let restored = Arc::new(Store::connect(&url, &config.namespace).await.unwrap());
    restored
        .set_restore_hold(
            &operator,
            &restore_reason(
                registry_coordinator::reason::CoordinatorReasonCode::DatabaseRestore,
                "older-backup-old-worker-fenced",
            ),
        )
        .await
        .unwrap();
    let worker = Worker::new(restored.clone(), adapters.clone());
    assert!(!worker.tick().await.unwrap());
    assert_eq!(messaging.count().await, 1);
    let status = restored.status_owned(run, &owner).await.unwrap();
    assert!(status.restore_review_required);
    assert!(restored
        .reconcile_owned(
            run,
            &binding,
            &operator,
            &restore_reason(
                registry_coordinator::reason::CoordinatorReasonCode::ResponseLost,
                "missing-frozen-command",
            ),
            adapters.as_ref()
        )
        .await
        .is_err());
    assert_eq!(
        restored
            .release_restore_hold(
                &operator,
                &restore_reason(
                    registry_coordinator::reason::CoordinatorReasonCode::DatabaseRestore,
                    "fence-without-history",
                ),
            )
            .await
            .unwrap_err()
            .code,
        "restore-unresolved"
    );
    assert!(restored
        .admit_owned(&definition, submission(), &owner, "unknown-start", &binding)
        .await
        .is_err());
    assert!(restored.doctor().await.unwrap().admissions_hold);
    assert_eq!(
        messaging.count().await,
        1,
        "older backup cannot turn missing command history into a second effect"
    );
    drop(worker);
    drop(restored);
    admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", config.namespace))
        .await
        .unwrap();
    messaging.stop().await;
    issuer.stop().await;
}

#[tokio::test]
async fn maintained_client_replays_one_real_messaging_postgres_submission() {
    std::env::var("COORDINATOR_TEST_DATABASE_URL")
        .expect("disposable coordinator database is required");
    let issuer = issuer().await;
    let messaging = Messaging::start(&issuer).await;
    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let invalid = client
        .post(format!("{}/v1/messages", messaging.base_url))
        .bearer_auth("invalid-signature-canary")
        .header("idempotency-key", "refused")
        .json(&submission())
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), reqwest::StatusCode::UNAUTHORIZED);
    let expires = chrono::Utc::now().timestamp() + 300;
    let signed = issuer.issue_access_token(
        "case-system",
        "coordinator-sender",
        "urn:example:messaging",
        "messaging:send",
        expires,
    );
    let (input, signature) = signed.rsplit_once('.').unwrap();
    let altered = format!(
        "{input}.{}{}",
        if signature.starts_with('A') { "B" } else { "A" },
        &signature[1..]
    );
    for (token, expected) in [
        (altered, reqwest::StatusCode::UNAUTHORIZED),
        (
            issuer.issue_access_token(
                "case-system",
                "coordinator-sender",
                "urn:example:applications",
                "messaging:send",
                expires,
            ),
            reqwest::StatusCode::UNAUTHORIZED,
        ),
        (
            issuer.issue_access_token(
                "application-reader",
                "coordinator-reader",
                "urn:example:messaging",
                "messaging:send",
                expires,
            ),
            reqwest::StatusCode::FORBIDDEN,
        ),
        (
            issuer.issue_access_token(
                "case-system",
                "coordinator-sender",
                "urn:example:messaging",
                "other:scope",
                expires,
            ),
            reqwest::StatusCode::FORBIDDEN,
        ),
    ] {
        let refused = client
            .post(format!("{}/v1/messages", messaging.base_url))
            .bearer_auth(token)
            .header("idempotency-key", "refused")
            .json(&submission())
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), expected);
    }
    assert_eq!(
        messaging.count().await,
        0,
        "signature, audience, client and scope refusals create no message"
    );
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let config = config(
        root.path(),
        &issuer,
        "http://127.0.0.1:1",
        &messaging.base_url,
    );
    let request = CallRequest {
        connection: "notices".into(),
        operation: Operation::SubmitMessage,
        operation_contract: None,
        input: submission(),
        idempotency_key: Some("real-messaging-same-command".into()),
    };
    let first = HttpAdapters::new(&config).unwrap().call(&request).await;
    let CallOutcome::Success(receipt) = first else {
        panic!("real Messaging must accept authorized synthetic submission");
    };
    let replay = HttpAdapters::new(&config).unwrap().call(&request).await;
    assert!(matches!(replay, CallOutcome::Success(value) if value["id"] == receipt["id"]));
    assert_eq!(messaging.count().await, 1);
    messaging.stop().await;
    issuer.stop().await;
}

/// Live three-product proof (`Coordinator` + `Casework` + `Messaging`) for a
/// conditional office reminder on an authored `ask-for-decision` workflow.
///
/// Proves:
/// 1. Settling the decision before the reminder is due sends 0 office notices.
/// 2. An open decision across OS `SIGKILL` restarts sends strictly 1 accepted
///    office notice to real Messaging with `data: {}` and zero case data,
///    preserving the original `deadlineAt`, wait `timeoutAt`, and open Casework
///    task without cancelling or altering the decision.
/// 3. A second restart + poll after the reminder is accepted sends 0 duplicate
///    notices, and subsequent staffed approval still completes cleanly.
///
/// Run with `COORDINATOR_OFFICE_DECISION_CANDIDATE_DIR=<checked-project>` (or
/// unset to promote from `products/coordinator/starters/officer-decision` with
/// the central office reminder configured) plus distinct disposable databases
/// (`COORDINATOR_TEST_DATABASE_URL`, `COORDINATOR_CASEWORK_TEST_DATABASE_URL`,
/// `COORDINATOR_MESSAGING_TEST_DATABASE_URL`) and built `casework`,
/// `caseworkctl`, `messaging`, and `messagingctl` binaries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework + Messaging binaries and three distinct disposable databases"]
async fn authored_decision_reminder_sends_one_accepted_office_notice_through_restart_and_zero_when_settled_before_due(
) {
    use std::time::{Duration, Instant};

    use office_answer::{
        casework::NativeCasework,
        coordinator::NativeCoordinator,
        decision::{
            AuthoredDecisionProject, FeeService, DECISION_CASEWORK_PROFILE, PERMITS_ISSUER,
        },
        messaging::NativeMessaging,
        require_distinct_databases,
        services::CaseworkProxy,
        LocalDistrictIssuer, PRIVATE_CANARY,
    };
    use registry_casework_client::{
        DecisionKind, ReviewRequestLifecycle, SupervisoryReviewTaskState,
    };
    use serde_json::json;

    let _ = require_distinct_databases();
    let project = AuthoredDecisionProject::load_or_promote_reminder();
    let expected = project.expected_outcomes();
    let reminder_after_seconds = expected
        .reminder_after_seconds
        .expect("reminder-enabled decision project must declare a non-interrupting reminder timer");
    assert_eq!(
        reminder_after_seconds,
        7 * 86_400,
        "expected 7-day reminder timer on decision wait"
    );

    let issuer = LocalDistrictIssuer::start_for_issuer(PERMITS_ISSUER).await;
    let casework = NativeCasework::start_with_profile(&issuer, DECISION_CASEWORK_PROFILE).await;
    let proxy = CaseworkProxy::start(casework.origin.clone()).await;
    let messaging = NativeMessaging::start(&issuer).await;
    let fee = FeeService::start().await;
    let spec = project.coordinator_spec_with_messaging(
        &fee.origin,
        &proxy.origin,
        Some(&messaging.origin),
        &issuer,
    );
    let mut coordinator = NativeCoordinator::start(&issuer, spec).await;
    println!(
        "OFFICE_DECISION_REMINDER_RUNTIME source={} workflow={} decidingOffice={} packageDigest={} reminderAfterSeconds={}",
        project.source_label,
        coordinator.workflow_id,
        expected.deciding_office,
        coordinator.package_digest,
        reminder_after_seconds
    );

    let chosen_queue = expected.deciding_office.clone();
    let digest = |ch: char| format!("sha256:{}", std::iter::repeat_n(ch, 64).collect::<String>());
    let event_data = |version: &str, content_digest: &str, activity: &str, location: &str| {
        json!({
            "version": version,
            "contentDigest": content_digest,
            "activity": activity,
            "location": location,
            "privateNote": PRIVATE_CANARY,
        })
    };

    // Run 1: Settled BEFORE reminder is due -> 0 accepted notices in Messaging.
    fee.set_fee_state("app-rem-early-1", "paid");
    let run_early = coordinator
        .admit_signed_event_with_data(
            "evt-rem-early-1",
            "app-rem-early-1",
            1,
            event_data("1", &digest('1'), "lantern-fair", "west-dock"),
        )
        .await;
    let task_early = casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-rem-early-1", Duration::from_secs(20))
        .await;
    coordinator
        .wait_for_active_wait(
            run_early,
            &expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let claimed_early = casework
        .claim(
            &chosen_queue,
            task_early.task_id,
            task_early.revision,
            "claim-rem-early-1",
        )
        .await;
    casework
        .decide(
            &chosen_queue,
            claimed_early.task_id,
            claimed_early.revision,
            "approve-rem-early-1",
            DecisionKind::Approve {
                outcome: "grant".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("early approval succeeds");
    coordinator
        .advance_wait_not_before(run_early, &expected.decision_wait_step)
        .await;
    let finished_early = coordinator
        .wait_for_state(run_early, "finished", Duration::from_secs(30))
        .await;
    assert_eq!(
        finished_early["outcome"].as_str(),
        Some(expected.paid.outcome.as_str())
    );
    let inspect_early = coordinator.inspect(run_early).await;
    assert!(
        inspect_early["reminders"].is_null() || inspect_early["reminders"] == json!([]),
        "run settled before reminder due time must record zero reminders, got {}",
        inspect_early["reminders"]
    );
    assert_eq!(fee.attempt_count(), 1);
    assert_eq!(
        messaging.accepted_message_count().await,
        0,
        "settling before reminder is due must accept zero messages in real Messaging"
    );
    assert!(
        messaging.recorded_submissions().is_empty(),
        "settling before reminder is due must send zero HTTP requests to Messaging"
    );

    // Run 2: Still pending past 7-day reminder across OS SIGKILL restarts ->
    // strictly 1 accepted office notice with data: {} and zero case data,
    // original deadline + wait timeout + open Casework task preserved intact.
    fee.set_fee_state("app-rem-due-1", "paid");
    let run_due = coordinator
        .admit_signed_event_with_data(
            "evt-rem-due-1",
            "app-rem-due-1",
            1,
            event_data("1", &digest('2'), "harbour-concert", "south-pier"),
        )
        .await;
    let task_due = casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-rem-due-1", Duration::from_secs(20))
        .await;
    let (before_restart, before_inspect) = coordinator
        .wait_for_active_wait(
            run_due,
            &expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let original_deadline = before_restart["deadlineAt"]
        .as_str()
        .expect("run carries deadlineAt")
        .to_owned();
    let original_wait_timeout = before_inspect["waits"][0]["timeoutAt"]
        .as_str()
        .expect("wait carries timeoutAt")
        .to_owned();

    // Restart 1 BEFORE reminder is due: original clocks stay intact, 0 notices.
    coordinator.stop_process();
    tokio::time::sleep(Duration::from_secs(2)).await;
    coordinator.restart_process().await;

    let after_restart_1 = coordinator.status(run_due).await;
    let after_inspect_1 = coordinator.inspect(run_due).await;
    assert_eq!(
        after_restart_1["deadlineAt"].as_str(),
        Some(original_deadline.as_str())
    );
    assert_eq!(
        after_inspect_1["waits"][0]["timeoutAt"].as_str(),
        Some(original_wait_timeout.as_str())
    );
    assert_eq!(messaging.accepted_message_count().await, 0);

    // Timing acceleration: shift ONLY completion_waits.started_at back past
    // the 7-day reminder threshold (leaving timeout_at and runs.deadline_at
    // untouched) and wake the single target wait poll.
    coordinator
        .make_reminder_due_only(
            run_due,
            &expected.decision_wait_step,
            reminder_after_seconds,
        )
        .await;

    let reminder_deadline = Instant::now() + Duration::from_secs(30);
    let inspect_reminded = loop {
        let inspected = coordinator.inspect(run_due).await;
        let reminder_accepted = inspected["reminders"].as_array().is_some_and(|items| {
            items.iter().any(|item| {
                item["step"] == expected.decision_wait_step
                    && item["visit"] == 1
                    && item["state"] == "accepted"
            })
        });
        let job_settled_to_pending = inspected["run"]["nextDueAt"].is_string()
            && inspected["waits"][0]["nextObservationAt"].is_string();
        if reminder_accepted && job_settled_to_pending {
            break inspected;
        }
        assert!(
            Instant::now() < reminder_deadline,
            "timed out waiting for accepted reminder on run {run_due}; last inspect={inspected}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let status_reminded = coordinator.status(run_due).await;
    assert_eq!(status_reminded["state"], "running");
    assert_eq!(
        status_reminded["deadlineAt"].as_str(),
        Some(original_deadline.as_str()),
        "reminder must preserve original run deadlineAt"
    );
    assert_eq!(
        inspect_reminded["waits"][0]["timeoutAt"].as_str(),
        Some(original_wait_timeout.as_str()),
        "reminder must preserve original wait timeoutAt"
    );
    assert_eq!(
        inspect_reminded["reminders"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(proxy.cancel_call_count(), 0);
    assert_eq!(
        casework.review_request(task_due.request_id).await.lifecycle,
        ReviewRequestLifecycle::Reviewing,
        "reminder must leave Casework request Reviewing"
    );
    let open_due_task = casework
        .supervisory_tasks(Some(&chosen_queue))
        .await
        .into_iter()
        .find(|item| item.request_id == task_due.request_id)
        .expect("Casework task must remain open after reminder");
    assert_eq!(open_due_task.state, SupervisoryReviewTaskState::Open);
    assert_eq!(fee.attempt_count(), 1, "reminder must not trigger fee call");

    // Verify strictly 1 accepted office notice in real Messaging with data: {}
    // and zero case data.
    assert_eq!(
        messaging.accepted_message_count().await,
        1,
        "real Messaging must record strictly 1 accepted office notice"
    );
    let submissions = messaging.recorded_submissions();
    assert_eq!(submissions.len(), 1);
    assert!(
        matches!(submissions[0].status, 200..=202),
        "expected accepted HTTP status from real Messaging, got {}",
        submissions[0].status
    );
    let wire_body: serde_json::Value =
        serde_json::from_slice(&submissions[0].body).expect("Messaging POST body is valid JSON");
    assert_eq!(
        wire_body,
        json!({
            "senderProfile": "transactional",
            "to": { "email": "central@example.invalid" },
            "template": { "id": "check-current-reviews", "version": "1" },
            "locale": "en",
            "data": {}
        }),
        "reminder notice must carry exact office metadata with empty data object"
    );
    let wire_text = String::from_utf8_lossy(&submissions[0].body);
    for forbidden in [
        PRIVATE_CANARY,
        "app-rem-due-1",
        "harbour-concert",
        "south-pier",
    ] {
        assert!(
            !wire_text.contains(forbidden),
            "office reminder notice must never leak case data ({forbidden:?})"
        );
    }

    // Restart 2 AFTER reminder is accepted + another live wait poll -> still
    // strictly 1 notice (at-most-once across restart) and clocks preserved.
    let obs_before_restart_2 = inspect_reminded["waits"][0]["observations"]
        .as_u64()
        .expect("wait observations count");
    coordinator.stop_process();
    tokio::time::sleep(Duration::from_secs(2)).await;
    coordinator.restart_process().await;
    coordinator
        .advance_wait_not_before(run_due, &expected.decision_wait_step)
        .await;
    let (_, post_restart_inspect) = coordinator
        .wait_for_wait_observations(
            run_due,
            &expected.decision_wait_step,
            obs_before_restart_2 + 1,
            Duration::from_secs(20),
        )
        .await;
    assert_eq!(
        post_restart_inspect["waits"][0]["timeoutAt"].as_str(),
        Some(original_wait_timeout.as_str())
    );
    assert_eq!(
        messaging.accepted_message_count().await,
        1,
        "post-restart wait poll must never send a second office notice"
    );
    assert_eq!(messaging.recorded_submissions().len(), 1);
    assert_eq!(
        coordinator.status(run_due).await["deadlineAt"].as_str(),
        Some(original_deadline.as_str())
    );

    // Final staffed approval still completes the original wait and pays fee.
    let claimed_due = casework
        .claim(
            &chosen_queue,
            task_due.task_id,
            task_due.revision,
            "claim-rem-due-1",
        )
        .await;
    casework
        .decide(
            &chosen_queue,
            claimed_due.task_id,
            claimed_due.revision,
            "approve-rem-due-1",
            DecisionKind::Approve {
                outcome: "grant".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("post-reminder staffed approval succeeds");
    coordinator
        .advance_wait_not_before(run_due, &expected.decision_wait_step)
        .await;
    let finished_due = coordinator
        .wait_for_state(run_due, "finished", Duration::from_secs(30))
        .await;
    assert_eq!(
        finished_due["outcome"].as_str(),
        Some(expected.paid.outcome.as_str())
    );
    assert_eq!(fee.attempt_count(), 2);
    assert_eq!(messaging.accepted_message_count().await, 1);

    println!(
        "DECISION_REMINDER_PROOF_SUMMARY decidingOffice={} earlyOutcome={} remindedOutcome={} acceptedNotices=1",
        chosen_queue,
        finished_early["outcome"],
        finished_due["outcome"],
    );

    drop(coordinator);
    drop(fee);
    drop(messaging);
    drop(proxy);
    drop(casework);
    issuer.stop().await;
}

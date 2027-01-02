#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0

//! Database-backed tests of the built `notificationsctl`: plan, apply, and status
//! share the activation contract; message commands list, show, retry, settle,
//! and cancel accepted messages; retention erases what is due; and no report
//! prints a contact, template data, or a principal.
//!
//! Every test runs in its own schema inside the database named by
//! `NOTIFICATIONS_TEST_DATABASE_URL`. A test binary that passes because its
//! database URL is absent is not database verification, so the variable is
//! required: without it every test in this file fails on the spot.

#[path = "../../registry-notifications/tests/support/mod.rs"]
mod support;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use registry_notifications::dispatch::{dispatcher, MessageSender, Transports};
use registry_platform_dispatch::postgres::DispatchOutcome;
use registry_platform_dispatch::{SendOutcome, Sent};
use serde_json::Value;
use support::{assert_absent, email_submission, sms_submission, Harness};
use uuid::Uuid;

/// Run the built `notificationsctl` against the harness's runtime
/// configuration. The secret references it names resolve from the
/// environment this process set, which the child inherits.
fn notificationsctl(runtime: &Path, arguments: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_notificationsctl"))
        .args(arguments)
        .arg("--runtime-config")
        .arg(runtime)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .expect("run notificationsctl");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    for (stream, text) in [("stdout", &stdout), ("stderr", &stderr)] {
        assert_absent(
            &format!("notificationsctl {stream}"),
            &Value::String(text.clone()),
        );
    }
    (output.status.code().expect("an exit code"), stdout, stderr)
}

fn json(runtime: &Path, arguments: &[&str]) -> (i32, Value) {
    let mut all = vec!["--format", "json"];
    all.extend_from_slice(arguments);
    let (code, stdout, stderr) = notificationsctl(runtime, &all);
    let report =
        serde_json::from_str(&stdout).unwrap_or_else(|error| panic!("{error}: {stdout} {stderr}"));
    (code, report)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_posture_mismatch_is_reported_by_status_plan_and_apply() {
    for (applied, other) in [("production", "development"), ("development", "production")] {
        let harness = Harness::start().await;
        let runtime = harness.runtime_path();
        assert_eq!(
            harness
                .execute("DELETE FROM messaging_activations", &[])
                .await,
            1
        );
        let (code, report) = json(&runtime, &["apply", "--posture", applied]);
        assert_eq!(code, 0, "{report}");
        for (command, expected_exit, severity) in [
            ("status", 0, "warning"),
            ("plan", 1, "error"),
            ("apply", 1, "error"),
        ] {
            let (code, report) = json(&runtime, &[command, "--posture", other]);
            assert_eq!(code, expected_exit, "{report}");
            assert_eq!(report["ok"], expected_exit == 0, "{report}");
            let finding = &report["diagnostics"][0];
            assert_eq!(finding["severity"], severity, "{report}");
            assert_eq!(
                finding["code"], "platform.activation.posture-mismatch",
                "{report}"
            );
            assert_eq!(finding["path"], "/database", "{report}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_apply_and_status_are_one_operator_journey() {
    let harness = Harness::start().await;
    let runtime = harness.runtime_path();
    let digest = harness.package.digest().to_owned();
    assert_eq!(
        harness
            .execute("DELETE FROM messaging_activations", &[])
            .await,
        1
    );

    let (code, plan) = json(&runtime, &["plan"]);
    assert_eq!(code, 0, "{plan}");
    assert_eq!(plan["command"], "plan");
    assert_eq!(plan["packageDigest"], digest);
    assert_eq!(plan["activeDigest"], Value::Null);
    assert_eq!(plan["change"], "activate");
    assert_eq!(plan["databaseId"], "not-recorded");
    assert_eq!(plan["appliesUnattended"], false);
    assert_eq!(
        plan["unattendedReasons"],
        serde_json::json!([{
            "code": "notifications.unattended.initial-activation",
            "path": "activeDigest",
            "message": "the database has no active package; its first activation is a person's decision"
        }])
    );

    let (code, status) = json(&runtime, &["status"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(status["active"], Value::Null);
    assert_eq!(status["history"].as_array().unwrap().len(), 0);

    let (code, applied) = json(
        &runtime,
        &[
            "apply",
            "--operator-reference",
            "change-42",
            "--backup",
            "snapshot-1",
        ],
    );
    assert_eq!(code, 0, "{applied}");
    assert_eq!(applied["command"], "apply");
    assert_eq!(applied["packageDigest"], digest);
    assert_eq!(applied["change"], "activate");
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["restartRequired"], true);
    assert_eq!(
        applied["activation"]["backupReferences"],
        serde_json::json!(["snapshot-1"])
    );

    let (code, status) = json(&runtime, &["status"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(status["active"]["packageDigest"], digest);
    assert_eq!(status["history"].as_array().unwrap().len(), 1);

    let (code, plan) = json(&runtime, &["plan"]);
    assert_eq!(code, 0, "{plan}");
    assert_eq!(plan["activeDigest"], digest);
    assert_eq!(plan["change"], "none");
    assert_eq!(plan["appliesUnattended"], true);
    assert_eq!(plan["unattendedReasons"], serde_json::json!([]));

    let (code, unchanged) = json(&runtime, &["apply"]);
    assert_eq!(code, 0, "{unchanged}");
    assert_eq!(unchanged["activeDigest"], digest);
    assert_eq!(unchanged["change"], "none");
    assert_eq!(unchanged["applied"], false);
    assert!(unchanged.get("restartRequired").is_none(), "{unchanged}");
    assert_eq!(
        unchanged["activeActivationId"],
        applied["activation"]["activationId"]
    );
    assert_eq!(unchanged["activatedAt"], applied["activation"]["appliedAt"]);
    let next_step = "Restart the service unless you know that it was restarted after this activation finished. Then run `notificationsctl status --runtime-config FILE`.";
    assert_eq!(unchanged["nextStep"], next_step);

    let (code, refused) = json(&runtime, &["apply", "--apply"]);
    assert_eq!(code, 2, "{refused}");
    assert_eq!(refused["diagnostics"][0]["code"], "usage.invalid");
}

/// The harness's messages in three states: one failed because its
/// provider has no transport, one unknown because its worker lost the
/// lease mid-attempt, and one still queued.
async fn three_messages(harness: &Harness) -> (Uuid, Uuid, Uuid) {
    let transports = Arc::new(Transports::new());
    let dispatcher = dispatcher(
        harness.store.clone(),
        &harness.isolated.schema,
        Arc::clone(&transports),
        Arc::clone(&harness.audit),
    )
    .unwrap();
    let sender = MessageSender::new(dispatcher.clone(), transports, Arc::clone(&harness.metrics));

    let failed = harness.accepted(&sms_submission()).await;
    assert_eq!(
        dispatcher.dispatch_once(&sender).await.unwrap(),
        DispatchOutcome::DeadLettered
    );

    let unknown = harness.accepted(&email_submission()).await;
    let leased = dispatcher.claim().await.unwrap().leased().unwrap();
    assert_eq!(leased.key.id(), unknown);
    drop(leased);
    let changed = harness
        .execute(
            "UPDATE messaging_dispatch_jobs \
                SET attempt_started_at = now() - interval '2 minutes', \
                    lease_expires_at = now() - interval '1 minute' \
              WHERE message_id = $1 AND state = 'leased'",
            &[&unknown],
        )
        .await;
    assert_eq!(changed, 1);
    assert_eq!(
        dispatcher.dispatch_once(&sender).await.unwrap(),
        DispatchOutcome::Idle
    );

    let queued = harness.accepted(&email_submission()).await;
    assert_eq!(harness.state(failed).await, "dead-lettered");
    assert_eq!(harness.state(unknown).await, "unknown");
    assert_eq!(harness.state(queued).await, "pending");
    (failed, unknown, queued)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_and_show_report_messages_with_the_contact_masked() {
    let harness = Harness::start().await;
    let (failed, unknown, queued) = three_messages(&harness).await;
    let runtime = harness.runtime_path();

    let (code, report) = json(&runtime, &["messages", "list"]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["command"], "messages list");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["total"], 3);
    let listed: Vec<(&str, &str)> = report["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row["id"].as_str().unwrap(), row["status"].as_str().unwrap()))
        .collect();
    assert_eq!(
        listed,
        vec![
            (queued.to_string().as_str(), "queued"),
            (unknown.to_string().as_str(), "unknown"),
            (failed.to_string().as_str(), "failed"),
        ]
    );

    let (code, report) = json(&runtime, &["messages", "list", "--status", "failed"]);
    assert_eq!(code, 0);
    assert_eq!(report["total"], 1);
    assert_eq!(report["more"], false);
    assert_eq!(report["messages"].as_array().unwrap().len(), 1);
    assert_eq!(report["messages"][0]["id"], failed.to_string());
    assert_eq!(report["messages"][0]["channel"], "sms");
    assert_eq!(report["messages"][0]["dispatch"], "failed");
    let (code, stdout, _) = notificationsctl(&runtime, &["messages", "list", "--status", "failed"]);
    assert_eq!(code, 0);
    assert!(stdout.lines().any(|line| line == "total: 1"), "{stdout}");

    let empty = ["messages", "list", "--status", "delivered"];
    let (code, report) = json(&runtime, &empty);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["total"], 0);
    assert_eq!(report["more"], false);
    assert_eq!(report["messages"], serde_json::json!([]));
    let (code, stdout, _) = notificationsctl(&runtime, &empty);
    assert_eq!(code, 0);
    assert!(stdout.lines().any(|line| line == "total: 0"), "{stdout}");
    assert!(stdout.contains("no messages"), "{stdout}");

    let (code, report) = json(&runtime, &["messages", "list", "--limit", "1"]);
    assert_eq!(code, 0);
    assert_eq!(report["messages"][0]["id"], queued.to_string());
    assert_eq!(report["messages"].as_array().unwrap().len(), 1);
    assert_eq!(report["more"], true);
    assert_eq!(report["total"], 3);
    // Exactly as many as the limit is all of them.
    let (code, report) = json(&runtime, &["messages", "list", "--limit", "3"]);
    assert_eq!(code, 0);
    assert_eq!(report["messages"].as_array().unwrap().len(), 3);
    assert_eq!(report["more"], false);
    assert_eq!(report["total"], 3);
    let notice = "there are more messages, only the newest 2 are shown (--limit)";
    let (_, stdout, _) = notificationsctl(&runtime, &["messages", "list", "--limit", "2"]);
    assert!(stdout.lines().any(|line| line == "total: 3"), "{stdout}");
    assert_eq!(stdout.lines().last(), Some(notice), "{stdout}");
    let (_, stdout, _) = notificationsctl(&runtime, &["messages", "list"]);
    assert!(!stdout.contains("there are more messages"), "{stdout}");

    let (code, report) = json(&runtime, &["messages", "show", &unknown.to_string()]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["command"], "messages show");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["message"]["id"], unknown.to_string());
    assert_eq!(report["message"]["status"], "unknown");
    assert_eq!(report["message"]["dispatch"], "unknown");
    // The email went through an SMTP provider, which records no receipts.
    assert_eq!(report["message"]["report"], "unavailable");
    assert_eq!(
        report["message"]["to"],
        serde_json::json!({"email": "redacted"})
    );
    assert_eq!(report["message"]["attempts"][0]["outcome"], "interrupted");
    assert_eq!(report["accessProfile"], "case-notices");
    assert_eq!(report["generation"], 1);

    let (code, stdout, _) = notificationsctl(&runtime, &["messages", "list"]);
    assert_eq!(code, 0);
    assert!(
        stdout.contains(&format!("{failed} failed (dispatch failed) sms")),
        "{stdout}"
    );
    let (code, report) = json(&runtime, &["messages", "show", &failed.to_string()]);
    assert_eq!(code, 0, "{report}");
    // The SMS provider declares receipts; none arrived.
    assert_eq!(report["message"]["report"], "none");
    assert_eq!(
        report["message"]["attempts"][0]["reasonCode"],
        "provider-unconfigured"
    );
    let (code, stdout, _) = notificationsctl(&runtime, &["messages", "show", &failed.to_string()]);
    assert_eq!(code, 0);
    assert!(
        stdout.contains("status: failed (dispatch failed, report none)"),
        "{stdout}"
    );
    assert!(stdout.contains("to: phone (redacted)"), "{stdout}");
    assert!(stdout.contains("attempt 1.1: permanent"), "{stdout}");
    assert!(stdout.contains("reason provider-unconfigured"), "{stdout}");

    // A script can supply a syntactically valid code derived from the
    // gateway response. Never reflect it just because its alphabet is valid.
    assert_eq!(
        harness.execute(
            "UPDATE messaging_attempts SET failure_code = 'gateway.private-answer' WHERE message_id = $1",
            &[&failed],
        ).await,
        1
    );
    let (code, report) = json(&runtime, &["messages", "show", &failed.to_string()]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(
        report["message"]["attempts"][0]["reasonCode"],
        "provider.permanent"
    );
    assert!(!report.to_string().contains("private-answer"));
    let (code, stdout, stderr) =
        notificationsctl(&runtime, &["messages", "show", &failed.to_string()]);
    assert_eq!(code, 0);
    assert!(!stdout.contains("private-answer") && !stderr.contains("private-answer"));

    let absent = Uuid::new_v4().to_string();
    let (code, report) = json(&runtime, &["messages", "show", &absent]);
    assert_eq!(code, 1);
    assert_eq!(report["diagnostics"][0]["code"], "message.not-found");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn show_reports_a_retry_reason_only_to_the_local_operator() {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    // Keep the port reserved without a listener. The provider cannot connect.
    let name = format!("NOTIFICATIONS_CALLBACK_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&name, "synthetic-callback-token");
    let harness = Harness::start_with(
        serde_json::json!({"sms-gateway": {
            "type": "http",
            "baseUrl": format!("http://{}/v1/", socket.local_addr().unwrap()),
            "attemptTimeoutMilliseconds": 5000,
            "maximumResponseBytes": 65536,
            "maximumConcurrentRequests": 4,
            "redirects": "deny",
            "authentication": {"type": "none"},
            "callbackVerifier": {"type": "path-token", "tokenRef": format!("secret:env/{name}")}
        }}),
        |_| {},
    )
    .await;
    let dispatcher = dispatcher(
        harness.store.clone(),
        &harness.isolated.schema,
        Arc::clone(&harness.transports),
        Arc::clone(&harness.audit),
    )
    .unwrap();
    let sender = MessageSender::new(
        dispatcher.clone(),
        Arc::clone(&harness.transports),
        Arc::clone(&harness.metrics),
    );
    let id = harness.accepted(&sms_submission()).await;
    assert_eq!(
        dispatcher.dispatch_once(&sender).await.unwrap(),
        DispatchOutcome::RetryScheduled
    );
    let runtime = harness.runtime_path();
    let id = id.to_string();
    let args = ["messages", "show", &id];
    let (code, report) = json(&runtime, &args);
    assert_eq!(code, 0, "{report}");
    let first = &report["message"]["attempts"][0];
    assert_eq!(first["outcome"], "transient");
    assert_eq!(first["reasonCode"], "provider.unreachable");
    let (code, text, _) = notificationsctl(&runtime, &args);
    assert_eq!(code, 0);
    assert!(text.contains("reason provider.unreachable"), "{text}");
    for bearer in [support::sender_token(), support::operator_token()] {
        let (status, view) = harness
            .call("GET", &format!("/v1/messages/{id}"), Some(&bearer))
            .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{view}");
        assert_eq!(view["attempts"][0]["outcome"], "transient");
        assert!(view["attempts"][0].get("reasonCode").is_none());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actions_preview_by_default_and_change_the_message_only_with_apply() {
    let harness = Harness::start().await;
    let (failed, unknown, queued) = three_messages(&harness).await;
    let runtime = harness.runtime_path();
    let failed_id = failed.to_string();
    let unknown_id = unknown.to_string();
    let queued_id = queued.to_string();

    let (code, report) = json(&runtime, &["messages", "retry", &failed_id]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["command"], "messages retry");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["messageStatus"], "failed");
    assert_eq!(report["eligible"], true);
    assert_eq!(report["applied"], false);
    assert_eq!(report["nextStatus"], "queued");
    assert_eq!(harness.state(failed).await, "dead-lettered");
    let (_, stdout, _) = notificationsctl(&runtime, &["messages", "retry", &failed_id]);
    assert!(stdout.contains("run again with --apply"), "{stdout}");

    let (code, report) = json(&runtime, &["messages", "retry", &failed_id, "--apply"]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["applied"], true);
    assert_eq!(report["nextGeneration"], 2);
    assert_eq!(harness.state(failed).await, "pending");

    let (code, report) = json(&runtime, &["messages", "retry", &queued_id, "--apply"]);
    assert_eq!(code, 1);
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["diagnostics"][0]["code"], "message.not-eligible");
    let refusal = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        refusal.contains("has dispatch state queued")
            && refusal.contains("whose dispatch state is failed"),
        "{refusal}"
    );
    assert_eq!(harness.state(queued).await, "pending");

    let (code, report) = json(
        &runtime,
        &["messages", "settle", &unknown_id, "--outcome", "sent"],
    );
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["command"], "messages settle");
    assert_eq!(report["messageStatus"], "unknown");
    assert_eq!(report["outcome"], "sent");
    assert_eq!(report["nextStatus"], "submitted");
    assert_eq!(harness.state(unknown).await, "unknown");
    let (code, report) = json(
        &runtime,
        &[
            "messages",
            "settle",
            &unknown_id,
            "--outcome",
            "sent",
            "--apply",
        ],
    );
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["applied"], true);
    assert_eq!(harness.state(unknown).await, "delivered");

    let (code, report) = json(&runtime, &["messages", "cancel", &queued_id]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(harness.state(queued).await, "pending");
    let (code, stdout, _) =
        notificationsctl(&runtime, &["messages", "cancel", &queued_id, "--apply"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("applied"), "{stdout}");
    assert_eq!(harness.state(queued).await, "cancelled");

    let absent = Uuid::new_v4().to_string();
    let (code, report) = json(&runtime, &["messages", "cancel", &absent, "--apply"]);
    assert_eq!(code, 1);
    assert_eq!(report["diagnostics"][0]["code"], "message.not-found");

    // Each applied action wrote one operator-tool record directly to the
    // configured audit destination.
    harness.publish().await;
    let operator_records: Vec<Value> = harness
        .journal()
        .into_iter()
        .filter(|entry| entry["phase"] == "response")
        .map(|entry| entry["record"].clone())
        .filter(|record| record["actor"]["kind"] == "operator-tool")
        .filter(|record| {
            matches!(
                record["event"].as_str(),
                Some("notifications.dispatch.transition" | "notifications.message.settled")
            )
        })
        .collect();
    let events: Vec<(&str, &str)> = operator_records
        .iter()
        .map(|record| {
            (
                record["event"].as_str().unwrap(),
                record["messageId"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            ("notifications.dispatch.transition", failed_id.as_str()),
            ("notifications.message.settled", unknown_id.as_str()),
            ("notifications.dispatch.transition", queued_id.as_str()),
        ]
    );
    for record in &operator_records {
        assert_absent("an operator-tool record", record);
    }
}

/// A queued message waiting to retry after an attempt that may have
/// reached its provider cannot be cancelled: the preview refuses it the way
/// the cancel would, with the HTTP API's `message.dispatch-started`, so the
/// preview never promises what `--apply` refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_refuses_a_queued_message_whose_earlier_attempt_may_have_been_sent() {
    let harness = Harness::start_with(Value::Null, |package| {
        let path = package.join("notifications.yaml");
        let source = std::fs::read_to_string(&path).unwrap();
        let mut manifest: Value = serde_norway::from_str(&source).unwrap();
        manifest["senderProfiles"]["reminders-sms"]["onUncertain"] =
            Value::String("retry".to_owned());
        std::fs::write(path, serde_norway::to_string(&manifest).unwrap()).unwrap();
    })
    .await;
    let transports = Arc::new(Transports::new());
    let dispatcher = dispatcher(
        harness.store.clone(),
        &harness.isolated.schema,
        Arc::clone(&transports),
        Arc::clone(&harness.audit),
    )
    .unwrap();
    let interrupted = harness.accepted(&sms_submission()).await;
    let leased = dispatcher.claim().await.unwrap().leased().unwrap();
    assert_eq!(leased.key.id(), interrupted);
    drop(leased);
    let changed = harness
        .execute(
            "UPDATE messaging_dispatch_jobs \
                SET attempt_started_at = now() - interval '2 minutes', \
                    lease_expires_at = now() - interval '1 minute' \
              WHERE message_id = $1 AND state = 'leased'",
            &[&interrupted],
        )
        .await;
    assert_eq!(changed, 1);
    assert!(dispatcher.claim().await.unwrap().leased().is_none());
    assert_eq!(harness.state(interrupted).await, "pending");
    let runtime = harness.runtime_path();
    let id = interrupted.to_string();

    let args = ["messages", "show", &id];
    let (code, report) = json(&runtime, &args);
    assert_eq!(code, 0, "{report}");
    let first = &report["message"]["attempts"][0];
    assert_eq!(first["outcome"], "interrupted");
    assert_eq!(first["reasonCode"], "attempt.lease-lapsed");
    let (code, text, _) = notificationsctl(&runtime, &args);
    assert_eq!(code, 0);
    assert!(text.contains("reason attempt.lease-lapsed"), "{text}");
    for bearer in [support::sender_token(), support::operator_token()] {
        let (status, view) = harness
            .call("GET", &format!("/v1/messages/{id}"), Some(&bearer))
            .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{view}");
        assert_eq!(view["attempts"][0]["outcome"], "interrupted");
        assert!(view["attempts"][0].get("reasonCode").is_none());
    }

    for arguments in [
        vec!["messages", "cancel", id.as_str()],
        vec!["messages", "cancel", id.as_str(), "--apply"],
    ] {
        let (code, report) = json(&runtime, &arguments);
        assert_eq!(code, 1, "{report}");
        assert_eq!(
            report["diagnostics"][0]["code"], "message.dispatch-started",
            "{report}"
        );
        let refusal = report["diagnostics"][0]["message"].as_str().unwrap();
        assert!(refusal.contains("can no longer be cancelled"), "{refusal}");
        assert_eq!(harness.state(interrupted).await, "pending");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retention_previews_by_default_and_erases_only_expired_terminal_messages_with_apply() {
    let harness = Harness::start().await;
    let (failed, unknown, queued) = three_messages(&harness).await;
    for id in [failed, unknown, queued] {
        harness
            .execute(
                "UPDATE messaging_dispatch_jobs SET updated_at = now() - interval '8 days' \
                  WHERE message_id = $1",
                &[&id],
            )
            .await;
    }
    let runtime = harness.runtime_path();
    // A minute back, so a database clock behind this host's still accepts it.
    let before = (chrono::Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
    let erased = "SELECT count(*) FROM messaging_message_payloads WHERE erased_at IS NOT NULL";
    let preview_notice = "Preview only. Nothing was erased. Pass --apply to erase.";
    let retention_audit_events = || -> Vec<Value> {
        harness
            .journal()
            .into_iter()
            .map(|entry| entry["record"].clone())
            .filter(|record| {
                matches!(
                    record["event"].as_str(),
                    Some("notifications.retention.requested" | "notifications.retention.erased")
                )
            })
            .collect()
    };

    let (code, stdout, stderr) = notificationsctl(
        &runtime,
        &[
            "--format",
            "json",
            "retention",
            "erase-expired",
            "--before",
            &before,
        ],
    );
    assert_eq!(code, 0, "{stdout} {stderr}");
    assert!(stderr.is_empty(), "JSON preview wrote stderr: {stderr}");
    let preview: Value =
        serde_json::from_str(&stdout).unwrap_or_else(|error| panic!("{error}: {stdout}"));
    assert_eq!(preview["ok"], true);
    assert_eq!(preview["command"], "retention erase-expired");
    assert_eq!(preview["status"], "complete");
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["payloads"], 1);
    assert_eq!(preview["records"], 0);
    assert_eq!(preview["submissionReceipts"], 0);
    assert_eq!(preview["retention"]["payloadRetentionDays"], 7);
    assert_eq!(harness.count(erased).await, 0);
    assert!(
        retention_audit_events().is_empty(),
        "JSON preview wrote retention audit records"
    );

    let (code, stdout, stderr) = notificationsctl(
        &runtime,
        &["retention", "erase-expired", "--before", &before],
    );
    assert_eq!(code, 0, "{stdout} {stderr}");
    assert!(stdout.contains("payloads due: 1"), "{stdout}");
    assert!(stdout.contains("records due: 0"), "{stdout}");
    assert!(stdout.contains("submission receipts due: 0"), "{stdout}");
    assert!(
        !stdout.contains("run again with --apply"),
        "text preview wrote an apply hint on stdout: {stdout}"
    );
    assert!(
        !stdout.contains(preview_notice),
        "text preview wrote the stderr notice on stdout: {stdout}"
    );
    assert_eq!(
        stderr.lines().last(),
        Some(preview_notice),
        "text preview stderr must end with the ordinary preview notice: {stderr:?}"
    );
    assert_eq!(harness.count(erased).await, 0);
    assert!(
        retention_audit_events().is_empty(),
        "text preview wrote retention audit records"
    );

    let (code, stdout, stderr) = notificationsctl(
        &runtime,
        &["retention", "erase-expired", "--before", &before, "--apply"],
    );
    assert_eq!(code, 0, "{stdout} {stderr}");
    assert!(stdout.contains("payloads erased: 1"), "{stdout}");
    assert!(stdout.contains("records erased: 0"), "{stdout}");
    assert!(stdout.contains("submission receipts erased: 0"), "{stdout}");
    assert!(
        !stdout.contains(preview_notice) && !stdout.contains("run again with --apply"),
        "apply wrote a preview notice on stdout: {stdout}"
    );
    assert!(stderr.is_empty(), "apply wrote unexpected stderr: {stderr}");
    assert_eq!(harness.count(erased).await, 1);
    let kept: bool = harness
        .isolated
        .admin
        .query_one(
            "SELECT bool_and(erased_at IS NULL) FROM messaging_message_payloads \
              WHERE message_id = ANY($1)",
            &[&vec![unknown, queued]],
        )
        .await
        .unwrap()
        .get(0);
    assert!(kept, "an unknown or queued payload was erased");
    let records: Vec<Value> = harness
        .journal()
        .into_iter()
        .map(|entry| entry["record"].clone())
        .filter(|record| record["event"] == "notifications.retention.erased")
        .collect();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["actor"]["kind"], "operator-tool");
    assert_eq!(records[0]["payloads"], 1);

    let future = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let (code, refused) = json(
        &runtime,
        &["retention", "erase-expired", "--before", &future, "--apply"],
    );
    assert_eq!(code, 1, "{refused}");
    assert_eq!(refused["diagnostics"][0]["code"], "retention.future-cutoff");
}

/// The whole dispatch state, as text: every job and every attempt.
async fn dispatch_state(harness: &Harness) -> String {
    harness
        .isolated
        .admin
        .query_one(
            "SELECT concat( \
                 (SELECT string_agg(job::text, E'\\n' ORDER BY job.message_id) \
                    FROM messaging_dispatch_jobs AS job), E'\\n', \
                 (SELECT string_agg(tried::text, E'\\n' \
                                    ORDER BY tried.message_id, tried.generation, \
                                             tried.attempt) \
                    FROM messaging_attempts AS tried))",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

/// Run one `messages` command and return its report, which must succeed.
fn succeeded(runtime: &Path, arguments: &[&str]) -> Value {
    let (code, report) = json(runtime, arguments);
    assert_eq!(code, 0, "{report}");
    report
}

/// After a restore, whatever may have left since the backup becomes unknown
/// and a person settles it. The rest stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn park_restored_marks_what_may_have_left_and_leaves_the_rest() {
    let harness = Harness::start().await;
    let runtime = harness.runtime_path();
    let transports = Arc::new(Transports::new());
    let dispatcher = dispatcher(
        harness.store.clone(),
        &harness.isolated.schema,
        Arc::clone(&transports),
        Arc::clone(&harness.audit),
    )
    .unwrap();
    let sender = MessageSender::new(dispatcher.clone(), transports, Arc::clone(&harness.metrics));

    let leased = harness.accepted(&email_submission()).await;
    let lease = dispatcher.claim().await.unwrap().leased().unwrap();
    assert_eq!(lease.key.id(), leased);
    let due = harness.accepted(&email_submission()).await;
    // It failed once before the backup and waits for its next attempt.
    let retried = harness.accepted(&email_submission()).await;
    harness
        .execute(
            "INSERT INTO messaging_attempts \
                 (message_id, generation, attempt, started_at, outcome, finished_at) \
             VALUES ($1, 1, 1, now(), 'transient', now())",
            &[&retried],
        )
        .await;
    harness
        .execute(
            "UPDATE messaging_dispatch_jobs \
                SET attempt = 1, next_attempt_at = now() + interval '1 hour' \
              WHERE message_id = $1",
            &[&retried],
        )
        .await;
    let expired = harness.accepted(&email_submission()).await;
    let scheduled = harness.accepted(&email_submission()).await;
    harness
        .execute(
            "UPDATE messaging_messages SET accepted_at = now() - interval '2 hours'",
            &[],
        )
        .await;
    harness
        .execute(
            "UPDATE messaging_messages SET expires_at = now() - interval '1 minute' \
              WHERE message_id = $1",
            &[&expired],
        )
        .await;
    harness
        .execute(
            "UPDATE messaging_messages SET not_before = now() + interval '10 minutes' \
              WHERE message_id = $1",
            &[&scheduled],
        )
        .await;
    harness
        .execute(
            "UPDATE messaging_dispatch_jobs SET next_attempt_at = now() + interval '10 minutes' \
              WHERE message_id = $1",
            &[&scheduled],
        )
        .await;
    // Accepted after the restore.
    let accepted = harness.accepted(&email_submission()).await;

    let cutoff = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    let command = ["messages", "park-restored", "--accepted-before", &cutoff];
    let apply = [&command[..], &["--apply"]].concat();
    let counts = |report: &Value| {
        assert_eq!(report["command"], "messages park-restored", "{report}");
        (
            report["applied"].as_bool().unwrap(),
            report["queued"].as_i64().unwrap(),
            report["sending"].as_i64().unwrap(),
            report["scheduled"].as_i64().unwrap(),
            report["acceptedLater"].as_i64().unwrap(),
        )
    };

    // The preview writes nothing, neither to the database nor to the journal.
    let restored = dispatch_state(&harness).await;
    let journaled = harness.journal().len();
    assert_eq!(counts(&succeeded(&runtime, &command)), (false, 3, 1, 1, 1));
    assert_eq!(dispatch_state(&harness).await, restored);
    assert_eq!(harness.journal().len(), journaled);

    assert_eq!(counts(&succeeded(&runtime, &apply)), (true, 3, 1, 1, 1));
    for parked in [leased, due, retried, expired] {
        assert_eq!(harness.state(parked).await, "unknown");
    }
    assert_eq!(harness.state(scheduled).await, "pending");
    assert_eq!(harness.state(accepted).await, "pending");
    for (message, attempt) in [(leased, 1), (due, 1), (retried, 2), (expired, 1)] {
        assert_eq!(
            harness
                .count(&format!(
                    "SELECT count(*) \
                       FROM messaging_attempts \
                       JOIN messaging_dispatch_jobs AS job USING (message_id, generation, attempt) \
                      WHERE message_id = '{message}' AND attempt = {attempt} \
                        AND outcome = 'interrupted' AND failure_code = 'restore-parked'"
                ))
                .await,
            1,
            "attempt {attempt} of {message}"
        );
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_attempts")
            .await,
        5,
        "the four parked attempts and the one that failed before the backup"
    );

    // A second run finds nothing to change.
    let parked = dispatch_state(&harness).await;
    assert_eq!(counts(&succeeded(&runtime, &apply)), (true, 0, 0, 1, 1));
    assert_eq!(dispatch_state(&harness).await, parked);

    let records: Vec<Value> = harness
        .audit_responses()
        .await
        .into_iter()
        .filter(|record| record["event"] == "notifications.messages.parked")
        .collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["queued"], 3);
    assert_eq!(records[0]["sending"], 1);
    assert_eq!(records[0]["scheduled"], 1);
    assert_eq!(records[0]["acceptedLater"], 1);
    assert_eq!(records[0]["actor"]["kind"], "operator-tool");
    assert_eq!(records[1]["queued"], 0);
    for record in &records {
        assert_absent("a parked record", record);
    }

    // The attempt that held the lease ends late, before and after a person
    // settled the message. Neither end changes anything.
    let late = |outcome: SendOutcome| Sent {
        outcome,
        detail: None,
    };
    let accepted_late = SendOutcome::Accepted {
        receiver_reference: None,
    };
    for outcome in [accepted_late.clone(), SendOutcome::MaybeSent] {
        assert!(dispatcher.finish(&lease, late(outcome)).await.is_err());
        assert_eq!(dispatch_state(&harness).await, parked);
    }
    let leased_id = leased.to_string();
    succeeded(
        &runtime,
        &[
            "messages",
            "settle",
            &leased_id,
            "--outcome",
            "sent",
            "--apply",
        ],
    );
    assert_eq!(harness.state(leased).await, "delivered");
    let settled = dispatch_state(&harness).await;
    for outcome in [
        accepted_late,
        SendOutcome::Transient { retry_after: None },
        SendOutcome::MaybeSent,
    ] {
        assert!(dispatcher.finish(&lease, late(outcome)).await.is_err());
        assert_eq!(dispatch_state(&harness).await, settled);
    }

    // Settled not-sent, a message is sent again, and an expired one expires.
    for id in [due, expired] {
        succeeded(
            &runtime,
            &[
                "messages",
                "settle",
                &id.to_string(),
                "--outcome",
                "not-sent",
                "--apply",
            ],
        );
        assert_eq!(harness.state(id).await, "pending");
    }
    while dispatcher.dispatch_once(&sender).await.unwrap() != DispatchOutcome::Idle {}
    // No provider has a transport here, so the send itself fails.
    assert_eq!(harness.state(due).await, "dead-lettered");
    assert_eq!(harness.state(expired).await, "expired");
    assert_eq!(harness.state(retried).await, "unknown");
    assert_eq!(harness.state(scheduled).await, "pending");

    // An ordinary retry works on it afterwards.
    succeeded(
        &runtime,
        &["messages", "retry", &due.to_string(), "--apply"],
    );
    assert_eq!(harness.state(due).await, "pending");
}

/// The current time, as the page tells an operator to enter it.
fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// A message that its caller cancelled after the backup is queued again in
/// the restored database. Marked, it cannot be cancelled. Settled not-sent,
/// it can, and then it is never sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_message_is_cancelled_after_it_is_settled_not_sent() {
    let harness = Harness::start().await;
    let runtime = harness.runtime_path();
    let transports = Arc::new(Transports::new());
    let dispatcher = dispatcher(
        harness.store.clone(),
        &harness.isolated.schema,
        Arc::clone(&transports),
        Arc::clone(&harness.audit),
    )
    .unwrap();
    let sender = MessageSender::new(dispatcher.clone(), transports, Arc::clone(&harness.metrics));
    let message = harness.accepted(&email_submission()).await;
    let id = message.to_string();

    let report = succeeded(
        &runtime,
        &[
            "messages",
            "park-restored",
            "--accepted-before",
            &now(),
            "--apply",
        ],
    );
    assert_eq!(report["queued"], 1, "{report}");
    assert_eq!(report["acceptedLater"], 0, "{report}");
    let cancel = ["messages", "cancel", &id, "--apply"];
    let (code, report) = json(&runtime, &cancel);
    assert_eq!(code, 1, "{report}");
    assert_eq!(harness.state(message).await, "unknown");

    succeeded(
        &runtime,
        &[
            "messages",
            "settle",
            &id,
            "--outcome",
            "not-sent",
            "--apply",
        ],
    );
    succeeded(&runtime, &cancel);
    assert_eq!(harness.state(message).await, "cancelled");
    assert_eq!(
        dispatcher.dispatch_once(&sender).await.unwrap(),
        DispatchOutcome::Idle
    );
    assert_eq!(harness.state(message).await, "cancelled");
}

/// A run that fails after its audit request is rolled back whole, so its
/// outcome is known, and the journal says refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_park_run_that_is_rolled_back_is_journaled_as_refused() {
    let harness = Harness::start().await;
    let runtime = harness.runtime_path();
    let message = harness.accepted(&email_submission()).await;
    harness
        .isolated
        .admin
        .batch_execute(
            "CREATE FUNCTION refuse_unknown() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
             CREATE TRIGGER refuse_unknown BEFORE UPDATE ON messaging_dispatch_jobs \
                 FOR EACH ROW WHEN (NEW.state = 'unknown') EXECUTE FUNCTION refuse_unknown()",
        )
        .await
        .unwrap();
    let before = dispatch_state(&harness).await;

    let (code, report) = json(
        &runtime,
        &[
            "messages",
            "park-restored",
            "--accepted-before",
            &now(),
            "--apply",
        ],
    );
    assert_eq!(code, 3, "{report}");
    assert_eq!(report["diagnostics"][0]["code"], "database.unavailable");
    assert_eq!(harness.state(message).await, "pending");
    assert_eq!(dispatch_state(&harness).await, before);

    let answers: Vec<Value> = harness
        .journal()
        .into_iter()
        .filter(|entry| entry["record"]["event"] == "notifications.messages.park.requested")
        .filter(|entry| entry["phase"] != "request")
        .collect();
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0]["phase"], "response", "{answers:?}");
    assert_eq!(answers[0]["record"]["outcome"], "refused", "{answers:?}");
}

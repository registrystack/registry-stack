// SPDX-License-Identifier: Apache-2.0
//! Opt-in regression using the private TLS PostgreSQL and test_clock fixture
//! in products/flow/integration/services.py. No clock changes on product hosts.
use super::*;
use crate::{
    engine::{Ticket, Turn},
    Action, Command, Database, Deployment, Permission, Principal, Standalone,
    INTERPRETER_VERSION_V2,
};
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
use registry_platform_posture::Posture;
use serde_json::json;
use std::{env, fs, path::PathBuf, sync::Arc};
use zeroize::Zeroizing;

const ID: &str = "due_licences";

fn installed(state: State, time: &str) -> Arc<InstalledPlan> {
    let source =
        registry_flow_core::load("../registry-flow-core/tests/fixtures/calendar-start").unwrap();
    let mut files = source.sources().clone();
    let manifest = std::str::from_utf8(&files["flow.yaml"])
        .unwrap()
        .replace("monday", "sunday")
        .replace("08:00", time)
        .replace("Asia/Manila", "America/New_York");
    files.insert("flow.yaml".into(), manifest.into_bytes());
    let example = std::str::from_utf8(&files["examples/weekly.json"])
        .unwrap()
        .replace("2027-01-04", "2027-01-03")
        .replace(
            "00:00:00Z",
            if time == "02:30" {
                "07:30:00Z"
            } else {
                "06:30:00Z"
            },
        )
        .replace(
            "00:05:00Z",
            if time == "02:30" {
                "07:35:00Z"
            } else {
                "06:35:00Z"
            },
        );
    files.insert("examples/weekly.json".into(), example.into_bytes());
    let source = registry_flow_core::load_sources(files).unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("package");
    let digest = source.build(&path).unwrap();
    let deployment: Deployment = serde_json::from_value(json!({
        "institution":"office","policyRevision":"fixture","eventSources":{},
        "schedules":{(ID):state},
        "roles":{
            "clerk":{"actorKind":"service","accessProfiles":{"flow":["intake"]}},
            "licence-reader":{"actorKind":"service","accessProfiles":{"breg":["licences"]}}
        },
        "providers":{"breg.licences":source.plan.provider_digests["register"]},
        "bindings":{"register.read":{
            "destination":"read","audience":"fixture","role":"licence-reader","kind":"read",
            "ownerExpiry":false,"maximumAttempts":2,"retryDelaySeconds":1,
            "attemptTimeoutMilliseconds":1000,"recoverySeconds":60,"receiptSeconds":3600,
            "businessUniqueness":false
        }}
    }))
    .unwrap();
    Arc::new(InstalledPlan::verify(path, &digest, deployment).unwrap())
}

async fn clock(db: &Database, stamp: &std::path::Path, at: &str) {
    // Match test_owner_deadline.freeze's whole UTC seconds on the isolated
    // database only. Verify each step against the real connection.
    let time: DateTime<Utc> = at.parse().unwrap();
    let mut next = tempfile::NamedTempFile::new_in(stamp.parent().unwrap()).unwrap();
    use std::io::Write;
    writeln!(next, "{}", time.format("%Y-%m-%d %H:%M:%S")).unwrap();
    next.persist(stamp).unwrap();
    let now: DateTime<Utc> = db
        .client()
        .await
        .unwrap()
        .query_one("SELECT clock_timestamp()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(now, time);
}

async fn apply(db: &Database, plan: &InstalledPlan, previous: Option<Uuid>) -> Result<Uuid> {
    let pkg = plan.package();
    db.activate(
        pkg,
        &pkg.binding_revision()?,
        "calendar",
        previous,
        "operator",
    )
    .await
}

async fn start(db: &Database, plan: Arc<InstalledPlan>, log: &std::path::Path) -> Flow {
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(log.join(Uuid::new_v4().to_string())).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let hasher = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![9; 32]))
        .unwrap()
        .key_hasher();
    Flow::open(
        db.clone(),
        "calendar",
        plan,
        vec![],
        Arc::new(Standalone),
        journal,
        hasher,
    )
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires services.database(test_clock=...) with a dedicated PostgreSQL database"]
async fn calendar_ledger() {
    let stamp = PathBuf::from(env::var("FLOW_TEST_SCHEDULE_CLOCK").unwrap());
    assert_eq!(fs::read_to_string(&stamp).unwrap(), "+0\n");
    let ca = fs::read(env::var("RSTACK_DEV_DATABASE_CA").unwrap()).unwrap();
    let db = Database::verified(&env::var("RSTACK_DEV_DATABASE_URL").unwrap(), Some(&ca)).await.unwrap()
        .with_retention(serde_json::from_value(json!({
            "payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400
        })).unwrap());
    db.migrate().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path();
    let read = db.client().await.unwrap();
    let paused = installed(State::Paused, "02:30");
    let enabled = installed(State::Enabled, "02:30");
    clock(&db, &stamp, "2027-03-07T07:29:00Z").await;
    let a = apply(&db, &paused, None).await.unwrap();
    clock(&db, &stamp, "2027-03-07T07:30:01Z").await;
    let b = apply(&db, &enabled, Some(a)).await.unwrap();
    let stale = start(&db, enabled.clone(), log).await;
    // Missed before apply while enabled, but still on time and without a predecessor.
    clock(&db, &stamp, "2027-03-14T07:00:01Z").await;
    let c = apply(&db, &enabled, Some(b)).await.unwrap();
    assert!(sweep(&stale).await.is_err());
    let entries = read.query("SELECT activation_id,outcome,offset_seconds FROM flow_schedule_slots ORDER BY local_date",&[]).await.unwrap();
    assert_eq!(entries.len(), 2);
    for (row, (activation, reason, offset)) in entries
        .iter()
        .zip([(a, "paused", -18000), (b, "cutover", -14400)])
    {
        assert_eq!(row.get::<_, Uuid>(0), activation);
        assert_eq!(row.get::<_, &str>(1), reason);
        assert_eq!(row.get::<_, i32>(2), offset);
    }
    clock(&db, &stamp, "2027-03-21T06:30:00Z").await;
    // An exact cutover belongs to the new package. No worker request or
    // machine role grants schedule authority, even with the right fields.
    let d = apply(&db, &enabled, Some(c)).await.unwrap();
    let flow = start(&db, enabled.clone(), log).await;
    let actor = Principal {
        subject: "counter".into(),
        role: "clerk".into(),
        permissions: vec![Permission::Start, Permission::ReadAll, Permission::Cancel],
    };
    let restricted = Principal {
        permissions: vec![Permission::ReadOwn, Permission::ReadResult],
        ..actor.clone()
    };
    assert!(matches!(
        flow.schedule_history(&restricted, ID, None).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        flow.schedule_history(&actor, "absent", None).await,
        Err(Error::Missing)
    ));
    assert!(matches!(
        flow.schedule_history(&actor, "malformed/id", None).await,
        Err(Error::Invalid)
    ));
    let earlier = flow
        .schedule_history(&actor, ID, Some("2027-03-07".parse().unwrap()))
        .await
        .unwrap();
    assert!(earlier.slots.is_empty() && earlier.next_before.is_none());
    let input = json!({"scheduledAt":"2027-03-21T06:30:00Z","localDate":"2027-03-21"});
    assert_eq!(
        flow.admit(&actor, "weekly_check", "manual", input.clone(), None)
            .await
            .unwrap_err(),
        Error::Denied
    );
    let (left, right) = tokio::join!(sweep(&flow), sweep(&flow));
    left.unwrap();
    right.unwrap();
    let restart = start(&db, enabled.clone(), log).await;
    sweep(&restart).await.unwrap();
    let saved = read.query_one("SELECT r.run_id,r.admission_receipt,r.input,r.activation_id,r.admitted_at=s.recorded_at
        FROM flow_schedule_slots s JOIN flow_runs r USING(run_id) JOIN flow_execution e USING(run_id)
        JOIN flow_outbox o USING(run_id) JOIN flow_audit_intents a USING(run_id)
        WHERE s.outcome='admitted' AND o.intent='start:1' AND a.action='admitted'", &[]).await.unwrap();
    let run: Uuid = saved.get(0);
    let receipt: Uuid = saved.get(1);
    assert_eq!(saved.get::<_, Value>(2), input);
    assert_eq!(saved.get::<_, Uuid>(3), d);
    assert!(saved.get::<_, bool>(4));
    // Replay the exact claim and an inconsistent claim on the same local
    // date. Do not rewind the persisted cursor, even for this regression.
    let mut client = db.client().await.unwrap();
    let tx = client.transaction().await.unwrap();
    tx.query_one(
        "SELECT 1 FROM flow_packages WHERE activation_id=$1 AND NOT closed FOR SHARE",
        &[&d],
    )
    .await
    .unwrap();
    let row = tx
        .query_one(
            "SELECT * FROM flow_schedules WHERE activation_id=$1 FOR UPDATE",
            &[&d],
        )
        .await
        .unwrap();
    let cursor = Cursor::read(&row).unwrap();
    let mut slot = cursor
        .schedule
        .resolve("2027-03-21".parse().unwrap())
        .unwrap()
        .unwrap();
    let now = slot.instant;
    let replay = cursor
        .record(&tx, flow.package(), now, &slot, "admitted", Some(&flow))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((replay.run, replay.receipt), (run, receipt));
    slot.instant += Duration::minutes(1);
    assert_eq!(
        cursor
            .record(&tx, flow.package(), now, &slot, "admitted", Some(&flow))
            .await
            .unwrap_err(),
        Error::Conflict
    );
    tx.rollback().await.unwrap();
    drop(client);
    clock(&db, &stamp, "2027-03-14T07:00:00Z").await;
    sweep(&flow).await.unwrap();
    clock(&db, &stamp, "2027-03-21T06:30:00Z").await;
    sweep(&flow).await.unwrap();
    assert_eq!(
        read.query_one("SELECT admission_receipt FROM flow_runs", &[])
            .await
            .unwrap()
            .get::<_, Uuid>(0),
        receipt
    );
    let status = flow.status(&actor, run).await.unwrap();
    flow.command(
        &actor,
        run,
        &Command {
            action: Action::Cancel,
            command_id: Uuid::new_v4(),
            expected_revision: status.revision,
            reason_code: "requested".into(),
            report: None,
            send_again: false,
        },
    )
    .await
    .unwrap();
    clock(&db, &stamp, "2027-03-28T06:30:00Z").await;
    sweep(&flow).await.unwrap();
    // Both the pausing grant and the missed cutover remain visible after
    // handover. The overlap action comes from the operator's current view.
    let history = flow.schedule_history(&actor, ID, None).await.unwrap();
    assert_eq!(history.slots.len(), 4);
    let page = json!(history);
    assert_eq!(page["scheduleId"], ID);
    let slots = &page["slots"];
    let pending = flow.status(&actor, run).await.unwrap();
    assert!(pending.next_action.is_some());
    assert_eq!(slots[0]["outcome"], "overlap");
    assert_eq!(slots[0]["blockingRun"], json!(run));
    assert_eq!(slots[0]["blockingState"], pending.state);
    assert_eq!(slots[0]["nextAction"], json!(pending.next_action));
    assert_eq!(slots[1]["runId"], json!(run));
    assert_eq!(slots[1]["outcome"], "admitted");
    assert_eq!(slots[1]["activationId"], json!(d));
    assert_eq!(slots[1]["processId"], "weekly_check");
    assert_eq!(slots[1]["recordedAt"], "2027-03-21T06:30:00Z");
    assert_eq!(slots[2]["outcome"], "cutover");
    assert_eq!(slots[2]["scheduledAt"], "2027-03-14T07:00:00Z");
    assert_eq!(slots[2]["offsetSeconds"], -14400);
    assert_eq!(slots[2]["rulesRevision"], RULES_REVISION);
    assert_eq!(slots[3]["outcome"], "paused");
    assert_eq!(slots[3]["localDate"], "2027-03-07");
    assert_eq!(slots[3]["offsetSeconds"], -18000);
    for row in slots.as_array().unwrap() {
        assert_eq!(row.get("runId").is_some(), row["outcome"] == "admitted");
        assert_eq!(
            row.get("blockingRun").is_some(),
            row["outcome"] == "overlap"
        );
        for field in [
            "input",
            "output",
            "sourceKey",
            "receipt",
            "occurrences",
            "admissionKey",
        ] {
            assert!(row.get(field).is_none());
        }
    }
    assert_eq!(
        read.query_one(
            "SELECT blocking_run FROM flow_schedule_slots WHERE outcome='overlap'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, Uuid>(0),
        run
    );
    let ticket = |invocation| Ticket {
        run,
        generation: 1,
        invocation,
    };
    assert!(matches!(
        flow.tick(ticket(1), false, 5000, INTERPRETER_VERSION_V2)
            .await
            .unwrap(),
        Turn::Finalize
    ));
    assert!(matches!(
        flow.tick(ticket(2), true, 5000, INTERPRETER_VERSION_V2)
            .await
            .unwrap(),
        Turn::Done(_)
    ));
    let closed = json!(flow.schedule_history(&actor, ID, None).await.unwrap());
    assert_eq!(closed["slots"][0]["blockingRun"], json!(run));
    assert_eq!(closed["slots"][0]["blockingState"], "cancelled");
    assert!(closed["slots"][0].get("nextAction").is_none());
    clock(&db, &stamp, "2027-11-07T05:29:59Z").await;
    let folded = installed(State::Enabled, "01:30");
    let e = apply(&db, &folded, Some(d)).await.unwrap();
    let flow = start(&db, folded.clone(), log).await;
    clock(&db, &stamp, "2027-11-07T05:30:00Z").await;
    sweep(&flow).await.unwrap();
    clock(&db, &stamp, "2027-11-07T06:30:00Z").await;
    sweep(&flow).await.unwrap();
    let row = read
        .query_one(
            "SELECT scheduled_at,offset_seconds,run_id FROM flow_schedule_slots WHERE activation_id=$1",
            &[&e],
        )
        .await
        .unwrap();
    assert_eq!(
        row.get::<_, DateTime<Utc>>(0),
        "2027-11-07T05:30:00Z".parse::<DateTime<Utc>>().unwrap()
    );
    assert_eq!(row.get::<_, i32>(1), -14400);
    assert_eq!(
        read.query_one("SELECT count(*) FROM flow_runs", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
    assert!(
        read.query_one(
            "SELECT count(*) FROM flow_schedule_slots WHERE outcome='late'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
            > 0
    );
    // A completed cancellation frees the very next date on this same activation.
    let stopped: Uuid = row.get(2);
    let cancel = Command {
        action: Action::Cancel,
        command_id: Uuid::new_v4(),
        expected_revision: flow.status(&actor, stopped).await.unwrap().revision,
        reason_code: "requested".into(),
        report: None,
        send_again: false,
    };
    flow.command(&actor, stopped, &cancel).await.unwrap();
    for invocation in 1..=2 {
        let tick = Ticket {
            run: stopped,
            generation: 1,
            invocation,
        };
        flow.tick(tick, invocation == 2, 5000, INTERPRETER_VERSION_V2)
            .await
            .unwrap();
    }
    let ended = flow.status(&actor, stopped).await.unwrap();
    assert_eq!(ended.state, "cancelled");
    assert!(ended.receipt.is_some());
    clock(&db, &stamp, "2027-11-14T06:30:00Z").await;
    sweep(&flow).await.unwrap();
    sweep(&flow).await.unwrap();
    let history = json!(flow.schedule_history(&actor, ID, None).await.unwrap());
    let next = &history["slots"][0];
    assert_eq!(next["activationId"], json!(e));
    assert_eq!(next["localDate"], "2027-11-14");
    assert_eq!(next["outcome"], "admitted");
    assert!(next["runId"].is_string());
    assert_ne!(next["runId"], json!(stopped));
    assert_eq!(history["slots"][1]["runId"], json!(stopped));
    assert_eq!(
        flow.status(&actor, stopped).await.unwrap().receipt,
        ended.receipt
    );
    // More than one page of dates over both plans, using only the actual
    // database clock and sweeper. The exclusive boundary drops no slot.
    clock(&db, &stamp, "2028-07-01T00:00:00Z").await;
    sweep(&flow).await.unwrap();
    let first = flow.schedule_history(&actor, ID, None).await.unwrap();
    assert_eq!(first.slots.len(), PAGE);
    assert_eq!(first.slots[0].outcome, "late");
    assert_eq!(first.next_before, first.slots.last().map(|s| s.local_date));
    let second = flow
        .schedule_history(&actor, ID, first.next_before)
        .await
        .unwrap();
    assert!(!second.slots.is_empty() && second.next_before.is_none());
    let dates: Vec<_> = first
        .slots
        .iter()
        .chain(&second.slots)
        .map(|s| s.local_date)
        .collect();
    assert!(dates.windows(2).all(|pair| pair[0] > pair[1]));
    let expected = read
        .query_one(
            "SELECT count(*) FROM flow_schedule_slots WHERE schedule_id=$1",
            &[&ID],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(dates.len() as i64, expected);
    // Retiming leaves the open weekly occurrence on its original activation.
    let admitted: Uuid = serde_json::from_value(next["runId"].clone()).unwrap();
    let retired = installed(State::Retired, "02:30");
    let without = db.inspect_for(Some(retired.clone()), &[]).await.unwrap();
    assert_eq!(without.open, vec![admitted]);
    assert_eq!(without.blocked.len(), 1);
    assert_eq!(without.blocked[0].run, admitted);
    assert_eq!(without.blocked[0].reason, "prior-installation-mismatch");
    let package = retired.package();
    let f = db
        .activate_with_priors(
            package,
            &package.binding_revision().unwrap(),
            "calendar",
            Some(e),
            "operator",
            &[folded.clone() as Arc<dyn Plan>],
        )
        .await
        .unwrap();
    let kept = read
        .query_one(
            "SELECT activation_id,input FROM flow_runs WHERE run_id=$1 AND ended_at IS NULL",
            &[&admitted],
        )
        .await
        .unwrap();
    assert_eq!(kept.get::<_, Uuid>(0), e);
    assert_eq!(
        kept.get::<_, Value>(1),
        json!({"scheduledAt":"2027-11-14T06:30:00Z","localDate":"2027-11-14"})
    );
    assert!(apply(&db, &folded, Some(f)).await.is_err());
}

// SPDX-License-Identifier: Apache-2.0
//! Only exhausted, side-effect-free, unavailable requests have a failure route.
use super::scripted::work;
use super::*;

#[derive(Default)]
struct Partner {
    attempts: std::sync::Mutex<BTreeMap<uuid::Uuid, Vec<String>>>,
    started: tokio::sync::Notify,
}

#[async_trait]
impl Owner for Partner {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }
    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        acceptance: Option<&Acceptance>,
    ) -> Observation {
        assert_eq!(mode, Mode::Dispatch);
        assert!(acceptance.is_none());
        assert_eq!(request.operation, "directory.hours");
        {
            let mut calls = self.attempts.lock().unwrap();
            let same = calls.entry(request.run).or_default();
            let digest = digest(&json!(request)).unwrap();
            assert!(same.iter().all(|previous| previous == &digest));
            same.push(digest);
        }
        if request.call["values"]["period"] == "pm" {
            self.started.notify_one();
            return std::future::pending().await;
        }
        match request.call["values"]["district"].as_str().unwrap() {
            "east" => Observation::Unknown,
            "north" => Observation::Denied,
            "central" => Observation::Invalid,
            _ => panic!("unapproved district"),
        }
    }
}

#[tokio::test]
async fn read_failure_route_requires_exact_budget_and_transient_unavailability() {
    let db = Database::local(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap()
        .with_retention(
            serde_json::from_value(json!({"payloadSeconds":3600,"historySeconds":3600,
        "auditSeconds":86400,"backupSeconds":86400}))
            .unwrap(),
        );
    db.migrate_with(&[]).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(dir.path().join("audit.jsonl")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32]))
        .unwrap()
        .key_hasher();
    let project = registry_flow_core::load("../../products/flow/examples/district-hours").unwrap();
    let path = dir.path().join("package");
    let digest = project.build(&path).unwrap();
    let mut deployment = Deployment {
        institution: "office".into(),
        policy_revision: "approved".into(),
        roles: serde_json::from_value(json!({
            "enquirer":{"actorKind":"service","accessProfiles":{"flow":["intake"]}},
            "hours-reader":{"actorKind":"service","accessProfiles":{"partner":["hours"]}}
        }))
        .unwrap(),
        providers: BTreeMap::from([(
            "partner.hours".into(),
            project.plan.provider_digests["directory"].clone(),
        )]),
        bindings: BTreeMap::new(),
        schedules: BTreeMap::new(),
        event_sources: BTreeMap::new(),
    };
    assert!(matches!(
        InstalledPlan::verify(&path, &digest, deployment.clone()),
        Err(Error::Incompatible)
    ));
    deployment.bindings.insert(
        "directory.hours".into(),
        Binding {
            destination: "directory".into(),
            audience: "partner".into(),
            role: "hours-reader".into(),
            kind: Kind::Read,
            owner_expiry: false,
            maximum_attempts: 2,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 60,
            receipt_seconds: 3600,
            business_uniqueness: false,
        },
    );
    let plan = Arc::new(InstalledPlan::verify(&path, &digest, deployment).unwrap());
    let p = plan.package();
    db.activate(
        p,
        &p.binding_revision().unwrap(),
        "fixture",
        None,
        "operator",
    )
    .await
    .unwrap();
    let owner = Arc::new(Partner::default());
    let flow = Flow::open(
        db.clone(),
        "fixture",
        plan,
        vec![],
        owner.clone(),
        journal,
        keys,
    )
    .await
    .unwrap();
    let who = Principal {
        subject: "reader".into(),
        role: "enquirer".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn],
    };
    let ledger = db.protected_session().await.unwrap();
    for (district, reason) in [
        ("north", "authority-denied"),
        ("central", "invalid-evidence"),
        ("east", ""),
    ] {
        let run = flow
            .admit(
                &who,
                "opening",
                district,
                json!({"district":district,"period":"am"}),
                None,
            )
            .await
            .unwrap()
            .run;
        for i in [1, 2] {
            assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
        }
        let next = step(&flow, run, 3, false).await;
        assert_eq!(owner.attempts.lock().unwrap()[&run].len(), 1);
        let status = flow.status(&who, run).await.unwrap();
        assert!(status.outcome.is_none());
        if !reason.is_empty() {
            // The run remains held and the only remaining wake is its absolute
            // deadline. Turn::Blocked would lose that durable wake.
            assert_eq!(status.state, "blocked");
            let deadline_only: bool = ledger
                .query_one(
                    "SELECT r.due_at = x.deadline AND e.next_check IS NULL FROM flow_runs r
                 JOIN flow_execution x USING(run_id) JOIN flow_effects e USING(run_id)
                 WHERE run_id=$1",
                    &[&run],
                )
                .await
                .unwrap()
                .get(0);
            assert!(deadline_only && matches!(next, Turn::Wait(_)));
            assert_eq!(status.reason.as_deref(), Some(reason));
            continue;
        }
        let Turn::Wait(ms) = next else {
            panic!("must wait for the frozen retry delay")
        };
        tokio::time::sleep(std::time::Duration::from_millis(ms + 10)).await;
        assert!(matches!(step(&flow, run, 4, false).await, Turn::Continue));
        assert!(matches!(step(&flow, run, 5, false).await, Turn::Finalize));
        step(&flow, run, 6, true).await;
        assert_eq!(owner.attempts.lock().unwrap()[&run].len(), 2);
        assert_eq!(
            flow.status(&who, run).await.unwrap().outcome.as_deref(),
            Some("follow_up")
        );
        let row = ledger
            .query_one(
                "SELECT disposition, output, evidence FROM flow_effects WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), "not-checked");
        assert_eq!(row.get::<_, Value>(1), json!({"status":"not-checked"}));
        assert_eq!(
            row.get::<_, Value>(2),
            json!({"possibleDisclosure":true,"attempts":2})
        );
    }

    // Lose the worker after each durable dispatch, before any observation.
    // Replaying the same ticket must never look up a receipt for a plain read.
    let run = flow
        .admit(
            &who,
            "opening",
            "interrupted",
            json!({"district":"east","period":"pm"}),
            None,
        )
        .await
        .unwrap()
        .run;
    assert!(matches!(step(&flow, run, 1, false).await, Turn::Continue));
    for (attempt, ticket) in [(1_i16, 2), (2, 4)] {
        tokio::select! {
            _ = owner.started.notified() => {}
            _ = step(&flow, run, ticket, false) => panic!("expected a pending read"),
        }
        // Advance only the outstanding lease and its scheduled wake.
        let n = ledger
            .execute(
                "UPDATE flow_effects SET leased_until=now(),next_check=now()
             WHERE run_id=$1 AND phase='reserved' AND attempts=$2 AND leased_until IS NOT NULL",
                &[&run, &attempt],
            )
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert!(matches!(
            step(&flow, run, ticket, false).await,
            Turn::Continue
        ));
        assert_eq!(owner.attempts.lock().unwrap()[&run].len(), attempt as usize);
        let Turn::Wait(ms) = step(&flow, run, ticket + 1, false).await else {
            panic!("expected the retry delay or absolute deadline")
        };
        if attempt == 1 {
            assert!((1..=1000).contains(&ms));
            tokio::time::sleep(std::time::Duration::from_millis(ms + 10)).await;
        }
    }
    let status = flow.status(&who, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("attempt-budget"));
    assert!(status.outcome.is_none());
    let row = ledger
        .query_one(
            "SELECT attempts, next_check IS NULL AND leased_until IS NULL
             AND disposition IS NULL AND evidence IS NULL FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i16>(0), 2);
    assert!(row.get::<_, bool>(1));
}

#[derive(Default)]
struct ParallelReads {
    filing: bool,
    calls: std::sync::Mutex<BTreeMap<String, Vec<String>>>,
    in_flight: tokio::sync::Notify,
    exhaust: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl Owner for ParallelReads {
    async fn permits(&self, request: &Invocation) -> bool {
        request.operation == "office.check"
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        assert!(accepted.is_none());
        if mode == Mode::Lookup && request.call["evidence"] == "reviewed" {
            return Observation::Unknown; // No durable receipt on a synchronous read.
        }
        assert_eq!(mode, Mode::Dispatch);
        let name = request.protected["step"].as_str().unwrap();
        let record = || Observation::Confirmed {
            evidence: json!({"key":request.operation_key}),
            output: if self.filing {
                json!({"status":"known","applicant":"party-1","filing":"filing-1"})
            } else {
                json!({"status":"known"})
            },
            completed_at: None,
        };
        if name == "load" {
            return record();
        }
        let first = {
            let mut calls = self.calls.lock().unwrap();
            let attempts = calls.entry(name.to_string()).or_default();
            attempts.push(digest(&json!(request)).unwrap());
            attempts.len() == 1
        };
        match (name, first) {
            ("a", true) => {
                self.in_flight.notify_one();
                std::future::pending().await
            }
            ("b", true) => Observation::Unknown,
            ("a", false) if self.exhaust.load(std::sync::atomic::Ordering::SeqCst) => {
                Observation::Unknown
            }
            ("a" | "b", false) if request.call["evidence"] == "reviewed" => {
                Observation::Confirmed {
                    evidence: json!({"key":request.operation_key}),
                    output: json!({"status":"not-established"}),
                    completed_at: None,
                }
            }
            ("a" | "b", false) => record(),
            _ => panic!("unexpected read"),
        }
    }
}

#[tokio::test]
async fn interrupted_and_unavailable_reads_can_each_retry_their_original_request() {
    let owner = Arc::new(ParallelReads::default());
    let (flow, caller, _dir) = customer_fixture(
        owner.clone(),
        false,
        fair_lookup::parallel(false, &["a", "b"]),
    )
    .await;
    let ledger = flow.db.protected_session().await.unwrap();
    for case in ["a", "b", "exhaust"] {
        let first = if case == "exhaust" { "b" } else { case };
        owner
            .exhaust
            .store(case == "exhaust", std::sync::atomic::Ordering::SeqCst);
        owner.calls.lock().unwrap().clear();
        let run = flow
            .admit(&caller, "accept", case, json!({"finding":"blocked"}), None)
            .await
            .unwrap()
            .run;
        assert!(matches!(step(&flow, run, 1, false).await, Turn::Continue));
        tokio::select! {
            _ = owner.in_flight.notified() => {}
            _ = step(&flow, run, 2, false) => panic!("expected an interrupted read"),
        }
        assert!(matches!(step(&flow, run, 3, false).await, Turn::Continue));
        assert_eq!(
            ledger
                .execute(
                    "UPDATE flow_effects SET leased_until=now(),next_check=now()
            WHERE run_id=$1 AND leased_until IS NOT NULL AND attempts=1",
                    &[&run]
                )
                .await
                .unwrap(),
            1
        );
        assert!(matches!(step(&flow, run, 2, false).await, Turn::Continue));
        let Turn::Wait(ms) = step(&flow, run, 4, false).await else {
            panic!("must keep the retry delay")
        };
        assert!(
            (1..=2000).contains(&ms),
            "independent retries parked for {ms}ms"
        );
        // Exercise both orders without moving either retry earlier.
        assert_eq!(ledger.execute("UPDATE flow_effects SET next_check=next_check+interval '250 milliseconds'
            WHERE run_id=$1 AND request #>> '{protected,step}'<>$2 AND phase='retryable' AND attempts=1",
            &[&run,&first]).await.unwrap(),1);
        tokio::time::sleep(std::time::Duration::from_millis(2400)).await;
        assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
        assert_eq!(owner.calls.lock().unwrap()[first].len(), 2);
        assert!(matches!(step(&flow, run, 6, false).await, Turn::Continue));
        if case == "exhaust" {
            assert!(matches!(step(&flow, run, 7, false).await, Turn::Wait(_)));
            // An ordinary wake cannot give a spent read another attempt.
            assert!(matches!(step(&flow, run, 8, false).await, Turn::Wait(_)));
            assert_eq!(
                flow.status(&caller, run).await.unwrap().reason.as_deref(),
                Some("attempt-budget")
            );
            assert_eq!(owner.calls.lock().unwrap()["a"].len(), 2);
            // Only the unfinished read gets its approved attempts again.
            command(&flow, &caller, run, Action::Reconcile).await;
            assert!(matches!(step(&flow, run, 9, false).await, Turn::Continue));
            assert_eq!(owner.calls.lock().unwrap()["a"].len(), 3);
            assert!(matches!(work(&flow, run, &mut 10).await, Turn::Wait(_)));
            assert_eq!(
                flow.status(&caller, run).await.unwrap().reason.as_deref(),
                Some("attempt-budget")
            );
            assert_eq!(
                ledger
                    .query_one(
                        "SELECT request #>> '{protected,step}' FROM flow_effects
                WHERE run_id=$1 AND attempts=2 AND disposition='committed'",
                        &[&run]
                    )
                    .await
                    .unwrap()
                    .get::<_, &str>(0),
                "b"
            );
            let calls = owner.calls.lock().unwrap();
            assert_eq!(calls["a"].len(), 4);
            assert_eq!(calls["b"].len(), 2);
            for requests in calls.values() {
                assert!(requests.iter().all(|request| request == &requests[0]));
            }
            continue;
        }
        assert!(matches!(step(&flow, run, 7, false).await, Turn::Finalize));
        assert!(matches!(step(&flow, run, 8, true).await, Turn::Done(_)));
        assert_eq!(
            flow.status(&caller, run).await.unwrap().outcome.as_deref(),
            Some("referred")
        );
        for calls in owner.calls.lock().unwrap().values() {
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0], calls[1]);
        }
    }
}

#[derive(Default)]
struct Booking {
    sent: std::sync::Mutex<BTreeMap<uuid::Uuid, String>>,
    calls: std::sync::Mutex<Vec<Mode>>,
    denied: std::sync::atomic::AtomicBool,
    pause: bool,
    in_flight: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait]
impl Owner for Booking {
    async fn permits(&self, request: &Invocation) -> bool {
        request.operation == "inspection.book"
            && !self.denied.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        assert!(accepted.is_none());
        self.calls.lock().unwrap().push(mode);
        {
            let mut sent = self.sent.lock().unwrap();
            if mode == Mode::Dispatch {
                assert!(sent.insert(r.run, r.operation_key.clone()).is_none());
                if !self.pause {
                    return Observation::Unknown;
                }
                assert_eq!(r.protected["dispatchAttempt"], 1);
            } else {
                assert_eq!(sent[&r.run], r.operation_key);
            }
        }
        if self.pause {
            self.in_flight.notify_one();
            self.release.notified().await;
        }
        match r.call["values"]["applicationRef"].as_str().unwrap() {
            "absent" => Observation::NoReceipt,
            "unavailable" => Observation::Unknown,
            "pending" => Observation::Pending,
            _ => Observation::Confirmed {
                evidence: json!({"key":r.operation_key,"receipt":"same-booking"}),
                output: json!({"status":"booked","visit":"visit-1"}),
                completed_at: None,
            },
        }
    }
}

pub(super) async fn booking_fixture(
    owner: Arc<dyn Owner>,
    manual: bool,
) -> (Flow, Principal, tempfile::TempDir) {
    let source =
        registry_flow_core::load("../../products/flow/integration/direct_booking").unwrap();
    let mut files = source.sources().clone();
    if manual {
        let bytes = files
            .get_mut("contracts/providers/partner.inspection.json")
            .unwrap();
        let mut export: Value = serde_json::from_slice(bytes).unwrap();
        let recovery = &mut export["operations"]["book"][0]["recovery"];
        recovery["method"] = json!("reconcile");
        recovery["protection"] = json!("none");
        recovery["settlement"] = json!("manual");
        recovery["maximumAttempts"] = json!(1);
        *bytes = serde_json::to_vec(&export).unwrap();
    }
    worker_fixture(
        owner,
        files,
        "counter-intake",
        "inspection.book",
        Binding {
            destination: "district".into(),
            audience: "partner".into(),
            role: "booking-worker".into(),
            kind: Kind::Other,
            owner_expiry: false,
            maximum_attempts: if manual { 1 } else { 2 },
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 90,
            receipt_seconds: 300,
            business_uniqueness: !manual,
        },
    )
    .await
}

pub(super) async fn admit_booking(flow: &Flow, caller: &Principal, key: &str) -> uuid::Uuid {
    let run = flow
        .admit(
            caller,
            "booking",
            key,
            json!({"applicationRef":key,"privateTag":"local-only"}),
            None,
        )
        .await
        .unwrap()
        .run;
    assert!(matches!(step(flow, run, 1, false).await, Turn::Continue));
    run
}

async fn lose_booking(flow: &Flow, caller: &Principal, key: &str) -> uuid::Uuid {
    let run = admit_booking(flow, caller, key).await;
    assert!(matches!(step(flow, run, 2, false).await, Turn::Continue));
    run
}

#[tokio::test]
async fn late_booking_proof_clears_only_the_matching_expiry_and_never_resends() {
    let owner = Arc::new(Booking::default());
    let (flow, caller, _dir) = booking_fixture(owner.clone(), false).await;
    let ledger = flow.db.protected_session().await.unwrap();
    for case in ["absent", "pending", "stopped", "booked"] {
        owner.calls.lock().unwrap().clear();
        let run = lose_booking(&flow, &caller, case).await;
        // The 90s send window and 300s evidence period have both ended.
        // The operator's check can still settle the original request.
        let cutoff: chrono::DateTime<Utc> = ledger.query_one("UPDATE flow_effects SET
            reserved_at=reserved_at-interval '301 seconds',first_handed_at=first_handed_at-interval '301 seconds',
            next_check=next_check-interval '301 seconds',recovery_until=recovery_until-interval '301 seconds'
            WHERE run_id=$1 AND attempts=1 RETURNING recovery_until", &[&run]).await.unwrap().get(0);
        assert!(matches!(step(&flow, run, 3, false).await, Turn::Continue));
        assert!(matches!(step(&flow, run, 4, false).await, Turn::Wait(_)));
        if case == "stopped" {
            command(&flow, &caller, run, Action::Cancel).await;
        }
        command(&flow, &caller, run, Action::Reconcile).await;
        assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
        assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
        let next = step(&flow, run, 6, false).await;
        let row = ledger
            .query_one(
                "SELECT attempts,recovery_until,evidence,reason FROM flow_effects WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i16>(0), 1);
        assert_eq!(row.get::<_, chrono::DateTime<Utc>>(1), cutoff);
        assert_eq!(
            *owner.calls.lock().unwrap(),
            [
                Mode::Dispatch,
                if case == "stopped" {
                    Mode::Close
                } else {
                    Mode::Lookup
                }
            ]
        );
        if matches!(case, "absent" | "pending") {
            assert_eq!(row.get::<_, &str>(3), "recovery-expired");
            assert!(matches!(next, Turn::Wait(_)));
            continue;
        }
        assert_eq!(row.get::<_, Value>(2)["receipt"], "same-booking");
        let checkpoint: registry_flow_core::Execution = serde_json::from_value(
            ledger
                .query_one("SELECT state FROM flow_execution WHERE run_id=$1", &[&run])
                .await
                .unwrap()
                .get(0),
        )
        .unwrap();
        assert!(checkpoint.holds.is_empty());
        assert!(
            matches!(next, Turn::Finalize),
            "verified booking remained held"
        );
        let done = step(&flow, run, 7, true).await;
        assert!(matches!(done, Turn::Done(_)));
        assert_eq!(json!(done), json!(step(&flow, run, 7, true).await));
        let status = flow.status(&caller, run).await.unwrap();
        assert_eq!(
            status.outcome.as_deref(),
            Some(if case == "stopped" {
                "cancelled"
            } else {
                "booked"
            })
        );
        assert!(status.receipt.is_some());
    }
}

#[tokio::test]
async fn restored_first_dispatch_settles_only_its_own_recheck_after_takeover() {
    use std::sync::atomic::Ordering;
    let owner = Arc::new(Booking {
        pause: true,
        ..Default::default()
    });
    let (flow, caller, _dir) = booking_fixture(owner.clone(), false).await;
    let mut db = flow.db.protected_session().await.unwrap();
    for case in [
        "lookup-first",
        "dispatch-first",
        "denied",
        "ordinary-denied",
        "superseded",
        "superseded-before-lease",
        "superseded-after-lease",
    ] {
        owner.calls.lock().unwrap().clear();
        let run = if case == "ordinary-denied" {
            admit_booking(&flow, &caller, case).await
        } else {
            owner.denied.store(true, Ordering::SeqCst);
            let run = lose_booking(&flow, &caller, case).await;
            assert!(matches!(step(&flow, run, 3, false).await, Turn::Wait(_)));
            assert_eq!(
                flow.status(&caller, run).await.unwrap().reason.as_deref(),
                Some("authority-denied")
            );
            assert!(owner.calls.lock().unwrap().is_empty());
            owner.denied.store(false, Ordering::SeqCst);
            command(&flow, &caller, run, Action::Reconcile).await;
            run
        };
        let dispatch = step(&flow, run, 4, false);
        tokio::pin!(dispatch);
        tokio::select! {
            _ = owner.in_flight.notified() => {},
            _ = &mut dispatch => panic!("expected the first dispatch"),
        }
        // Only the lease and its appointment expire in this disposable ledger.
        let expire = || async {
            assert_eq!(
                db.execute(
                    "UPDATE flow_effects SET leased_until=now(), next_check=now()
                     WHERE run_id=$1 AND phase='reserved' AND attempts=1 AND leased_until IS NOT NULL",
                    &[&run],
                ).await.unwrap(), 1);
        };
        expire().await;
        let replaced_lookup = case == "superseded-after-lease";
        let old_lookup = step(&flow, run, 5, false);
        tokio::pin!(old_lookup);
        if replaced_lookup {
            tokio::select! {
                _ = owner.in_flight.notified() => {},
                _ = &mut old_lookup => panic!("expected a lookup before generation change"),
            }
            expire().await;
        }
        let denied = matches!(case, "denied" | "ordinary-denied");
        let superseded = case.starts_with("superseded");
        if denied {
            owner.denied.store(true, Ordering::SeqCst);
            assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
        } else if superseded {
            let revision = flow.status(&caller, run).await.unwrap().revision;
            let tx = db.transaction().await.unwrap();
            let old = Ticket {
                run,
                generation: 1,
                invocation: 5,
            };
            assert!(engine::interrupt(&tx, old, revision, true).await.unwrap());
            tx.commit().await.unwrap();
            command(&flow, &caller, run, Action::Reconcile).await;
        }
        let generation = if superseded { 2 } else { 1 };
        let tick = |invocation, finalize| {
            flow.tick(
                Ticket {
                    run,
                    generation,
                    invocation,
                },
                finalize,
                5000,
                INTERPRETER_VERSION_V2,
            )
        };
        let settled = || async {
            let row = db.query_one(
                "SELECT e.step,e.attempts,e.disposition,x.state,
                 (SELECT count(*) FROM flow_audit_intents WHERE run_id=$1 AND action='owner-confirmed')
                 FROM flow_effects e JOIN flow_execution x USING (run_id) WHERE run_id=$1",
                &[&run],
            ).await.unwrap();
            let state: registry_flow_core::Execution = serde_json::from_value(row.get(3)).unwrap();
            assert_eq!(row.get::<_, i16>(1), 1);
            let committed = row.get::<_, Option<&str>>(2) == Some("committed");
            assert_eq!(row.get::<_, i64>(4), i64::from(committed));
            let key = row.get::<_, &str>(0);
            let held = state
                .holds
                .get(key)
                .is_some_and(|h| h.contains("authority-denied"));
            assert_ne!(committed, held, "proof and hold diverged for {case}");
            committed
        };
        let lookup = tick(6, false);
        tokio::pin!(lookup);
        let later_lookup = denied || replaced_lookup || case == "superseded-before-lease";
        if !later_lookup {
            tokio::select! {
                _ = owner.in_flight.notified() => {},
                _ = &mut lookup => panic!("expected a takeover lookup"),
            }
        }
        assert!(!settled().await);
        owner.release.notify_waiters();
        if case == "lookup-first" {
            assert!(matches!((&mut lookup).await.unwrap(), Turn::Continue));
            assert!(settled().await);
        }
        let reply = dispatch.await;
        assert!(matches!(
            (superseded, reply),
            (true, Turn::Fenced) | (false, Turn::Continue)
        ));
        assert_eq!(settled().await, !denied && !superseded, "{case}");
        if replaced_lookup {
            assert!(matches!(old_lookup.await, Turn::Fenced));
            assert!(!settled().await, "a superseded lookup released the hold");
        }
        if denied {
            owner.denied.store(false, Ordering::SeqCst);
            command(&flow, &caller, run, Action::Reconcile).await;
        }
        if later_lookup {
            tokio::select! {
                _ = owner.in_flight.notified() => {},
                _ = &mut lookup => panic!("expected the authorized lookup after {case}"),
            }
            owner.release.notify_one();
        }
        if case != "lookup-first" {
            assert!(matches!(lookup.await.unwrap(), Turn::Continue));
        }
        assert!(settled().await);
        assert!(matches!(tick(7, false).await.unwrap(), Turn::Finalize));
        assert!(matches!(tick(8, true).await.unwrap(), Turn::Done(_)));
        assert_eq!(
            flow.status(&caller, run).await.unwrap().outcome.as_deref(),
            Some("booked")
        );
        let calls = owner.calls.lock().unwrap();
        assert_eq!(calls.len(), 2 + usize::from(replaced_lookup));
        assert_eq!(calls[0], Mode::Dispatch);
        assert!(calls[1..].iter().all(|m| *m == Mode::Lookup));
    }
}

#[tokio::test]
async fn stopped_manual_booking_without_a_close_operation_parks() {
    let owner = Arc::new(Booking::default());
    let (flow, caller, _dir) = booking_fixture(owner.clone(), true).await;
    let run = lose_booking(&flow, &caller, "manual").await;
    command(&flow, &caller, run, Action::Cancel).await;
    let mut tick = 3;
    while tick < 6 && matches!(step(&flow, run, tick, false).await, Turn::Continue) {
        tick += 1;
    }
    assert!(tick < 6);
    let answer = order(&flow, &caller, run, Action::Reconcile, false).await;
    assert!(matches!(answer, Err(Error::NothingToAsk(_))));
    assert!(matches!(
        step(&flow, run, tick + 1, false).await,
        Turn::Blocked
    ));
    // Every sweep still names it to the operator.
    let engine = engine::Engine::start(flow.clone(), std::time::Duration::from_secs(3600))
        .await
        .unwrap();
    for _ in 0..2 {
        assert_eq!(engine.sweep().await.unwrap().unsettled, 1);
    }
    // A record that cannot be read hides neither itself nor the others.
    let ledger = flow.db.protected_session().await.unwrap();
    let second = lose_booking(&flow, &caller, "damaged").await;
    ledger
        .execute(
            "UPDATE flow_effects SET request_digest='sha256:damaged' WHERE run_id=$1",
            &[&second],
        )
        .await
        .unwrap();
    for _ in 0..2 {
        let report = engine.sweep().await.unwrap();
        assert_eq!((report.unsettled, report.unavailable), (2, 0));
    }
    engine.stop().await.unwrap();
    assert_eq!(*owner.calls.lock().unwrap(), [Mode::Dispatch; 2]);
    assert!(flow.status(&caller, run).await.unwrap().receipt.is_none());
}

#[tokio::test]
async fn supervisor_distinguishes_scheduled_lookups_from_parked_uncertainty() {
    let owner = Arc::new(Booking::default());
    let (flow, mut caller, _dir) = booking_fixture(owner.clone(), false).await;
    caller.permissions.push(Permission::ReadAll);
    let run = lose_booking(&flow, &caller, "absent").await;
    let db = flow.db.protected_session().await.unwrap();
    // Keep the automatic check in the future throughout this comparison. The
    // partner approved two sends, and none of them is left.
    db.execute(
        "UPDATE flow_effects SET next_check=clock_timestamp()+interval '30 seconds',attempts=2
        WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    let action = |status: Status| {
        status
            .occurrences
            .unwrap()
            .details
            .into_values()
            .next()
            .unwrap()
            .next_action
    };
    assert!(matches!(step(&flow, run, 3, false).await, Turn::Wait(_)));
    let scheduled = flow.status(&caller, run).await.unwrap();
    assert_eq!(scheduled.state, "waiting");
    assert_eq!(scheduled.next_action.as_deref(), Some("await-owner"));
    assert!(matches!(
        action(scheduled),
        Some(OccurrenceAction::AwaitLookup)
    ));
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(matches!(
        action(flow.status(&caller, run).await.unwrap()),
        Some(OccurrenceAction::AwaitLookup)
    ));
    assert!(matches!(step(&flow, run, 4, false).await, Turn::Continue));
    assert!(matches!(step(&flow, run, 5, false).await, Turn::Wait(_)));
    let parked = flow.status(&caller, run).await.unwrap();
    assert_eq!(parked.state, "blocked");
    assert_eq!(parked.next_action.as_deref(), Some("operator-reconcile"));
    assert!(matches!(action(parked), Some(OccurrenceAction::Reconcile)));
    caller.permissions.retain(|p| *p != Permission::Reconcile);
    assert!(matches!(
        action(flow.status(&caller, run).await.unwrap()),
        Some(OccurrenceAction::AwaitOperator)
    ));
    assert_eq!(*owner.calls.lock().unwrap(), [Mode::Dispatch, Mode::Lookup]);
}

#[tokio::test]
async fn explicit_unavailable_lookup_parks_while_verified_pending_stays_scheduled() {
    let owner = Arc::new(Booking::default());
    let (flow, caller, _dir) = booking_fixture(owner.clone(), false).await;
    let db = flow.db.protected_session().await.unwrap();
    for case in ["unavailable", "pending"] {
        owner.calls.lock().unwrap().clear();
        let run = lose_booking(&flow, &caller, case).await;
        // No send is left, so the answer cannot lead to another one.
        db.execute(
            "UPDATE flow_effects SET attempts=2 WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
        command(&flow, &caller, run, Action::Reconcile).await;
        assert!(matches!(step(&flow, run, 3, false).await, Turn::Continue));
        let record = db
            .query_one(
                "SELECT reason,next_check IS NOT NULL,attempts FROM flow_effects WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(record.get::<_, i16>(2), 2);
        assert_eq!(record.get::<_, bool>(1), case == "pending");
        if case == "unavailable" {
            assert_eq!(record.get::<_, &str>(0), "owner-unavailable");
            let count = || async {
                db.query_one(
                    "SELECT count(*) FROM flow_audit_intents WHERE run_id=$1",
                    &[&run],
                )
                .await
                .unwrap()
                .get::<_, i64>(0)
            };
            let parked = count().await;
            for i in 4..=7 {
                assert!(matches!(step(&flow, run, i, false).await, Turn::Wait(_)));
            }
            assert_eq!(count().await, parked);
        }
        assert_eq!(*owner.calls.lock().unwrap(), [Mode::Dispatch, Mode::Lookup]);
    }
}

/// The partner may take a second send, so the case goes on by itself while the
/// partner is away. It stops for a person when the time for that is over.
#[tokio::test]
async fn an_order_to_check_does_not_stop_a_retry_that_goes_on_by_itself() {
    let owner = Arc::new(Booking::default());
    let (flow, caller, _dir) = booking_fixture(owner.clone(), false).await;
    let db = flow.db.protected_session().await.unwrap();
    let run = lose_booking(&flow, &caller, "unavailable").await;
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(matches!(step(&flow, run, 3, false).await, Turn::Continue));
    assert_eq!(*owner.calls.lock().unwrap(), [Mode::Dispatch, Mode::Lookup]);
    assert!(matches!(step(&flow, run, 4, false).await, Turn::Wait(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "waiting");
    let planned: bool = db
        .query_one(
            "SELECT next_check IS NOT NULL FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert!(planned);
    db.execute(
        "UPDATE flow_effects SET first_handed_at=first_handed_at-interval '100 seconds',
         next_check=next_check-interval '100 seconds',recovery_until=recovery_until-interval '100 seconds'
         WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    for tick in 5..=7 {
        step(&flow, run, tick, false).await;
    }
    let calls = [Mode::Dispatch, Mode::Lookup, Mode::Lookup];
    assert_eq!(*owner.calls.lock().unwrap(), calls);
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "waiting");
    // The partner stays away for the rest of the evidence period.
    assert_eq!(db.execute(
        "UPDATE flow_effects SET first_handed_at=first_handed_at-interval '201 seconds',
         next_check=next_check-interval '201 seconds',recovery_until=recovery_until-interval '201 seconds'
         WHERE run_id=$1 AND next_check>clock_timestamp() AND recovery_until<clock_timestamp()",
        &[&run],
    ).await.unwrap(),1);
    for tick in 8..=10 {
        step(&flow, run, tick, false).await;
    }
    assert_eq!(*owner.calls.lock().unwrap(), calls);
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "blocked");
    assert_eq!(status.reason.as_deref(), Some("recovery-expired"));
}

/// Nobody can ask this partner about a key, and it takes one send. Nothing
/// happens by itself, so the case does not say that it waits.
#[tokio::test]
async fn an_uncertain_call_to_a_partner_that_cannot_be_asked_is_parked() {
    let owner = Arc::new(Booking::default());
    let (flow, mut caller, _dir) = booking_fixture(owner.clone(), true).await;
    caller.permissions.push(Permission::ReadAll);
    let run = lose_booking(&flow, &caller, "manual").await;
    let mut tick = 3;
    work(&flow, run, &mut tick).await;
    for _ in 0..2 {
        let status = flow.status(&caller, run).await.unwrap();
        assert_eq!(status.state, "blocked");
        assert_eq!(status.reason.as_deref(), Some("unknown"));
        // Only a person can judge the outcome, once the window is over.
        assert_eq!(
            status.next_action.as_deref(),
            Some("operator-close-unverified")
        );
        let from = status.action_from.unwrap();
        assert!(from > Utc::now());
        let mut details = status.occurrences.unwrap().details.into_values();
        assert_eq!(Some(from), details.next().unwrap().cutoff);
        let answer = order(&flow, &caller, run, Action::Reconcile, false).await;
        assert!(matches!(answer, Err(Error::NothingToAsk(_))));
    }
    work(&flow, run, &mut tick).await;
    assert_eq!(*owner.calls.lock().unwrap(), [Mode::Dispatch]);
}

#[tokio::test]
async fn independent_evidence_reads_keep_their_original_retry_budget() {
    let mut files = fair_lookup::parallel(false, &["a", "b"]);
    let mut export: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let load = &mut export["operations"]["check"][0];
    for field in ["applicant", "filing"] {
        load["outputs"][field] = json!({"type":"reference","basis":"confirmed"});
    }
    let policy = load["recovery"].clone();
    export["operations"]["check"].as_array_mut().unwrap().push(json!({
        "activity":"check-evidence","recipient":"authority","purpose":"eligibility",
        "settings":{"evidence":"reviewed"},"inputs":{},"origins":{},
        "requires":[
            {"group":"record","provider":"desk.incoming","operation":"check","field":"filing"},
            {"group":"record","provider":"desk.incoming","operation":"check","field":"applicant"}
        ],
        "evidence":{"profile":"reviewed","audience":"urn:example:recipient",
            "issuer":"urn:example:issuer","purpose":"eligibility","maximumAgeSeconds":120,
            "statusPolicy":"not-checked","source":"record","applicant":"applicant",
            "filing":"filing","answerType":"boolean","verifier":"approved"},
        "outputs":{"status":{"type":"code","basis":"confirmed","codes":["verified","not-established"]},
            "answer":{"type":"boolean","on":["verified"],"basis":"confirmed"},
            "verifiedAt":{"type":"instant","on":["verified"],"basis":"confirmed"},
            "usableUntil":{"type":"instant","on":["verified"],"basis":"confirmed"}},
        "recovery":policy
    }));
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&export).unwrap(),
    );
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml=std::str::from_utf8(xml).unwrap()
        .replacen(r#"<flow:call ref="office.check">
            <flow:input name="finding" from="start.finding"/>"#,r#"<flow:call ref="office.check" evidence="reviewed">
            <flow:source role="record" step="load"/>"#,1)
        .replace(r#"sourceRef="a" targetRef="join"/>"#,r#"sourceRef="a" targetRef="result"/>
          <exclusiveGateway id="result"/><exclusiveGateway id="seen" gatewayDirection="Converging"/>
          <sequenceFlow id="verified" sourceRef="result" targetRef="seen">
            <conditionExpression xsi:type="bpmn:tFormalExpression">a.status = "verified"</conditionExpression>
          </sequenceFlow>
          <sequenceFlow id="missing" sourceRef="result" targetRef="seen">
            <conditionExpression xsi:type="bpmn:tFormalExpression">a.status = "not-established"</conditionExpression>
          </sequenceFlow>
          <sequenceFlow id="finish_a" sourceRef="seen" targetRef="join"/>"#)
        .replace(r#"targetRef="fork"/>"#,r#"targetRef="load"/>
          <serviceTask id="load"><extensionElements><flow:call ref="office.check">
            <flow:input name="finding" from="start.finding"/>
          </flow:call></extensionElements></serviceTask>
          <sequenceFlow id="loaded" sourceRef="load" targetRef="fork"/>"#).into_bytes();
    let owner = Arc::new(ParallelReads {
        filing: true,
        ..Default::default()
    });
    let (flow, caller, _dir) = customer_fixture(owner.clone(), false, files).await;
    let db = flow.db.protected_session().await.unwrap();
    let run = flow
        .admit(
            &caller,
            "accept",
            "evidence",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    for i in 1..=3 {
        assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
    }
    tokio::select! {
        _ = owner.in_flight.notified() => {}
        _ = step(&flow,run,4,false) => panic!("expected an interrupted Evidence read"),
    }
    assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET leased_until=now(),next_check=now()
       WHERE run_id=$1 AND leased_until IS NOT NULL AND attempts=1",
            &[&run]
        )
        .await
        .unwrap(),
        1
    );
    assert!(matches!(step(&flow, run, 4, false).await, Turn::Continue));
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET next_check=now()
       WHERE run_id=$1 AND phase='retryable' AND attempts=1",
            &[&run]
        )
        .await
        .unwrap(),
        2
    );
    for i in 6..=7 {
        assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
    }
    assert!(matches!(step(&flow, run, 8, false).await, Turn::Finalize));
    assert!(matches!(step(&flow, run, 9, true).await, Turn::Done(_)));
    let reads = owner.calls.lock().unwrap();
    assert_eq!(reads.len(), 2);
    for attempts in reads.values() {
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0], attempts[1]);
    }
}

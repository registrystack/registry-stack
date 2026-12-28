// SPDX-License-Identifier: Apache-2.0
//! Only exhausted, side-effect-free, unavailable requests have a failure route.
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

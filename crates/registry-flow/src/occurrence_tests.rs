// SPDX-License-Identifier: Apache-2.0
//! Reproduce two independent blockers in the original worker on a disposable ledger.
//! The plan wrapper lets the old evaluator see only its own replies. Without it
//! v1 rejects the unconsumed second reply before reconstructing the request.
use crate::{
    engine::{Ticket, Turn},
    model::digest,
    *,
};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
use registry_platform_posture::Posture;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

struct Fixture(InstalledPlan);
impl Plan for Fixture {
    fn package(&self) -> &Package {
        self.0.package()
    }
    fn authorize(&self, t: &str, r: &str) -> Result<()> {
        self.0.authorize(t, r)
    }
    fn validate_admission(&self, t: &str, r: &str, i: &Value) -> Result<()> {
        self.0.validate_admission(t, r, i)
    }
    fn advance(&self, t: &str, i: &Value, replies: &BTreeMap<String, Value>) -> Result<Advance> {
        let mut own = replies.clone();
        own.remove("sibling");
        self.0.advance(t, i, &own)
    }
}
#[async_trait]
impl Owner for Fixture {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }
    async fn observe(&self, r: &Invocation, mode: Mode, _: Option<&Acceptance>) -> Observation {
        match (r.step.as_str(), mode) {
            ("read", Mode::Dispatch) => Observation::Confirmed {
                output: json!({"status":"current","application":"scope","initiator":"synthetic",
                    "venue":"Hall","day":"2027-05-04","socialLevel":3}),
                evidence: json!({"revision":2}),
                completed_at: None,
            },
            ("review", Mode::Dispatch) => {
                let now = Utc::now();
                Observation::Accepted(Acceptance {
                    binding: json!({"key":r.operation_key}),
                    created_at: now,
                    due_at: Some(now + Duration::days(30)),
                    available_until: now + Duration::days(31),
                })
            }
            ("review", Mode::Lookup) => Observation::Pending,
            _ => panic!("unexpected delivery"),
        }
    }
}

#[tokio::test]
async fn independent_pending_and_frozen_proofs() {
    let url =
        std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated fresh PostgreSQL 17 database");
    let db = Database::local(&url).await.unwrap().with_retention(
        serde_json::from_value(json!({
            "payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400
        }))
        .unwrap(),
    );
    db.migrate_with(&[]).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(&dir.path().join("audit.jsonl")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![9; 32]))
        .unwrap()
        .key_hasher();
    let plan = Arc::new(Fixture(
        test_support::permit("1", "event_permits", "permit_issue", "register", false).unwrap(),
    ));
    let package = plan.package();
    db.activate(
        package,
        &package.binding_revision().unwrap(),
        "fixture",
        None,
        "operator",
    )
    .await
    .unwrap();
    let flow = Flow::open(
        db.clone(),
        "fixture",
        plan.clone(),
        vec![],
        plan,
        journal,
        keys,
    )
    .await
    .unwrap();
    let user = Principal {
        subject: "synthetic-clerk".into(),
        role: "source:test-source".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn],
    };
    let mut reasons = vec![];
    for phase in ["reserved", "confirmed"] {
        let run = flow
            .admit(
                &user,
                "permit_issue",
                phase,
                json!({"recordId":"scope","revision":2}),
                None,
            )
            .await
            .unwrap()
            .run;
        let ticket = |invocation| Ticket {
            run,
            generation: 1,
            invocation,
        };
        assert!(matches!(
            flow.tick(ticket(1), false, 5000).await.unwrap(),
            Turn::Continue
        ));
        assert!(matches!(
            flow.tick(ticket(2), false, 5000).await.unwrap(),
            Turn::Continue
        ));
        let db = db.protected_session().await.unwrap();
        let mut req: Value = db
            .query_one(
                "SELECT request FROM flow_effects WHERE run_id=$1 AND step='read'",
                &[&run],
            )
            .await
            .unwrap()
            .get(0);
        req["step"] = json!("sibling");
        req["operationKey"] = json!(format!("second-{run}"));
        let hash = digest(&req).unwrap();
        db.execute("INSERT INTO flow_effects(run_id,step,operation_key,request_digest,request,kind,phase,recovery_until,evidence,output)
           SELECT run_id,'sibling',$2,$3,$4,kind,$5,recovery_until,CASE WHEN $5='confirmed' THEN evidence END,CASE WHEN $5='confirmed' THEN output END
           FROM flow_effects WHERE run_id=$1 AND step='read'", &[&run,&req["operationKey"].as_str().unwrap(),&hash,&req,&phase]).await.unwrap();
        flow.tick(ticket(3), false, 5000).await.unwrap();
        reasons.push(flow.status(&user, run).await.unwrap().reason);
    }
    assert_eq!(reasons, [None, None]);
}

// SPDX-License-Identifier: Apache-2.0
//! The author limits the wait for a reviewed change. Each test requires its
//! own empty disposable PostgreSQL ledger.
use super::*;
use std::sync::Mutex;
use uuid::Uuid;

const REGISTER: &str = "contracts/providers/breg.registry.json";
/// Seconds of the timer on the wait.
const LIMIT: i64 = 600;

#[derive(Clone, Copy)]
enum Answer {
    Open,
    Rejected,
    Unreachable,
    /// The deadline passes while this read is under way.
    OpenBeforeTheDeadline,
}

/// The register, with the reads of the change per run.
struct Register {
    answer: Mutex<Answer>,
    reads: Mutex<BTreeMap<Uuid, usize>>,
}

impl Register {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            answer: Mutex::new(Answer::Open),
            reads: Mutex::default(),
        })
    }
    fn answers(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }
    fn reads(&self, run: Uuid) -> usize {
        self.reads.lock().unwrap()[&run]
    }
}

#[async_trait]
impl Owner for Register {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }
    async fn observe(&self, r: &Invocation, _: Mode, _: Option<&Acceptance>) -> Observation {
        let confirmed = |mut output: Value| {
            for (name, value) in r.call["values"].as_object().unwrap() {
                output[name] = value.clone();
            }
            Observation::Confirmed {
                output,
                evidence: json!({"synthetic":true}),
                completed_at: None,
            }
        };
        if r.operation == "register.current" {
            return confirmed(json!({"status":"loaded","state":"submitted","submissionVersion":1}));
        }
        assert_eq!(r.operation, "register.eligible");
        assert_eq!(r.deadline_seconds, Some(LIMIT));
        *self.reads.lock().unwrap().entry(r.run).or_default() += 1;
        let answer = *self.answer.lock().unwrap();
        match answer {
            Answer::Open => Observation::Pending,
            Answer::Rejected => confirmed(json!({"status":"rejected"})),
            Answer::Unreachable => Observation::Unknown,
            Answer::OpenBeforeTheDeadline => {
                let db = Database::local(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap())
                    .await
                    .unwrap();
                let ledger = db.protected_session().await.unwrap();
                elapse(&ledger, r.run, LIMIT).await;
                Observation::Pending
            }
        }
    }
}

/// Let the wait have started this many seconds ago by the database clock.
async fn elapse(ledger: &tokio_postgres::Client, run: Uuid, seconds: i64) {
    let changed = ledger
        .execute(
            "UPDATE flow_effects SET reserved_at=clock_timestamp()-$2::bigint*interval '1 second'
             WHERE run_id=$1 AND disposition IS NULL",
            &[&run, &seconds],
        )
        .await
        .unwrap();
    assert_eq!(changed, 1);
}

/// Make the next scheduled read due now.
async fn read_now(ledger: &tokio_postgres::Client, run: Uuid) {
    let changed = ledger
        .execute(
            "UPDATE flow_effects SET next_check=clock_timestamp()
             WHERE run_id=$1 AND disposition IS NULL AND next_check IS NOT NULL",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(changed, 1);
}

async fn fixture(owner: Arc<Register>) -> (Flow, Principal, tempfile::TempDir) {
    let mut files = registry_flow_core::load("../registry-flowctl/tests/fixtures/proposal")
        .unwrap()
        .sources()
        .clone();
    let mut register: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    // A machine caller names the change, so the test needs no event source.
    let mut fields = register["events"]["submitted"]["fields"].clone();
    fields.as_object_mut().unwrap().remove("submissionVersion");
    register["requests"] = json!({"follow":{"version":"1","fields":fields}});
    let origins = &mut register["operations"]["current"][0]["origins"];
    for field in ["proposalId", "revision"] {
        origins[field]["trigger"] =
            json!({"provider":"breg.registry","request":"follow","version":"1"});
    }
    register["operations"]["eligible"][0]["wait"]["reconciliationIntervalSeconds"] = json!(60);
    files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
    let replace = |files: &mut registry_flow_core::Index<Vec<u8>>, name: &str, a: &str, b: &str| {
        let text = String::from_utf8(files.remove(name).unwrap()).unwrap();
        assert!(text.contains(a), "{a}");
        files.insert(name.into(), text.replace(a, b).into_bytes());
    };
    replace(
        &mut files,
        "flow.yaml",
        "    asService:",
        "    callers: {machine: {roles: [intake]}}\n    asService:",
    );
    let process = "processes/change.bpmn";
    replace(
        &mut files,
        process,
        r#"<flow:event ref="register.submitted" version="1"/>"#,
        r#"<flow:request ref="register.follow"/>"#,
    );
    replace(
        &mut files,
        process,
        r#"<messageEventDefinition messageRef="submitted"/>"#,
        "",
    );
    replace(
        &mut files,
        process,
        r#"<message id="submitted" name="Address change submitted"/>"#,
        "",
    );
    replace(
        &mut files,
        process,
        "</process>",
        &format!(
            r#"<boundaryEvent id="late" attachedToRef="eligible" cancelActivity="true">
      <timerEventDefinition><timeDuration>PT{LIMIT}S</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <endEvent id="no_answer"/>
    <sequenceFlow id="t1" sourceRef="late" targetRef="no_answer"/>
  </process>"#
        ),
    );
    let read = Binding {
        destination: "breg.registry".into(),
        audience: "registry".into(),
        role: "address-worker".into(),
        kind: Kind::Read,
        owner_expiry: false,
        maximum_attempts: 1,
        retry_delay_seconds: 2,
        attempt_timeout_milliseconds: 10_000,
        recovery_seconds: 86_400,
        receipt_seconds: 86_400,
        business_uniqueness: false,
    };
    let apply = Binding {
        kind: Kind::Other,
        ..read.clone()
    };
    bound_fixture(
        owner,
        files,
        "intake",
        &[
            ("register.current", read.clone()),
            ("register.eligible", read),
            ("register.apply", apply),
        ],
    )
    .await
}

/// One run, its next worker turn and the ledger.
struct Case {
    flow: Flow,
    caller: Principal,
    run: Uuid,
    turn: i64,
    ledger: deadpool_postgres::Object,
}

impl Case {
    /// Work until the run has to wait or ends.
    async fn work(&mut self) -> Turn {
        for _ in 0..12 {
            self.turn += 1;
            match step(&self.flow, self.run, self.turn, false).await {
                Turn::Continue => {}
                turn => return turn,
            }
        }
        panic!("the run neither waits nor ends")
    }

    async fn ends_with(&mut self, outcome: &str) {
        assert!(matches!(self.work().await, Turn::Finalize));
        self.turn += 1;
        assert!(matches!(
            step(&self.flow, self.run, self.turn, true).await,
            Turn::Done(_)
        ));
        let status = self.flow.status(&self.caller, self.run).await.unwrap();
        assert_eq!(status.outcome.as_deref(), Some(outcome));
    }

    async fn recorded(&self, action: &str) -> i64 {
        self.ledger
            .query_one(
                "SELECT count(*) FROM flow_audit_intents WHERE run_id=$1 AND action=$2",
                &[&self.run, &action],
            )
            .await
            .unwrap()
            .get(0)
    }
}

/// A run whose change is under review and was read once.
async fn waiting(owner: &Arc<Register>) -> (Case, tempfile::TempDir) {
    let (flow, caller, dir) = fixture(owner.clone()).await;
    let run = flow
        .admit(
            &caller,
            "address_change",
            "change",
            json!({"proposalId":"change-7","revision":2}),
            None,
        )
        .await
        .unwrap()
        .run;
    let ledger = flow.db.protected_session().await.unwrap();
    let mut case = Case {
        flow,
        caller,
        run,
        turn: 0,
        ledger,
    };
    assert!(matches!(case.work().await, Turn::Wait(30_001..=60_000)));
    assert_eq!(owner.reads(run), 1);
    (case, dir)
}

#[tokio::test]
async fn an_open_change_takes_the_authors_path_once_at_the_deadline() {
    let owner = Register::new();
    let (mut case, _dir) = waiting(&owner).await;
    // The next read is due at the deadline, before the ordinary interval ends.
    elapse(&case.ledger, case.run, LIMIT - 30).await;
    read_now(&case.ledger, case.run).await;
    assert!(matches!(case.work().await, Turn::Wait(1..=30_000)));
    assert_eq!(owner.reads(case.run), 2);
    assert_eq!(case.recorded("wait-expired").await, 0);
    elapse(&case.ledger, case.run, LIMIT).await;
    read_now(&case.ledger, case.run).await;
    case.ends_with("no_answer").await;
    assert_eq!(owner.reads(case.run), 3);
    assert_eq!(case.recorded("wait-expired").await, 1);
    let row = case
        .ledger
        .query_one(
            "SELECT output,evidence FROM flow_effects WHERE run_id=$1 AND output->>'status'='expired'",
            &[&case.run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, Value>(0), json!({"status":"expired"}));
    assert_eq!(row.get::<_, Value>(1)["status"], "pending");
}

#[tokio::test]
async fn a_decision_at_the_deadline_wins_over_the_timer() {
    let owner = Register::new();
    let (mut case, _dir) = waiting(&owner).await;
    // This read began in time and says nothing about the deadline itself.
    owner.answers(Answer::OpenBeforeTheDeadline);
    read_now(&case.ledger, case.run).await;
    case.turn += 1;
    assert!(matches!(
        step(&case.flow, case.run, case.turn, false).await,
        Turn::Continue
    ));
    assert_eq!(owner.reads(case.run), 2);
    assert_eq!(case.recorded("wait-expired").await, 0);
    owner.answers(Answer::Rejected);
    case.ends_with("eligible_rejected").await;
    assert_eq!(owner.reads(case.run), 3);
    assert_eq!(case.recorded("wait-expired").await, 0);
}

#[tokio::test]
async fn an_unreachable_register_is_never_no_answer() {
    let owner = Register::new();
    let (mut case, _dir) = waiting(&owner).await;
    owner.answers(Answer::Unreachable);
    elapse(&case.ledger, case.run, LIMIT).await;
    read_now(&case.ledger, case.run).await;
    assert!(matches!(case.work().await, Turn::Wait(_)));
    let status = case.flow.status(&case.caller, case.run).await.unwrap();
    assert_eq!(status.outcome, None);
    assert_eq!(case.recorded("wait-expired").await, 0);
    // The register is back. The change is still open after the deadline.
    owner.answers(Answer::Open);
    read_now(&case.ledger, case.run).await;
    case.ends_with("no_answer").await;
    assert_eq!(case.recorded("wait-expired").await, 1);
}

#[tokio::test]
async fn stopping_a_wait_never_takes_the_deadline_path() {
    let owner = Register::new();
    let (mut case, _dir) = waiting(&owner).await;
    elapse(&case.ledger, case.run, LIMIT).await;
    command(&case.flow, &case.caller, case.run, Action::Cancel).await;
    assert!(matches!(case.work().await, Turn::Finalize));
    case.turn += 1;
    assert!(matches!(
        step(&case.flow, case.run, case.turn, true).await,
        Turn::Done(_)
    ));
    let status = case.flow.status(&case.caller, case.run).await.unwrap();
    assert_eq!(status.state, "cancelled");
    assert_eq!(owner.reads(case.run), 1);
    assert_eq!(case.recorded("wait-expired").await, 0);
}

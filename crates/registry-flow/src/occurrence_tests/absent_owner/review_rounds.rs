// SPDX-License-Identifier: Apache-2.0
//! A timer or a return opens a fresh review. Each test uses a fresh ledger.
use super::*;
use std::sync::Mutex;
use tokio::sync::Notify;

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Withdrawal,
    Deadline,
    LateApproval,
    TimelyApproval,
    DuplicateReturn,
}

impl Case {
    fn delayed_reply(self) -> bool {
        matches!(
            self,
            Self::LateApproval | Self::TimelyApproval | Self::DuplicateReturn
        )
    }
}

struct Office {
    case: Case,
    calls: Mutex<Vec<(u64, Mode)>>,
    looking: Notify,
    resume: Notify,
}

#[async_trait]
impl Owner for Office {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        let scope = &request.protected["occurrence"]["scope"];
        assert_eq!(scope[0]["site"], "again");
        let round = scope[0]["pass"].as_u64().unwrap();
        let work = &request.protected["workId"];
        let delayed = {
            let mut calls = self.calls.lock().unwrap();
            calls.push((round, mode));
            self.case.delayed_reply() && calls.len() == 2
        };
        if mode == Mode::Dispatch {
            assert!(accepted.is_none());
            assert!(matches!(round, 1 | 2));
            let created_at = if round == 1 && self.case != Case::DuplicateReturn {
                Utc::now() - Duration::days(2)
            } else {
                Utc::now() - Duration::seconds(1)
            };
            return Observation::Accepted(Acceptance {
                binding: json!({"task":work}),
                created_at,
                due_at: Some(created_at + Duration::days(1)),
                available_until: Utc::now() + Duration::days(2),
            });
        }
        let task = accepted.unwrap();
        assert_eq!(task.binding["task"], *work);
        if delayed {
            self.looking.notify_one();
            self.resume.notified().await;
        }
        let answer = |status: &str, at| Observation::Confirmed {
            output: json!({"status":status}),
            evidence: json!({"task":work,"decision":status}),
            completed_at: Some(at),
        };
        match (round, mode) {
            (1, Mode::Lookup) if self.case == Case::DuplicateReturn => {
                answer("returned", task.created_at)
            }
            (1, Mode::Lookup) if delayed && self.case == Case::TimelyApproval => {
                answer("approved", task.due_at.unwrap() - Duration::seconds(1))
            }
            (1, Mode::Lookup) if delayed => answer("approved", Utc::now()),
            (1, Mode::Lookup) => Observation::Expired {
                evidence: json!({"task":work,"expired":true}),
                expired_at: task.due_at.unwrap(),
            },
            (2, Mode::Lookup) => answer("declined", Utc::now()),
            (2, Mode::Close) => Observation::Closed {
                evidence: json!({"task":work,"closed":true}),
            },
            _ => panic!("unexpected call in round {round}: {mode:?}"),
        }
    }
}

async fn start(office: Arc<Office>) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let mut files = recovery::project(true);
    let mut contract: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let op = &mut contract["operations"]["check"][0];
    op["enforcesExpiry"] = json!(true);
    op["outputs"]["status"]["codes"] = json!(["approved", "returned", "declined"]);
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&contract).unwrap(),
    );
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml = std::str::from_utf8(xml).unwrap()
        .replace(r#"targetRef="question"/>"#, r#"targetRef="again"/>"#)
        .replace(r#"<sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#, r#"
        <exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="limit"/>
        <boundaryEvent id="timeout" attachedToRef="question" cancelActivity="true">
          <timerEventDefinition><timeDuration>P1D</timeDuration></timerEventDefinition>
        </boundaryEvent>
        <exclusiveGateway id="answer" default="back"/>
        <endEvent id="exhausted"/><endEvent id="approved"/>
        <sequenceFlow id="body" sourceRef="again" targetRef="question"/>
        <sequenceFlow id="limit" sourceRef="again" targetRef="exhausted"/>
        <sequenceFlow id="elapsed_review" sourceRef="timeout" targetRef="again"/>
        <sequenceFlow id="decision" sourceRef="question" targetRef="answer"/>
        <sequenceFlow id="yes" sourceRef="answer" targetRef="approved">
          <conditionExpression xsi:type="bpmn:tFormalExpression">question.status = "approved"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="no" sourceRef="answer" targetRef="assess">
          <conditionExpression xsi:type="bpmn:tFormalExpression">question.status = "declined"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="back" sourceRef="answer" targetRef="again"/>"#)
        .into_bytes();
    let mut binding = customer_binding(true);
    binding.owner_expiry = true;
    let (flow, caller, dir) =
        worker_fixture(office, files, "intake", "office.check", binding).await;
    let input = json!({"finding":"blocked"});
    let run = flow
        .admit(&caller, "accept", "root", input, None)
        .await
        .unwrap()
        .run;
    for turn in 1..=2 {
        assert!(matches!(
            step(&flow, run, turn, false).await,
            Turn::Continue
        ));
    }
    (flow, caller, run, dir)
}

async fn reviews(case: Case) {
    let office = Arc::new(Office {
        case,
        calls: Mutex::default(),
        looking: Notify::new(),
        resume: Notify::new(),
    });
    let (flow, caller, run, _dir) = start(office.clone()).await;
    let db = flow.db.protected_session().await.unwrap();
    let lookup = step(&flow, run, 3, false);
    tokio::pin!(lookup);
    let mut at = 4;
    if case.delayed_reply() {
        tokio::select! {
            _ = office.looking.notified() => {},
            _ = &mut lookup => panic!("the first lookup must be in flight"),
        }
        // A second worker takes over the same lookup before its reply arrives.
        assert_eq!(db.execute(
            "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp()
             WHERE run_id=$1 AND leased_until IS NOT NULL", &[&run]
        ).await.unwrap(), 1);
    } else {
        assert!(matches!((&mut lookup).await, Turn::Continue));
    }
    while office.calls.lock().unwrap().last() != Some(&(2, Mode::Dispatch)) {
        assert!(at < 10, "the second review never opened");
        assert!(matches!(step(&flow, run, at, false).await, Turn::Continue));
        at += 1;
    }
    if case.delayed_reply() {
        office.resume.notify_one();
        (&mut lookup).await;
    }
    let status = flow.status(&caller, run).await.unwrap();
    assert!(status.receipt.is_none());
    let (outcome, last) = match case {
        Case::Withdrawal => {
            command(&flow, &caller, run, Action::Withdraw).await;
            ("withdrawn", Mode::Close)
        }
        Case::Deadline => {
            pass_the_deadline(&flow, run).await;
            ("cancelled", Mode::Close)
        }
        Case::LateApproval | Case::DuplicateReturn => {
            assert_eq!(status.reason, None);
            ("referred", Mode::Lookup)
        }
        Case::TimelyApproval => {
            assert_eq!(status.reason.as_deref(), Some("evidence-conflict"));
            assert_eq!(status.state, "blocked");
            return;
        }
    };
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.outcome.as_deref(), Some(outcome));
    let mut calls = vec![(1, Mode::Dispatch), (1, Mode::Lookup)];
    if case.delayed_reply() {
        calls.push((1, Mode::Lookup));
    }
    calls.extend([(2, Mode::Dispatch), (2, last)]);
    assert_eq!(*office.calls.lock().unwrap(), calls);
    let rows = db.query(
        "SELECT request->'protected'->>'workId',operation_key,output,disposition
         FROM flow_effects WHERE run_id=$1 ORDER BY request#>>'{protected,occurrence,scope,0,pass}'",
        &[&run],
    ).await.unwrap();
    assert_eq!(rows.len(), 2);
    for column in [0, 1] {
        assert_ne!(
            rows[0].get::<_, &str>(column),
            rows[1].get::<_, &str>(column)
        );
    }
    let original = if case == Case::DuplicateReturn {
        "returned"
    } else {
        "expired"
    };
    assert_eq!(
        rows[0].get::<_, Value>("output"),
        json!({"status":original})
    );
    assert_eq!(rows[0].get::<_, &str>("disposition"), "committed");
    if last == Mode::Close {
        assert_eq!(rows[1].get::<_, &str>("disposition"), "closed");
    } else {
        assert_eq!(
            rows[1].get::<_, Value>("output"),
            json!({"status":"declined"})
        );
    }
}

#[tokio::test]
async fn a_late_approval_cannot_decide_the_second_round() {
    reviews(Case::LateApproval).await;
}

#[tokio::test]
async fn an_approval_before_expiry_still_conflicts_with_a_claim_of_expiry() {
    reviews(Case::TimelyApproval).await;
}

#[tokio::test]
async fn a_duplicate_answer_cannot_hold_the_second_round() {
    reviews(Case::DuplicateReturn).await;
}

#[tokio::test]
async fn withdrawal_closes_only_the_second_review() {
    reviews(Case::Withdrawal).await;
}

#[tokio::test]
async fn the_run_deadline_closes_only_the_second_review() {
    reviews(Case::Deadline).await;
}

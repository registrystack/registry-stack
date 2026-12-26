// SPDX-License-Identifier: Apache-2.0
//! A run takes a request back while the office may be answering it. The real
//! Casework decides which came first, and the run follows that one answer.
//! Run by products/coordinator/scripts/test-office-answer.sh.
#![cfg(feature = "postgres-test")]
#[allow(dead_code)]
#[path = "support/office_answer/mod.rs"]
mod office_answer;
mod support;

use office_answer::{
    casework::{CaseworkOfficeProfile, NativeCasework},
    require_distinct_databases,
    services::CaseworkProxy,
    LocalDistrictIssuer, CASEWORK_AUDIENCE, COORDINATOR_RECOVERY_CLIENT,
    COORDINATOR_RECOVERY_SUBJECT,
};
use registry_casework_client::{
    DecisionKind, ReviewRequestLifecycle, ReviewResultResponse, ReviewTask,
};
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters},
    definition::Definition,
    protocol::AdapterSet,
    reason::{CoordinatorReason, CoordinatorReasonCode},
    runtime::CaseworkConnectionConfig,
    store::{Actor, RunStatus, Store},
    worker::Worker,
};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

const PERMITS: &str = "permits";
const FINANCE: &str = "finance";
const ONE_OFFICE: &str = "one-office";
const TWO_OFFICES: &str = "two-offices";
const PATIENCE: Duration = Duration::from_secs(20);

struct Stack {
    casework: NativeCasework,
    proxy: CaseworkProxy,
    adapters: Arc<HttpAdapters>,
    store: Arc<Store>,
    url: String,
    namespace: String,
    definition: Definition,
    _root: tempfile::TempDir,
    issuer: LocalDistrictIssuer,
}

/// The review-wait project with one ending for an approval and one for a
/// withdrawal, asking `policy`.
fn definition(root: &std::path::Path, policy: &str, digest: &str) -> Definition {
    let mut project = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(include_str!("fixtures/review-wait/workflow.yaml").as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    for (section, member) in [
        ("/operations", "submit-message"),
        ("/transforms", "notice-request"),
        ("/workflow/steps", "notify"),
        ("/workflow/steps", "notice-sent"),
        ("/workflow/steps", "confirm-withdrawal"),
        ("/workflow/steps", "decided-late"),
        ("/workflow/outcomes", "notice-sent"),
        ("/workflow/outcomes", "decided-late"),
    ] {
        let removed = project
            .pointer_mut(section)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(member);
        assert!(removed.is_some(), "{section}/{member}");
    }
    let workflow = &mut project["workflow"];
    workflow["steps"]["decide"]["cases"]["approved"] = json!("granted");
    workflow["steps"]["withdraw"]["next"] = json!("withdrawn");
    // An operator cancellation must not resume the case from an earlier answer.
    workflow["steps"]["await-review"]["onCancel"] = json!("withdraw-operator");
    let mut cancel = workflow["steps"]["withdraw"].clone();
    cancel["input"]["fields"]["reason"]["value"] = json!("The operator cancelled the run.");
    cancel["next"] = json!("operator-withdrawn");
    workflow["steps"]["withdraw-operator"] = cancel;
    let mut ending = workflow["steps"]["withdrawn"].clone();
    ending["output"]["fields"]["resultId"]["step"] = json!("withdraw-operator");
    workflow["steps"]["operator-withdrawn"] = ending;
    workflow["steps"]["withdraw"]["resultOf"] = json!("await-review");
    workflow["steps"]["granted"] = json!({"type":"finish","outcome":"granted","output":{
        "type":"fields","fields":{
            "resultId":{"type":"step","step":"await-review","path":"/resultId"},
            "recordedAt":{"type":"step","step":"await-review","path":"/completedAt"}}}});
    workflow["outcomes"]["granted"] = json!({"type":"object","additionalProperties":false,
        "required":["resultId","recordedAt"],
        "properties":{"resultId":{"type":"string"},"recordedAt":{"type":"string"}}});
    std::fs::write(
        root.join("workflow.yaml"),
        serde_norway::to_string(&project).unwrap(),
    )
    .unwrap();
    let functions = include_str!("fixtures/review-wait/functions.rhai");
    let selected = functions
        .replace("application-review", policy)
        .replace(&format!("sha256:{}", "b".repeat(64)), digest);
    assert_ne!(selected, functions);
    std::fs::write(root.join("functions.rhai"), selected).unwrap();
    Definition::load(root).expect("the native project loads")
}

impl Stack {
    async fn start(policy: &'static str) -> Self {
        require_distinct_databases();
        let issuer = LocalDistrictIssuer::start().await;
        let office = |queue, team, staff_subject, policy_id| CaseworkOfficeProfile {
            queue,
            team,
            staff_subject,
            policy_id,
            policy_version: "1",
        };
        let casework = NativeCasework::start_custom(
            &issuer,
            include_bytes!("fixtures/withdrawal-casework.yaml"),
            &[
                office(PERMITS, "permit-officers", "permit-officer-1", policy),
                office(FINANCE, "finance-officers", "finance-officer-1", policy),
            ],
        )
        .await;
        let proxy = CaseworkProxy::start(casework.origin.clone()).await;
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let other = support::issuer().await;
        let nowhere = "http://127.0.0.1:1/";
        let mut config = support::config(root.path(), &other, nowhere, nowhere);
        let mut authorization = config.connections["applications"]
            .authorization()
            .unwrap()
            .clone();
        authorization.token_endpoint = issuer.token_endpoint().parse().unwrap();
        authorization.resource = CASEWORK_AUDIENCE.into();
        authorization.scopes = vec!["casework:request".into()];
        config.connections.insert(
            "review".into(),
            ConnectionConfig::CaseworkReviewProducer(CaseworkConnectionConfig {
                maximum_concurrent_calls: None,
                base_url: format!("{}/", proxy.origin).parse().unwrap(),
                authorization,
                profile: "requester".into(),
                producer: "coordinator".into(),
                completion: None,
                result_check_seconds: None,
                request_link: None,
            }),
        );
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
        store.migrate().await.unwrap();
        let project = root.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let definition = definition(
            &project,
            policy,
            &casework.policy_for_office(PERMITS).digest.to_string(),
        );
        Self {
            casework,
            proxy,
            adapters: Arc::new(HttpAdapters::new(&config).unwrap()),
            store,
            url,
            namespace,
            definition,
            _root: root,
            issuer,
        }
    }

    async fn stop(self) {
        drop(self.proxy);
        drop(self.casework);
        self.issuer.stop().await;
    }

    async fn sql(&self, sql: &str, run: Uuid) {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        let changed = client
            .execute(&sql.replace("{schema}", &self.namespace), &[&run])
            .await
            .unwrap();
        assert_eq!(changed, 1, "{sql}");
    }

    fn worker(&self) -> Worker {
        Worker::new(self.store.clone(), self.adapters.clone())
    }

    async fn drain(&self) {
        let worker = self.worker();
        while worker.tick().await.unwrap() {}
    }

    /// Admit a case, send its request, and return the open task.
    async fn ask(&self) -> (Uuid, ReviewTask) {
        let application = Uuid::new_v4().to_string();
        let run = self
            .store
            .admit(
                &self.definition,
                json!({"applicationId":application,"applicationVersion":"1",
                    "applicationDigest":format!("sha256:{}","a".repeat(64)),
                    "email":"applicant@example.invalid"}),
                "producer",
                &application,
                &AdapterSet::binding_digest_for(self.adapters.as_ref(), &self.definition.workflow),
            )
            .await
            .unwrap();
        self.drain().await;
        let status = self.store.status(run).await.unwrap();
        assert_eq!(status.state, "running", "{status:?}");
        assert_eq!(status.step, "await-review");
        let task = self
            .casework
            .wait_for_open_task_in_queue(PERMITS, &application, PATIENCE)
            .await;
        (run, task)
    }

    async fn claim(&self, queue: &str, task: &ReviewTask) -> ReviewTask {
        let key = format!("claim-{}", task.task_id);
        self.casework
            .claim(queue, task.task_id, task.revision, &key)
            .await
    }

    /// Whether Casework took the approval.
    async fn approve(&self, queue: &str, task: &ReviewTask) -> bool {
        let grant: DecisionKind =
            serde_json::from_value(json!({"type":"approve","outcome":"grant"})).unwrap();
        let key = format!("decide-{}", task.task_id);
        self.casework
            .decide(queue, task.task_id, task.revision, &key, grant)
            .await
            .is_ok()
    }

    /// The wait ends without an answer; the withdrawal is due and not sent.
    async fn time_out(&self, run: Uuid) {
        self.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',started_at=clock_timestamp()-interval '14 days',not_before=clock_timestamp()-interval '1 second' WHERE run_id=$1", run).await;
        self.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND step='await-review' AND state='pending'", run).await;
        assert!(self.worker().tick().await.unwrap());
        let status = self.store.status(run).await.unwrap();
        assert_eq!(status.step, "withdraw");
    }

    async fn withdraw_again(&self, run: Uuid) {
        self.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND step IN ('withdraw', 'withdraw-operator') AND state='pending'", run).await;
        self.drain().await;
    }

    async fn finished(&self, run: Uuid) -> RunStatus {
        let status = self.store.status(run).await.unwrap();
        assert_eq!(status.state, "finished", "{status:?}");
        status
    }

    /// What Casework keeps as the end of the request.
    async fn recorded(&self, task: &ReviewTask) -> Value {
        let accepted = self
            .casework
            .producer_accepted_for_request(task.request_id, task)
            .await;
        match self.casework.review_result(&accepted).await {
            ReviewResultResponse::Available(answer) => serde_json::to_value(answer.value).unwrap(),
            other => panic!("the request has ended: {other:?}"),
        }
    }

    /// The run ended as the office's approval, with Casework's own record.
    async fn assert_granted(&self, run: Uuid, task: &ReviewTask) {
        let status = self.finished(run).await;
        assert_eq!(status.outcome.as_deref(), Some("granted"));
        let output = status.output.unwrap();
        let recorded = self.recorded(task).await.to_string();
        for member in ["resultId", "recordedAt"] {
            let used = output[member].as_str().unwrap();
            assert!(recorded.contains(used), "{member} {used}: {recorded}");
        }
    }

    async fn assert_withdrawn(&self, run: Uuid, task: &ReviewTask) {
        let status = self.finished(run).await;
        assert_eq!(status.outcome.as_deref(), Some("withdrawn"));
        let request = self.casework.review_request(task.request_id).await;
        assert_eq!(request.lifecycle, ReviewRequestLifecycle::Cancelled);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and a Casework test database"]
async fn an_approval_and_a_withdrawal_at_once_have_one_outcome_on_both_sides() {
    // Milliseconds the decision starts after the withdrawal, which needs
    // longer to reach Casework.
    const LEADS: [u64; 10] = [0, 5, 10, 15, 20, 25, 30, 40, 50, 80];
    const ROUNDS: usize = 60;
    let stack = Stack::start(ONE_OFFICE).await;
    let mut granted = 0;
    for round in 0..ROUNDS {
        let (run, task) = stack.ask().await;
        let task = stack.claim(PERMITS, &task).await;
        stack.time_out(run).await;
        let lead = LEADS[round % LEADS.len()];
        let (approved, ()) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_millis(lead)).await;
                stack.approve(PERMITS, &task).await
            },
            stack.drain()
        );
        if approved {
            granted += 1;
            stack.assert_granted(run, &task).await;
        } else {
            stack.assert_withdrawn(run, &task).await;
        }
    }
    println!("WITHDRAWAL_RACE rounds={ROUNDS} granted={granted}");
    assert!(granted > 0 && granted < ROUNDS, "each side won: {granted}");
    assert_eq!(stack.proxy.cancel_calls().len(), ROUNDS);
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and a Casework test database"]
async fn unfinished_work_of_an_office_does_not_stop_a_withdrawal() {
    let stack = Stack::start(ONE_OFFICE).await;
    for prepared in ["claimed", "drafted"] {
        let (run, task) = stack.ask().await;
        let task = stack.claim(PERMITS, &task).await;
        if prepared == "drafted" {
            let draft = json!({"type":"approve","outcome":"grant"});
            let key = format!("draft-{}", task.task_id);
            stack.casework.save_draft(PERMITS, &task, &key, draft).await;
        }
        stack.time_out(run).await;
        stack.drain().await;
        stack.assert_withdrawn(run, &task).await;
        assert!(!stack.approve(PERMITS, &task).await, "{prepared}");
    }
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and a Casework test database"]
async fn one_approval_of_two_is_not_an_answer() {
    let stack = Stack::start(TWO_OFFICES).await;
    for both in [false, true] {
        let (run, first) = stack.ask().await;
        let first = stack.claim(PERMITS, &first).await;
        assert!(stack.approve(PERMITS, &first).await);
        let second = stack
            .casework
            .wait_for_open_task_in_queue(FINANCE, &first.requester_reference, PATIENCE)
            .await;
        let second = stack.claim(FINANCE, &second).await;
        stack.time_out(run).await;
        if both {
            assert!(stack.approve(FINANCE, &second).await);
        }
        stack.drain().await;
        if both {
            stack.assert_granted(run, &second).await;
        } else {
            stack.assert_withdrawn(run, &second).await;
            assert!(!stack.approve(FINANCE, &second).await);
        }
    }
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and a Casework test database"]
async fn an_operator_cancel_repeats_its_authored_withdrawal_after_a_lost_reply() {
    let stack = Stack::start(ONE_OFFICE).await;
    let (run, task) = stack.ask().await;
    let operator = Actor {
        issuer: stack.issuer.issuer().into(),
        subject: COORDINATOR_RECOVERY_SUBJECT.into(),
        client_id: COORDINATOR_RECOVERY_CLIENT.into(),
        operator: true,
    };
    let reason = CoordinatorReason {
        reason_code: CoordinatorReasonCode::RequestWithdrawn,
        operator_reference: None,
    };
    stack
        .store
        .cancel_owned(run, &operator, &reason)
        .await
        .unwrap();
    stack.proxy.arm_drop_next_cancel_response();
    assert!(stack.worker().tick().await.unwrap());
    let pending = stack.store.status(run).await.unwrap();
    assert_eq!(pending.state, "running");
    assert_eq!(pending.step, "withdraw-operator");
    assert!(pending.authored_cancel_requested);
    assert!(pending.uncertain);
    assert!(pending.next_due_at.is_some());
    assert_eq!(pending.failure_code.as_deref(), Some("transport-uncertain"));
    assert_eq!(stack.proxy.cancel_calls().len(), 1);
    assert_eq!(
        stack
            .casework
            .review_request(task.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Cancelled
    );

    stack.withdraw_again(run).await;
    stack.assert_withdrawn(run, &task).await;
    let sent = stack.proxy.cancel_calls();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the same withdrawal with the same key");
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and a Casework test database"]
async fn a_repeat_gets_the_first_reply_and_our_own_withdrawal_is_never_an_answer() {
    let stack = Stack::start(ONE_OFFICE).await;
    for answered in [false, true] {
        let (run, task) = stack.ask().await;
        let task = stack.claim(PERMITS, &task).await;
        stack.time_out(run).await;
        if answered {
            assert!(stack.approve(PERMITS, &task).await);
        }
        let earlier = stack.proxy.cancel_calls().len();
        stack.proxy.arm_drop_next_cancel_response();
        stack.drain().await;
        let waiting = stack.store.status(run).await.unwrap();
        assert_eq!(waiting.state, "running");
        assert_eq!(waiting.step, "withdraw");
        assert_eq!(waiting.failure_code.as_deref(), Some("transport-uncertain"));
        stack.withdraw_again(run).await;
        if answered {
            stack.assert_granted(run, &task).await;
        } else {
            stack.assert_withdrawn(run, &task).await;
        }
        let sent = &stack.proxy.cancel_calls()[earlier..];
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], sent[1], "the same request with the same key");
    }

    // Casework does not recognize the first attempt, as after a change of
    // the service identity: it reports our withdrawal as the terminal result.
    let (run, task) = stack.ask().await;
    let accepted = stack
        .casework
        .producer_accepted_for_request(task.request_id, &task)
        .await;
    stack.time_out(run).await;
    stack
        .casework
        .cancel_request(&accepted, "review-timed-out", "another-key")
        .await;
    stack.drain().await;
    stack.assert_withdrawn(run, &task).await;
    stack.stop().await;
}

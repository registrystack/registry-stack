//! Task hooks against PostgreSQL and a loopback receiver: who is told, once,
//! and what happens when the news is old, the receiver is down or the
//! receiver changed.
use std::time::Duration;

use registry_platform_config::{
    Posture, PrivateRanges, SecretProvider, SecretReference, SecretResolver,
};
use registry_platform_hooks::delivery::{DeliveryOutcome, UrlHookDestinationConfig};
use registry_platform_yaml::Url;
use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

use super::maintenance_audit_regressions::{clock_project, due_clock};
use super::*;

const DATABASE_ID: &str = "casework-task-hooks";
const DESTINATION: &str = "officer-messages";
const TASK_FIELDS: [&str; 5] = ["taskId", "queue", "reviewPolicy", "stage", "dueAt"];

fn package(fill: char) -> String {
    format!("sha256:{}", fill.to_string().repeat(64))
}

/// Two stages, a reminder, and one hook for each trigger. The assignment
/// hook does not list the assignee.
fn hooked_project() -> Value {
    let mut project = clock_project(false);
    project["clocks"]["deadline"]["steps"] = json!([]);
    project["reviewPolicies"]["notice-review"]["stages"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"second-review","queue":"north","decidingProfiles":["staff"],"requiredApprovals":1,"excludeInitiator":true,"excludePreviousStageReviewers":true}));
    let hook = |trigger: &str, more: &[&str]| {
        let fields = TASK_FIELDS.iter().chain(more).collect::<Vec<_>>();
        json!({"phase":"after","trigger":trigger,"projection":fields,
               "handler":{"type":"url","destinationId":DESTINATION}})
    };
    project["hooks"] = json!({
        "new-task": hook("task.opened", &[]),
        "given-task": hook("task.assigned", &[]),
        "due-soon": hook("task.reminder", &["clock", "reminder", "reminderAt"]),
    });
    project
}

struct Receiver {
    server: MockServer,
}
impl Receiver {
    async fn answering(status: u16) -> Self {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        Self { server }
    }
    fn url(&self) -> String {
        format!("{}/task-events", self.server.uri())
    }
    async fn events(&self) -> Vec<Value> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .collect()
    }
}

fn destination(url: &str) -> (String, UrlHookDestinationConfig) {
    let name = format!("CASEWORK_TASK_HOOK_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&name, "0123456789abcdef0123456789abcdef");
    (
        DESTINATION.to_owned(),
        UrlHookDestinationConfig {
            url: Url::new(url).unwrap(),
            transport: None,
            allowed_private_cidrs: PrivateRanges::default(),
            hmac_sha256_key_ref: SecretReference::parse(format!("secret:env/{name}")).unwrap(),
            previous_hmac_sha256_key_ref: None,
            attempt_timeout_milliseconds: 5_000,
            maximum_attempts: 3,
        },
    )
}

/// A served deployment: the applied package, the bound receivers, and the
/// worker that delivers to them.
struct Office {
    f: Fixture,
    delivery: TaskHookDelivery,
    hooks: TaskHooks,
}

impl Office {
    async fn open(value: Value, url: &str) -> Self {
        let f = Fixture::new(value).await;
        activate(&f, 'a').await;
        Self::serve(f, 'a', [destination(url)].into()).await
    }

    /// Restart the service over the same database.
    async fn serve(
        mut f: Fixture,
        fill: char,
        destinations: BTreeMap<String, UrlHookDestinationConfig>,
    ) -> Self {
        let (audit, capture) = CaseworkAudit::capture();
        let store = f.split.runtime_store().with_audit(audit.clone());
        let hooks = TaskHooks::activate(
            &f.project.hook_declarations(),
            &destinations,
            &SecretResolver::new([SecretProvider::Environment], "/no-file-secrets").unwrap(),
            TaskHookIdentity {
                posture: Posture::Development,
                database_id: DATABASE_ID.to_owned(),
                package_digest: package(fill),
                project_id: f.project.project.id.to_string(),
            },
            store.task_hook_schema().await.unwrap(),
            Duration::from_secs(7 * 24 * 60 * 60),
        )
        .unwrap();
        let store = store.with_task_hooks(hooks.clone());
        f.service = CaseworkService::new(store.clone(), f.project.clone(), vec![]).unwrap();
        f.store = store.clone();
        f.audit = capture;
        Self {
            delivery: hooks.delivery(store, audit),
            hooks,
            f,
        }
    }

    async fn deliver(&self) -> DeliveryOutcome {
        self.delivery.deliver_once().await.unwrap()
    }

    /// Deliver until nothing is due.
    async fn deliver_all(&self) {
        for _ in 0..20 {
            if self.deliver().await == DeliveryOutcome::Idle {
                return;
            }
        }
        panic!("the worker never became idle");
    }

    async fn make_due(&self) {
        self.f
            .db
            .execute(
                "UPDATE registry_webhook_delivery_state SET next_attempt_at=transaction_timestamp()
                 WHERE state='pending'",
                &[],
            )
            .await
            .unwrap();
    }

    /// Each captured event's trigger, state and attempts, oldest first.
    async fn states(&self) -> Vec<(String, String, i16)> {
        self.f
            .db
            .query(
                "SELECT outbox.trigger,state.state,state.attempt FROM registry_outbox outbox
                 JOIN registry_webhook_delivery_state state USING(event_id)
                 ORDER BY outbox.created_at,outbox.trigger",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect()
    }

    async fn state_of(&self, trigger: &str) -> Vec<(String, i16)> {
        self.states()
            .await
            .into_iter()
            .filter(|state| state.0 == trigger)
            .map(|state| (state.1, state.2))
            .collect()
    }

    async fn approve(&self, task: Uuid, who: &str) -> ReviewTransition {
        let held = self.f.claim(task, who).await;
        self.f
            .service
            .decide_review_task(
                &actor(who, CaseworkActsAs::Staff),
                task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None,
                    },
                },
                None,
                "",
                held.revision,
                &format!("approve-{task}"),
            )
            .await
            .unwrap()
    }

    async fn assign(&self, task: Uuid, by: &str, to: &str, revision: i64) -> ReviewTask {
        self.f
            .service
            .assign_review_task(
                &actor(by, CaseworkActsAs::Supervisor),
                task,
                None,
                "",
                revision,
                AssignmentRequest {
                    assignee: actor(to, CaseworkActsAs::Staff).principal,
                    reason: Some("Private staffing reason".into()),
                },
                &format!("assign-{task}-{to}"),
            )
            .await
            .unwrap()
    }
}

/// Record the project as the active package, as `caseworkctl apply` does.
async fn activate(f: &Fixture, fill: char) {
    let runtime_user = f.split.runtime_store().current_user().await.unwrap();
    f.split
        .migration_store()
        .with_audit(CaseworkAudit::capture().0)
        .apply_activation(
            &runtime_user,
            &ActivationCandidate {
                posture: Posture::Development,
                database_id: DATABASE_ID,
                package_digest: &package(fill),
                project: &f.project,
                providers: &[],
                completion_destinations: &[],
                document_store: false,
            },
            &ApplyRequest::default(),
        )
        .await
        .unwrap();
}

fn triggers(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn a_new_task_and_its_due_reminder_are_each_told_once() {
    let receiver = Receiver::answering(204).await;
    let office = Office::open(hooked_project(), &receiver.url()).await;
    let (_, task) = due_clock(&office.f, "told-once").await;
    office.deliver_all().await;
    assert_eq!(triggers(&receiver.events().await), ["new-task"]);

    assert_eq!(
        office
            .f
            .service
            .process_due_review_clocks(100)
            .await
            .unwrap(),
        1
    );
    office.deliver_all().await;
    // Another pass over the same clock and queue adds nothing.
    office
        .f
        .service
        .process_due_review_clocks(100)
        .await
        .unwrap();
    office.make_due().await;
    office.deliver_all().await;

    let events = receiver.events().await;
    assert_eq!(triggers(&events), ["new-task", "due-soon"]);
    let reminder = &events[1]["data"];
    assert_eq!(reminder["taskId"], json!(task));
    assert_eq!(reminder["queue"], "reviews");
    assert_eq!(reminder["reviewPolicy"], "notice-review");
    assert_eq!(reminder["stage"], "review");
    assert_eq!(reminder["clock"], "deadline");
    assert_eq!(reminder["reminder"], "due-soon");
    assert_eq!(
        reminder.as_object().unwrap().keys().len(),
        TASK_FIELDS.len() + 3
    );
    assert_ne!(events[0]["id"], events[1]["id"]);
}

#[tokio::test]
async fn a_decided_task_sends_no_reminder() {
    let receiver = Receiver::answering(204).await;
    let mut project = hooked_project();
    // With one day's notice, the second stage's reminder is due tomorrow even after 17:00 UTC.
    project["clocks"]["deadline"]["after"]["workingDays"] = json!(2);
    let office = Office::open(project, &receiver.url()).await;
    let (_, task) = due_clock(&office.f, "decided").await;
    office.deliver_all().await;
    // The reminder is captured, then the officer decides before it is sent.
    office
        .f
        .service
        .process_due_review_clocks(100)
        .await
        .unwrap();
    assert_eq!(
        office.state_of("task.reminder").await,
        [("pending".to_owned(), 0)]
    );
    assert!(matches!(
        office.approve(task, "a").await,
        ReviewTransition::StageAdvanced { .. }
    ));
    office.deliver_all().await;
    assert_eq!(
        office.state_of("task.reminder").await,
        [("expired".to_owned(), 0)]
    );
    // The second stage is a new task in another queue, so its team is told.
    let events = receiver.events().await;
    assert_eq!(triggers(&events), ["new-task", "new-task"]);
    assert_eq!(events[1]["data"]["queue"], "north");
    assert_eq!(events[1]["data"]["stage"], "second-review");

    // A clock that comes due after the decision raises nothing.
    office
        .f
        .db
        .execute(
            "UPDATE casework_review_clock_occurrences SET next_action_at=now()-interval '1 second'
             WHERE task_id=$1",
            &[&task],
        )
        .await
        .unwrap();
    office
        .f
        .service
        .process_due_review_clocks(100)
        .await
        .unwrap();
    assert_eq!(office.state_of("task.reminder").await.len(), 1);
}

#[tokio::test]
async fn an_officer_who_takes_a_task_is_not_told_and_the_waiting_event_ends() {
    let receiver = Receiver::answering(204).await;
    let office = Office::open(hooked_project(), &receiver.url()).await;
    let request = office.f.create("taken").await;
    let task = office.f.task(request.request_id).await;
    let held = office.f.claim(task, "a").await;
    office.deliver_all().await;
    assert_eq!(
        office.states().await,
        [("task.opened".to_owned(), "expired".to_owned(), 0)]
    );

    // Giving it back opens it again for the queue.
    office
        .f
        .service
        .release_review_task(
            &actor("a", CaseworkActsAs::Staff),
            task,
            held.revision,
            "give-back",
        )
        .await
        .unwrap();
    office.deliver_all().await;
    assert_eq!(triggers(&receiver.events().await), ["new-task"]);
}

#[tokio::test]
async fn a_task_given_to_an_officer_is_told_without_naming_an_unlisted_assignee() {
    let receiver = Receiver::answering(204).await;
    let office = Office::open(hooked_project(), &receiver.url()).await;
    let request = office.f.create("given").await;
    let task = office.f.task(request.request_id).await;
    office.deliver_all().await;
    let given = office.assign(task, "supervisor", "b", 1).await;
    office.deliver_all().await;
    let events = receiver.events().await;
    assert_eq!(triggers(&events), ["new-task", "given-task"]);
    assert!(events[1]["data"].get("assignee").is_none());

    // The task went to someone else before the second event left.
    let second = office.assign(task, "supervisor", "a", given.revision).await;
    office
        .f
        .service
        .release_review_task(
            &actor("a", CaseworkActsAs::Staff),
            task,
            second.revision,
            "not-mine",
        )
        .await
        .unwrap();
    office.deliver_all().await;
    let states = office.state_of("task.assigned").await;
    assert_eq!(
        states,
        [("delivered".to_owned(), 1), ("expired".to_owned(), 0)]
    );
}

#[tokio::test]
async fn a_listed_assignee_is_sent() {
    let receiver = Receiver::answering(204).await;
    let mut project = hooked_project();
    project["hooks"]["given-task"]["projection"] = json!(["taskId", "assignee"]);
    let office = Office::open(project, &receiver.url()).await;
    let request = office.f.create("named").await;
    let task = office.f.task(request.request_id).await;
    office.assign(task, "supervisor", "b", 1).await;
    office.deliver_all().await;
    let events = receiver.events().await;
    assert_eq!(triggers(&events), ["given-task"]);
    assert_eq!(
        events[0]["data"],
        json!({"taskId": task, "assignee": {"issuer":"https://issuer.test","subject":"b"}})
    );
}

/// Every word a receiver, an audit line, a log line or a stored row could
/// leak: the submitted content, the references, the people and the reason.
#[tokio::test]
async fn events_logs_audit_and_stored_rows_carry_no_case_content_or_person() {
    use registry_platform_testing::CapturedDiagnosticLogs;
    use tracing::instrument::WithSubscriber;

    let receiver = Receiver::answering(503).await;
    let url = receiver.url();
    let office = Office::open(hooked_project(), &url).await;
    let request = office.f.create("private-subject").await;
    let task = office.f.task(request.request_id).await;
    let logs = CapturedDiagnosticLogs::default();
    let subscriber = logs.subscriber_with_max_level(tracing::Level::TRACE);
    let before = office.f.audit.entries().len();
    async {
        assert_eq!(office.deliver().await, DeliveryOutcome::RetryScheduled);
        office.assign(task, "supervisor", "b", 1).await;
        office.deliver().await;
    }
    .with_subscriber(subscriber)
    .await;
    let delivery_entries = office.f.audit.entries()[before..]
        .iter()
        .filter(|entry| entry.to_string().contains("casework.hook-delivery"))
        .cloned()
        .collect::<Vec<_>>();
    assert!(!delivery_entries.is_empty());
    // The database driver can log statement parameters at DEBUG. That is not a
    // log Casework writes, and it reaches the capture only when another test
    // in this process bridged it.
    let logged = logs
        .text()
        .lines()
        .filter(|line| !line.contains(r#""target":"tokio_postgres"#))
        .collect::<Vec<_>>()
        .join("\n");
    let stored: Vec<String> = office
        .f
        .db
        .query(
            "SELECT to_jsonb(o)::text||convert_from(o.payload,'UTF8') FROM registry_outbox o WHERE payload IS NOT NULL
             UNION ALL SELECT to_jsonb(d)::text FROM registry_webhook_deliveries d
             UNION ALL SELECT to_jsonb(s)::text FROM registry_webhook_delivery_state s
             UNION ALL SELECT to_jsonb(e)::text FROM casework_task_hook_events e",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    let told = serde_json::to_string(&receiver.events().await).unwrap();
    let audited = serde_json::to_string(&delivery_entries).unwrap();
    assert!(!told.is_empty() && !stored.is_empty());
    for private in [
        "Private notice",
        "private-subject",
        "ref-",
        "Private staffing reason",
        "issuer.test",
        "supervisor",
        "initiator",
        "notice-service",
    ] {
        for (place, text) in [
            ("event", &told),
            ("audit", &audited),
            ("log", &logged),
            ("rows", &stored.join("\n")),
        ] {
            assert!(
                !text.contains(private),
                "{place} contains {private}: {text}"
            );
        }
    }
    // The audit and the log name neither the task nor the receiver.
    for (place, text) in [("audit", &audited), ("log", &logged)] {
        assert!(!text.contains(&task.to_string()), "{place}: {text}");
        assert!(!text.contains(&url), "{place}: {text}");
    }
}

#[tokio::test]
async fn a_receiver_that_is_down_delays_nobody_and_gets_the_same_event_later() {
    // Nothing listens on the discard port.
    let office = Office::open(hooked_project(), "http://127.0.0.1:9/task-events").await;
    let request = office.f.create("down").await;
    let task = office.f.task(request.request_id).await;
    assert_eq!(office.deliver().await, DeliveryOutcome::RetryScheduled);
    assert!(matches!(
        office.approve(task, "a").await,
        ReviewTransition::StageAdvanced { .. }
    ));

    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&receiver)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&receiver)
        .await;
    let office = Office::open(hooked_project(), &receiver.uri()).await;
    office.f.create("back").await;
    assert_eq!(office.deliver().await, DeliveryOutcome::RetryScheduled);
    office.make_due().await;
    assert_eq!(office.deliver().await, DeliveryOutcome::Delivered);
    let sent = receiver.received_requests().await.unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].body, sent[1].body);
    assert_eq!(sent[0].headers["webhook-id"], sent[1].headers["webhook-id"]);
}

#[tokio::test]
async fn a_changed_or_removed_destination_never_gets_a_stored_event() {
    let first = Receiver::answering(204).await;
    let second = Receiver::answering(204).await;
    let bound = destination(&first.url());
    let f = Fixture::new(hooked_project()).await;
    activate(&f, 'a').await;
    let office = Office::serve(f, 'a', [bound.clone()].into()).await;
    office.f.create("stays-put").await;

    // The same destination id now names another receiver.
    let mut changed = bound.clone();
    changed.1.url = Url::new(second.url()).unwrap();
    let office = Office::serve(office.f, 'a', [changed].into()).await;
    office.deliver_all().await;
    assert!(second.events().await.is_empty());
    let blocked = office
        .hooks
        .blocked_deliveries(office.f.store.clone())
        .await
        .unwrap();
    assert_eq!(blocked.len(), 1);
    assert_eq!(
        blocked[0].logical_destination_id.as_deref(),
        Some(DESTINATION)
    );
    assert_eq!(blocked[0].unfinished, 1);
    // A new event goes to the new receiver, past the one held back.
    office.f.create("new-receiver").await;
    office.deliver_all().await;
    assert_eq!(second.events().await.len(), 1);

    // A later package has no hook, and the runtime file no destination.
    let mut f = office.f;
    f.project.hooks.clear();
    activate(&f, 'b').await;
    let office = Office::serve(f, 'b', BTreeMap::new()).await;
    office.f.create("nobody-told").await;
    office.deliver_all().await;
    assert_eq!(second.events().await.len(), 1);
    assert!(first.events().await.is_empty());

    // The original binding returns, and the stored event reaches it.
    let office = Office::serve(office.f, 'b', [bound].into()).await;
    office.deliver_all().await;
    assert_eq!(first.events().await.len(), 1);
    assert_eq!(second.events().await.len(), 1);
}

#[tokio::test]
async fn a_project_without_hooks_captures_nothing_and_works_as_before() {
    let mut project = hooked_project();
    project.as_object_mut().unwrap().remove("hooks");
    let f = Fixture::new(project).await;
    activate(&f, 'a').await;
    let office = Office::serve(f, 'a', BTreeMap::new()).await;
    let (request, task) = due_clock(&office.f, "quiet").await;
    office
        .f
        .service
        .process_due_review_clocks(100)
        .await
        .unwrap();
    assert!(office.states().await.is_empty());
    office.approve(task, "a").await;
    let second = office.f.task(request).await;
    assert!(matches!(
        office.approve(second, "b").await,
        ReviewTransition::Settled { .. }
    ));
    office.deliver_all().await;
    assert!(office.states().await.is_empty());
}

#[tokio::test]
async fn finished_events_are_pruned_and_waiting_ones_stay() {
    let receiver = Receiver::answering(204).await;
    let office = Office::open(hooked_project(), &receiver.url()).await;
    office.f.create("sent").await;
    office.deliver_all().await;
    office
        .f
        .db
        .batch_execute(
            "SET session_replication_role=replica;
             UPDATE registry_webhook_delivery_state SET updated_at=now()-interval '8 days',
                 delivered_at=now()-interval '8 days';
             UPDATE registry_outbox SET created_at=now()-interval '9 days',
                 payload_expires_at=now()-interval '2 days';
             SET session_replication_role=origin;",
        )
        .await
        .unwrap();
    office.f.create("waiting").await;
    office.f.store.prune_task_hook_deliveries().await.unwrap();
    assert_eq!(
        office.states().await,
        [("task.opened".to_owned(), "pending".to_owned(), 0)]
    );
    assert_eq!(
        office
            .f
            .db
            .query_one("SELECT count(*) FROM casework_task_hook_events", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
}

/// A database from before task hooks ends at schema version 216. Its open work is carried
/// over, nothing is announced for it, and its next change is.
#[tokio::test]
async fn open_work_of_a_database_without_task_hooks_survives_the_upgrade() {
    let f = Fixture::new(hooked_project()).await;
    f.db.batch_execute(
        "DROP TABLE casework_task_hook_events;
         DROP TABLE registry_webhook_delivery_state,registry_webhook_deliveries,registry_outbox CASCADE;
         DELETE FROM casework_schema_migrations WHERE version>216;",
    )
    .await
    .unwrap();
    let request = f.create("open-before").await;
    let task = f.task(request.request_id).await;
    let held = f.claim(task, "a").await;
    // Restore the 0216 request shape around the open task before applying.
    f.db.batch_execute("ALTER TABLE casework_review_requests DROP COLUMN answer_current")
        .await
        .unwrap();
    activate(&f, 'a').await;

    let receiver = Receiver::answering(204).await;
    let office = Office::serve(f, 'a', [destination(&receiver.url())].into()).await;
    office.deliver_all().await;
    assert!(office.states().await.is_empty());
    assert_eq!(
        office.f.holders().await,
        [(task, Some("a".to_owned()), held.revision)]
    );
    office
        .f
        .service
        .release_review_task(
            &actor("a", CaseworkActsAs::Staff),
            task,
            held.revision,
            "give-back",
        )
        .await
        .unwrap();
    office.deliver_all().await;
    assert_eq!(triggers(&receiver.events().await), ["new-task"]);
}

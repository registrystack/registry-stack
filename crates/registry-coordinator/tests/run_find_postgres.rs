// SPDX-License-Identifier: Apache-2.0
//! Which runs a caller finds, over several workflows and revisions at once.
//! Every selection is compared with the exact runs that it must hold.
//! Isolated synthetic PostgreSQL proof. Missing database configuration fails.
#![cfg(feature = "postgres-test")]
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Duration, Utc};
use registry_coordinator::{
    definition::Definition,
    store::{Actor, RunListFilter, RunListOrder, RunListState, Store},
};
use registry_platform_crypto::sealed_value::{seal, Context};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use uuid::Uuid;

const WAIT: &str = "await-review";
const CALL: &str = "submit-review";
const ALPHA: &str = "alpha";
const BETA: &str = "beta";
/// A workflow that the narrow operator may not read.
const HIDDEN: &str = "hidden";
const REFUSED: &str = "product-refused";
const LOST: &str = "transport-uncertain";
const LATE: &str = "deadline-reached";

/// What happened to a run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Shape {
    Running,
    /// Waits for an answer until this many hours from now.
    Waiting(i64),
    Failed,
    /// An unknown result that a person must check.
    Unknown,
    /// Ended, and held again by a restore.
    UnderReview,
    Finished,
    /// Ended with an unknown result of its step.
    Doubtful,
    /// Ended with two unconfirmed reminders.
    Unconfirmed,
    /// Cancelled, and handed to the office.
    OfficeWork,
    Erased,
}

/// One run and what a caller must see of it.
#[derive(Clone, Debug)]
struct Placed {
    run: Uuid,
    workflow: &'static str,
    revision: String,
    step: &'static str,
    shape: Shape,
    state: &'static str,
    failure: Option<&'static str>,
    admitted_at: DateTime<Utc>,
    deadline_at: DateTime<Utc>,
    wait_ends_at: Option<DateTime<Utc>>,
}

impl Placed {
    fn uncertain(&self) -> bool {
        matches!(self.shape, Shape::Unknown | Shape::Doubtful)
    }
    fn unended(&self) -> bool {
        matches!(self.state, "running" | "attention" | "failed")
    }
    fn current(&self) -> bool {
        self.unended() || matches!(self.shape, Shape::Doubtful | Shape::Unconfirmed)
    }
}

struct World {
    namespace: String,
    store: Store,
    client: tokio_postgres::Client,
    runs: Vec<Placed>,
}

fn definition(workflow: &str, duty: &str) -> Definition {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("workflow.yaml"),
        include_str!("fixtures/review-wait/workflow.yaml"),
    )
    .unwrap();
    std::fs::write(
        project.path().join("functions.rhai"),
        include_str!("fixtures/review-wait/functions.rhai"),
    )
    .unwrap();
    let loaded = Definition::load(project.path()).expect("valid synthetic definition");
    let mut frozen: Value = serde_json::from_str(&loaded.snapshot().unwrap()).unwrap();
    let flow = &mut frozen["workflow"];
    flow["id"] = json!(workflow);
    flow["deadlineFollowUp"] = json!({"office": "permits", "work": duty});
    flow["presentation"] = json!({
        "label": format!("The {workflow} procedure"),
        "steps": {WAIT: {"label": "Wait for the office"}},
        "offices": {"permits": "Permit office"},
    });
    Definition::from_snapshot(&frozen.to_string()).expect("valid synthetic snapshot")
}

fn actor(operator: bool) -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: if operator { "operator" } else { "owner" }.into(),
        client_id: "synthetic-client".into(),
        operator,
    }
}

fn flows(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

impl World {
    async fn empty() -> Self {
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").expect(
            "COORDINATOR_TEST_DATABASE_URL must name a disposable synthetic PostgreSQL 17+ database",
        );
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&url, &namespace)
            .await
            .expect("local disposable connection");
        store.migrate().await.expect("isolated migration");
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .expect("test connection");
        tokio::spawn(async move {
            connection.await.expect("test connection finishes");
        });
        Self {
            namespace,
            store,
            client,
            runs: vec![],
        }
    }

    /// Two served workflows and a hidden one. One group alone fills more than
    /// a page, and one workflow has runs of an older revision.
    async fn populated() -> Self {
        let mut world = Self::empty().await;
        let old = definition(ALPHA, "Confirm any earlier effects");
        let new = definition(ALPHA, "Confirm every earlier effect");
        assert_ne!(old.digest, new.digest);
        let beta = definition(BETA, "Confirm any earlier effects");
        let hidden = definition(HIDDEN, "Confirm any earlier effects");
        for definition in [&old, &hidden] {
            for shape in [
                Shape::Failed,
                Shape::Failed,
                Shape::UnderReview,
                Shape::Finished,
                Shape::Doubtful,
                Shape::Unconfirmed,
                Shape::OfficeWork,
                Shape::OfficeWork,
                Shape::Erased,
                Shape::Unknown,
            ] {
                world.place(definition, shape, 30 * 24).await;
            }
        }
        for hours in 0..105 {
            let ends = if hours % 35 == 0 { 24 } else { 240 };
            world
                .place(&old, Shape::Waiting(ends), 30 * 24 + hours % 7)
                .await;
        }
        for hours in [3, -1] {
            world.place(&new, Shape::Running, hours).await;
        }
        world.place(&beta, Shape::Running, 30 * 24).await;
        world.place(&beta, Shape::Unknown, 30 * 24).await;
        world.place(&beta, Shape::OfficeWork, 30 * 24).await;
        world
    }

    /// Admit a run and bring its rows into the shape, with its time limit this
    /// many hours from now.
    async fn place(&mut self, definition: &Definition, shape: Shape, limit: i64) -> Uuid {
        let run = self
            .store
            .admit_owned(
                definition,
                json!({
                    "applicationId": Uuid::new_v4(),
                    "applicationVersion": "1",
                    "applicationDigest": format!("sha256:{}", "a".repeat(64)),
                    "email": "applicant@example.invalid",
                }),
                &actor(false),
                &Uuid::new_v4().to_string(),
                "binding-a",
            )
            .await
            .expect("admit");
        const SETTLED: &str = "attempt=1,next_attempt_at=NULL";
        let (state, failure, stored, job) = match shape {
            Shape::Running | Shape::Waiting(_) => ("running", None, "", String::new()),
            Shape::Failed => (
                "failed",
                Some(REFUSED),
                "state='failed',state_since=clock_timestamp()",
                format!("state='dead-lettered',dead_lettered_at=clock_timestamp(),{SETTLED}"),
            ),
            Shape::Unknown => (
                "attention",
                Some(LOST),
                "state='attention',state_since=clock_timestamp()",
                format!("state='unknown',uncertain=true,{SETTLED}"),
            ),
            Shape::UnderReview => (
                "attention",
                Some(LATE),
                "state='expired',state_since=clock_timestamp(),restore_review_required=true",
                format!("state='expired',expired_at=clock_timestamp(),{SETTLED}"),
            ),
            Shape::Finished => (
                "finished",
                None,
                "state='finished',outcome='rejected',state_since=clock_timestamp()",
                format!("state='delivered',delivered_at=clock_timestamp(),{SETTLED}"),
            ),
            Shape::Doubtful => (
                "expired",
                Some(LATE),
                "state='expired',state_since=clock_timestamp()",
                format!("state='expired',expired_at=clock_timestamp(),uncertain=true,{SETTLED}"),
            ),
            Shape::Unconfirmed => (
                "expired",
                Some(LATE),
                "state='expired',state_since=clock_timestamp()",
                format!("state='expired',expired_at=clock_timestamp(),{SETTLED}"),
            ),
            Shape::OfficeWork => (
                "cancelled",
                None,
                "state='cancelled',cancel_requested=true,state_since=clock_timestamp()",
                format!("state='cancelled',{SETTLED}"),
            ),
            Shape::Erased => (
                "expired",
                Some(LATE),
                "state='expired',state_since=clock_timestamp(),snapshot=NULL,input=NULL,outputs=NULL,payload_erased_at=clock_timestamp()",
                format!("state='expired',expired_at=clock_timestamp(),{SETTLED}"),
            ),
        };
        let ns = self.namespace.clone();
        let stored = if stored.is_empty() {
            String::new()
        } else {
            format!(",{stored}")
        };
        let row = self
            .client
            .query_one(
                &format!(
                    "UPDATE {ns}.runs SET deadline_at=clock_timestamp()+$2::bigint*interval '1 hour',failure_code=$3{stored}
                     WHERE run_id=$1 RETURNING admitted_at,deadline_at"
                ),
                &[&run, &limit, &failure],
            )
            .await
            .unwrap();
        if !job.is_empty() {
            self.client
                .execute(
                    &format!("UPDATE {ns}.jobs SET {job} WHERE run_id=$1"),
                    &[&run],
                )
                .await
                .unwrap();
        }
        let mut step = CALL;
        let mut wait_ends_at = None;
        match shape {
            Shape::Waiting(hours) => {
                step = WAIT;
                self.client
                    .batch_execute(&format!(
                        "UPDATE {ns}.runs SET step='{WAIT}' WHERE run_id='{run}';
                         UPDATE {ns}.jobs SET step='{WAIT}' WHERE run_id='{run}'"
                    ))
                    .await
                    .unwrap();
                let wait = self
                    .client
                    .query_one(
                        &format!(
                            "INSERT INTO {ns}.completion_waits(run_id,step,wait_key,timeout_at)
                             VALUES ($1,$2,'synthetic',clock_timestamp()+$3::bigint*interval '1 hour') RETURNING timeout_at"
                        ),
                        &[&run, &WAIT, &hours],
                    )
                    .await
                    .unwrap();
                wait_ends_at = Some(wait.get(0));
            }
            Shape::Unconfirmed => {
                for visit in 1..=2 {
                    self.work(run, visit, "unknown", &json!({})).await;
                }
            }
            Shape::OfficeWork => {
                let body = self.sealed(
                    run,
                    "follow-up",
                    CALL,
                    &json!({"office": "permits", "work": "Check the request", "resolution": "recorded-reference"}),
                );
                self.work(run, 0, "open", &body).await;
            }
            _ => {}
        }
        self.runs.push(Placed {
            run,
            workflow: [ALPHA, BETA, HIDDEN]
                .into_iter()
                .find(|name| *name == definition.workflow.id)
                .unwrap(),
            revision: definition.digest.clone(),
            step,
            shape,
            state,
            failure,
            admitted_at: row.get(0),
            deadline_at: row.get(1),
            wait_ends_at,
        });
        run
    }

    async fn work(&self, run: Uuid, visit: i32, state: &str, body: &Value) {
        let added = self
            .client
            .execute(
                &format!(
                    "INSERT INTO {0}.run_work(run_id,workflow_id,step,visit,state,office_key,body)
                     SELECT run_id,workflow_id,step,$2::int,$3,CASE WHEN $2::int=0 THEN stop_office END,$4 FROM {0}.runs WHERE run_id=$1",
                    self.namespace
                ),
                &[&run, &visit, &state, body],
            )
            .await
            .unwrap();
        assert_eq!(added, 1);
    }

    fn sealed(&self, run: Uuid, purpose: &str, step: &str, value: &Value) -> Value {
        let envelope = seal(
            &[0x11; 32],
            &Context {
                domain: "registry-coordinator/state/v1",
                scope: &[&self.namespace, &run.to_string(), purpose, step],
                key_version: 1,
            },
            &serde_json::to_vec(value).unwrap(),
        )
        .unwrap();
        json!({"sealedCoordinatorV1": STANDARD.encode(envelope)})
    }

    /// The runs that must be found, in the order of the list.
    fn expected(&self, order: RunListOrder, select: impl Fn(&Placed) -> bool) -> Vec<Uuid> {
        let mut runs: Vec<&Placed> = self.runs.iter().filter(|run| select(run)).collect();
        match order {
            RunListOrder::Admitted => {
                runs.sort_by_key(|run| std::cmp::Reverse((run.admitted_at, run.run)));
            }
            RunListOrder::Deadline => runs.sort_by_key(|run| (run.deadline_at, run.run)),
        }
        runs.iter().map(|run| run.run).collect()
    }

    /// Every run of a list, read in pages of this size.
    async fn listed(
        &self,
        limit: u32,
        filter: &RunListFilter,
        actor: &Actor,
        workflows: &[&str],
    ) -> Vec<Uuid> {
        let mut runs = vec![];
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .store
                .list_owned_page(
                    limit,
                    cursor.as_deref(),
                    filter.clone(),
                    actor,
                    &flows(workflows),
                )
                .await
                .expect("list");
            assert!(page.runs.len() <= limit as usize);
            runs.extend(page.runs.iter().map(|run| run.run_id));
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => return runs,
            }
        }
    }
}

fn of(workflow: &str) -> RunListFilter {
    RunListFilter {
        workflow: Some(workflow.into()),
        ..RunListFilter::default()
    }
}

#[tokio::test]
async fn every_filter_selects_its_exact_runs_before_paging() {
    let world = World::populated().await;
    let old = world.runs[0].revision.clone();
    let soon = Utc::now() + Duration::hours(12);
    let later = Utc::now() + Duration::days(2);
    type Selects = Box<dyn Fn(&Placed) -> bool>;
    let any = RunListFilter::default;
    let revision = old.clone();
    let cases: Vec<(RunListFilter, Selects)> = vec![
        (any(), Box::new(|_| true)),
        (of(ALPHA), Box::new(|run| run.workflow == ALPHA)),
        (
            RunListFilter {
                workflow_revision: Some(old),
                ..of(ALPHA)
            },
            Box::new(move |run| run.workflow == ALPHA && run.revision == revision),
        ),
        (
            RunListFilter {
                step: Some(WAIT.into()),
                ..of(ALPHA)
            },
            Box::new(|run| run.workflow == ALPHA && run.step == WAIT),
        ),
        (
            RunListFilter {
                failure_code: Some(REFUSED.into()),
                ..any()
            },
            Box::new(|run| run.failure == Some(REFUSED)),
        ),
        (
            RunListFilter {
                failure_code: Some("none".into()),
                ..any()
            },
            Box::new(|run| run.failure.is_none()),
        ),
        (
            RunListFilter {
                uncertain: Some(true),
                ..any()
            },
            Box::new(Placed::uncertain),
        ),
        (
            RunListFilter {
                uncertain: Some(false),
                ..any()
            },
            Box::new(|run| !run.uncertain()),
        ),
        (
            RunListFilter {
                current: true,
                ..any()
            },
            Box::new(Placed::current),
        ),
        (
            RunListFilter {
                current: true,
                state: Some(RunListState::Expired),
                ..any()
            },
            Box::new(|run| run.current() && run.state == "expired"),
        ),
        (
            RunListFilter {
                attention: Some(true),
                ..any()
            },
            Box::new(|run| matches!(run.state, "attention" | "failed")),
        ),
        (
            RunListFilter {
                waiting: true,
                ..any()
            },
            Box::new(|run| run.wait_ends_at.is_some()),
        ),
        (
            RunListFilter {
                wait_ends_before: Some(later),
                ..any()
            },
            Box::new(move |run| run.wait_ends_at.is_some_and(|ends| ends < later)),
        ),
        (
            RunListFilter {
                deadline_before: Some(soon),
                ..any()
            },
            Box::new(move |run| run.unended() && run.deadline_at < soon),
        ),
        (
            RunListFilter {
                unknown_reminders: true,
                ..any()
            },
            Box::new(|run| run.shape == Shape::Unconfirmed),
        ),
        (
            RunListFilter {
                office: Some("permits".into()),
                ..any()
            },
            Box::new(|run| {
                run.shape == Shape::OfficeWork || matches!(run.state, "attention" | "failed")
            }),
        ),
        (
            RunListFilter {
                office: Some("permits".into()),
                open_work: true,
                ..any()
            },
            Box::new(|run| run.shape == Shape::OfficeWork),
        ),
        (
            RunListFilter {
                open_work: true,
                ..any()
            },
            Box::new(|run| run.shape == Shape::OfficeWork),
        ),
        (
            RunListFilter {
                office: Some("another-office".into()),
                ..any()
            },
            Box::new(|_| false),
        ),
    ];
    for (filter, selects) in &cases {
        for order in [RunListOrder::Admitted, RunListOrder::Deadline] {
            let filter = RunListFilter {
                order,
                ..filter.clone()
            };
            for allowed in [&[ALPHA, BETA, HIDDEN][..], &[ALPHA, BETA], &[BETA]] {
                let expected = world.expected(order, |run| {
                    selects(run)
                        && allowed.contains(&run.workflow)
                        && (order == RunListOrder::Admitted || run.unended())
                });
                assert_eq!(
                    world.listed(100, &filter, &actor(true), allowed).await,
                    expected,
                    "{filter:?} over {allowed:?}"
                );
            }
        }
    }
    let waiting = RunListFilter {
        waiting: true,
        order: RunListOrder::Deadline,
        ..of(ALPHA)
    };
    let expected = world.expected(RunListOrder::Deadline, |run| run.wait_ends_at.is_some());
    assert_eq!(expected.len(), 105);
    assert_eq!(
        world.listed(7, &waiting, &actor(true), &[ALPHA]).await,
        expected,
        "small pages neither repeat nor lose a run with an equal limit"
    );
}

#[tokio::test]
async fn a_workflow_outside_the_policy_looks_like_an_absent_one() {
    let world = World::populated().await;
    let narrow = [ALPHA, BETA];
    for name in [HIDDEN, "absent"] {
        for filter in [
            of(name),
            RunListFilter {
                current: true,
                order: RunListOrder::Deadline,
                ..of(name)
            },
            RunListFilter {
                workflow_revision: Some(world.runs[10].revision.clone()),
                step: Some(CALL.into()),
                ..of(name)
            },
        ] {
            let page = world
                .store
                .list_owned_page(1, None, filter, &actor(true), &flows(&narrow))
                .await
                .unwrap();
            assert_eq!(
                serde_json::to_value(page).unwrap(),
                json!({"runs": []}),
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn a_requester_finds_own_runs_and_no_operator_facts() {
    let world = World::populated().await;
    let served = [ALPHA, BETA];
    assert_eq!(
        world.listed(100, &of(BETA), &actor(false), &served).await,
        world.expected(RunListOrder::Admitted, |run| run.workflow == BETA)
    );
    let stranger = Actor {
        subject: "somebody-else".into(),
        ..actor(false)
    };
    assert!(world
        .listed(100, &of(BETA), &stranger, &served)
        .await
        .is_empty());
    for filter in [
        RunListFilter {
            current: true,
            ..of(BETA)
        },
        RunListFilter {
            waiting: true,
            ..of(BETA)
        },
        RunListFilter {
            wait_ends_before: Some(Utc::now()),
            ..of(BETA)
        },
        RunListFilter {
            open_work: true,
            ..of(BETA)
        },
    ] {
        let refused = world
            .store
            .list_owned_page(10, None, filter, &actor(false), &flows(&served))
            .await;
        assert_eq!(refused.unwrap_err().code, "access.denied");
    }
}

#[tokio::test]
async fn a_cursor_continues_only_the_list_that_gave_it() {
    let world = World::populated().await;
    let served = flows(&[ALPHA, BETA]);
    let base = RunListFilter {
        current: true,
        ..of(ALPHA)
    };
    let first = world
        .store
        .list_owned_page(5, None, base.clone(), &actor(true), &served)
        .await
        .unwrap();
    let cursor = first.next_cursor.expect("another page");
    let revision = world.runs[0].revision.clone();
    let now = Utc::now();
    for changed in [
        RunListFilter {
            workflow: Some(BETA.into()),
            ..base.clone()
        },
        RunListFilter {
            workflow_revision: Some(revision),
            ..base.clone()
        },
        RunListFilter {
            step: Some(WAIT.into()),
            ..base.clone()
        },
        RunListFilter {
            failure_code: Some("none".into()),
            ..base.clone()
        },
        RunListFilter {
            uncertain: Some(false),
            ..base.clone()
        },
        RunListFilter {
            current: false,
            ..base.clone()
        },
        RunListFilter {
            waiting: true,
            ..base.clone()
        },
        RunListFilter {
            deadline_before: Some(now),
            ..base.clone()
        },
        RunListFilter {
            wait_ends_before: Some(now),
            ..base.clone()
        },
        RunListFilter {
            open_work: true,
            ..base.clone()
        },
        RunListFilter {
            order: RunListOrder::Deadline,
            ..base.clone()
        },
    ] {
        let refused = world
            .store
            .list_owned_page(5, Some(&cursor), changed.clone(), &actor(true), &served)
            .await;
        assert_eq!(refused.unwrap_err().code, "request.invalid", "{changed:?}");
    }
    let mut earlier: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&cursor).unwrap()).unwrap();
    assert_eq!(earlier["version"], 3);
    earlier["version"] = json!(2);
    let earlier = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&earlier).unwrap());
    let refused = world
        .store
        .list_owned_page(5, Some(&earlier), base.clone(), &actor(true), &served)
        .await;
    assert_eq!(refused.unwrap_err().code, "request.invalid");

    let next = world
        .store
        .list_owned_page(5, Some(&cursor), base, &actor(true), &served)
        .await
        .unwrap();
    let seen: BTreeSet<Uuid> = first
        .runs
        .iter()
        .chain(&next.runs)
        .map(|run| run.run_id)
        .collect();
    assert_eq!(seen.len(), 10);
}

#[tokio::test]
async fn a_step_or_a_revision_needs_its_workflow() {
    let world = World::empty().await;
    for filter in [
        RunListFilter {
            step: Some(WAIT.into()),
            ..RunListFilter::default()
        },
        RunListFilter {
            workflow_revision: Some(format!("sha256:{}", "0".repeat(64))),
            ..RunListFilter::default()
        },
    ] {
        let refused = world
            .store
            .list_owned_page(5, None, filter, &actor(true), &flows(&[ALPHA]))
            .await;
        assert_eq!(refused.unwrap_err().code, "request.invalid");
    }
}

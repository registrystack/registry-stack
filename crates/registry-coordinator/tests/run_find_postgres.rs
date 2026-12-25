// SPDX-License-Identifier: Apache-2.0
//! Which runs a caller finds and counts, over several workflows and revisions
//! at once. Every selection is compared with the exact runs that it must hold,
//! and every count with the list that it opens.
//! Isolated synthetic PostgreSQL proof. Missing database configuration fails.
#![cfg(feature = "postgres-test")]
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Duration, Utc};
use registry_coordinator::{
    case_reference::CaseReferenceValue,
    definition::Definition,
    reason::{CoordinatorReason, CoordinatorReasonCode},
    store::{
        Actor, RanOut, RunCountQuery, RunCounts, RunGroup, RunListFilter, RunListOrder,
        RunListState, Store,
    },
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
const UNPROVEN: &str = "withdrawal-unconfirmed";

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
    /// Ended while nobody knows whether its review request is closed.
    Unwithdrawn,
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
        self.unended()
            || matches!(
                self.shape,
                Shape::Doubtful | Shape::Unconfirmed | Shape::Unwithdrawn
            )
    }
}

struct World {
    namespace: String,
    store: Store,
    client: tokio_postgres::Client,
    runs: Vec<Placed>,
    /// The active package of the first workflow: its newest revision, with
    /// other names than its runs were admitted with.
    active: Option<Definition>,
}

fn definition(workflow: &str, duty: &str) -> Definition {
    named(
        workflow,
        duty,
        &format!("The {workflow} procedure"),
        "Permit office",
    )
}

fn named(workflow: &str, duty: &str, label: &str, office: &str) -> Definition {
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
        "label": label,
        "steps": {WAIT: {"label": "Wait for the office"}},
        "offices": {"permits": office},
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
            active: None,
        }
    }

    /// Two served workflows and a hidden one. One group alone fills more than
    /// a page, and one workflow has runs of an older revision.
    async fn populated() -> Self {
        let mut world = Self::empty().await;
        let old = definition(ALPHA, "Confirm any earlier effects");
        let new = definition(ALPHA, "Confirm every earlier effect");
        assert_ne!(old.digest, new.digest);
        let active = named(
            ALPHA,
            "Confirm every earlier effect",
            "Alpha today",
            "Permit desk",
        );
        assert_eq!(active.digest, new.digest, "names are not in a revision");
        world.active = Some(active);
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
                Shape::Unwithdrawn,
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
            Shape::Unwithdrawn => (
                "expired",
                Some(UNPROVEN),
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
                self.duty(run).await;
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

    /// Copy a run and its step this many times, without its sealed contents.
    /// `changes` are further columns of the copies, as arguments of
    /// `jsonb_build_object` over the number `n` of a copy.
    async fn copy(&self, run: Uuid, times: i32, changes: &str) {
        let ns = &self.namespace;
        for (table, own) in [
            (
                "runs",
                format!(
                    ",'start_identity',o.run_id::text||'-'||n,'snapshot',NULL,'input',NULL,'outputs',NULL,{changes}"
                ),
            ),
            ("jobs", String::new()),
            ("completion_waits", String::new()),
            ("run_work", String::new()),
        ] {
            self.client
                .execute(
                    &format!(
                        "INSERT INTO {ns}.{table} SELECT c.* FROM {ns}.{table} o CROSS JOIN generate_series(1,$2::int) n
                         CROSS JOIN LATERAL jsonb_populate_record(o,jsonb_build_object('run_id',md5(o.run_id::text||n)::uuid{own})) c
                         WHERE o.run_id=$1"
                    ),
                    &[&run, &times],
                )
                .await
                .unwrap();
        }
    }

    /// Tell in the history that something happened at a step, this long ago.
    async fn tell(&self, run: Uuid, kind: &str, step: &str, cause: Option<&str>, hours: i64) {
        let added = self
            .client
            .execute(
                &format!(
                    "INSERT INTO {0}.run_history(run_id,workflow_id,recorded_at,kind,step,cause)
                     SELECT run_id,workflow_id,clock_timestamp()-$2::bigint*interval '1 hour',$3,$4,$5 FROM {0}.runs WHERE run_id=$1",
                    self.namespace
                ),
                &[&run, &hours, &kind, &step, &cause],
            )
            .await
            .unwrap();
        assert_eq!(added, 1);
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

    /// Open work for the office of a run.
    async fn duty(&self, run: Uuid) {
        let body = self.sealed(
            run,
            "follow-up",
            CALL,
            &json!({"office": "permits", "work": "Check the request", "resolution": "recorded-reference"}),
        );
        self.work(run, 0, "open", &body).await;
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

    async fn counted(&self, query: &RunCountQuery, workflows: &[&str]) -> RunCounts {
        self.store
            .count_owned(query, &actor(true), &flows(workflows), |workflow| {
                self.active.as_ref().filter(|_| workflow == ALPHA)
            })
            .await
            .expect("counts")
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

fn out_of_time(which: RanOut, after: DateTime<Utc>, before: DateTime<Utc>) -> RunListFilter {
    RunListFilter {
        ran_out: Some(which),
        ran_out_after: Some(after),
        ran_out_before: Some(before),
        ..RunListFilter::default()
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

/// The list that a group opens.
fn list_of(group: &RunGroup) -> RunListFilter {
    let state = serde_json::from_value(json!(group.state)).expect("a state of the list");
    RunListFilter {
        workflow_revision: Some(group.workflow_revision.clone()),
        step: Some(group.step.clone()),
        state: Some(state),
        failure_code: Some(group.failure_code.clone().unwrap_or_else(|| "none".into())),
        uncertain: Some(group.uncertain),
        current: true,
        ..of(&group.workflow)
    }
}

#[tokio::test]
async fn every_count_opens_its_exact_runs() {
    let world = World::populated().await;
    for allowed in [&[ALPHA, BETA, HIDDEN][..], &[ALPHA, BETA], &[BETA], &[]] {
        let counts = world.counted(&RunCountQuery::default(), allowed).await;
        assert_eq!(counts.scope.workflows, flows(allowed));
        assert!(!counts.truncated);
        assert_eq!(
            counts.deadline_before,
            counts.observed_at + Duration::hours(24)
        );
        assert_eq!(
            counts.wait_ends_before,
            counts.observed_at + Duration::days(2)
        );
        let operator = actor(true);
        let mut grouped = vec![];
        for group in &counts.groups {
            let list = list_of(group);
            let same = |run: &Placed| {
                run.current()
                    && run.workflow == group.workflow
                    && run.revision == group.workflow_revision
                    && run.step == group.step
                    && run.state == group.state
                    && run.failure == group.failure_code.as_deref()
                    && run.uncertain() == group.uncertain
            };
            let deadline_soon = |run: &Placed| {
                same(run) && run.unended() && run.deadline_at < counts.deadline_before
            };
            let waiting = |run: &Placed| same(run) && run.wait_ends_at.is_some();
            let ending_soon = |run: &Placed| {
                same(run)
                    && run
                        .wait_ends_at
                        .is_some_and(|ends| ends < counts.wait_ends_before)
            };
            for (count, filter, expected) in [
                (
                    group.count,
                    list.clone(),
                    world.expected(RunListOrder::Admitted, same),
                ),
                (
                    group.deadline_soon,
                    RunListFilter {
                        deadline_before: Some(counts.deadline_before),
                        ..list.clone()
                    },
                    world.expected(RunListOrder::Admitted, deadline_soon),
                ),
                (
                    group.waiting.count,
                    RunListFilter {
                        waiting: true,
                        ..list.clone()
                    },
                    world.expected(RunListOrder::Admitted, waiting),
                ),
                (
                    group.waiting.ending_soon,
                    RunListFilter {
                        wait_ends_before: Some(counts.wait_ends_before),
                        ..list.clone()
                    },
                    world.expected(RunListOrder::Admitted, ending_soon),
                ),
            ] {
                let listed = world.listed(100, &filter, &operator, allowed).await;
                assert_eq!(listed, expected, "{filter:?}");
                assert_eq!(count, expected.len() as i64, "{filter:?}");
            }
            let members: Vec<&Placed> = world.runs.iter().filter(|run| same(run)).collect();
            assert_eq!(
                Some(group.earliest_admitted_at),
                members.iter().map(|run| run.admitted_at).min()
            );
            assert_eq!(
                Some(group.latest_admitted_at),
                members.iter().map(|run| run.admitted_at).max()
            );
            assert_eq!(
                group.nearest_deadline_at,
                members
                    .iter()
                    .filter(|run| run.unended())
                    .map(|run| run.deadline_at)
                    .min()
            );
            assert_eq!(
                group.earliest_stopped_at.is_some(),
                group.state != "running"
            );
            assert_eq!(group.connection.as_deref(), Some("review"));
            grouped.extend(world.expected(RunListOrder::Admitted, same));
        }
        let mut current = world.expected(RunListOrder::Admitted, |run| {
            run.current() && allowed.contains(&run.workflow)
        });
        grouped.sort();
        current.sort();
        assert_eq!(grouped, current, "each current run is in one group");

        let mut offices = vec![];
        for work in &counts.office_work {
            let filter = RunListFilter {
                office: work.office.clone(),
                open_work: true,
                ..of(&work.workflow)
            };
            let expected = world.expected(RunListOrder::Admitted, |run| {
                run.workflow == work.workflow && run.shape == Shape::OfficeWork
            });
            assert_eq!(
                world.listed(100, &filter, &operator, allowed).await,
                expected
            );
            assert_eq!(work.count, expected.len() as i64);
            offices.push(work.workflow.as_str());
        }
        offices.sort_unstable();
        assert_eq!(offices, allowed);

        let reminders = RunListFilter {
            unknown_reminders: true,
            ..RunListFilter::default()
        };
        let expected = world.expected(RunListOrder::Admitted, |run| {
            run.shape == Shape::Unconfirmed && allowed.contains(&run.workflow)
        });
        assert_eq!(
            world.listed(100, &reminders, &operator, allowed).await,
            expected
        );
        assert_eq!(
            counts.runs_with_unconfirmed_reminder,
            expected.len() as i64,
            "two reminders of one run count once"
        );
    }
}

/// The runs are at another step now, or have ended. The number and its list
/// both speak of the time when the run ran out.
#[tokio::test]
async fn each_number_of_runs_out_of_time_opens_its_exact_runs() {
    let world = World::populated().await;
    let find = |workflow: &str, shape: Shape| {
        let run = world
            .runs
            .iter()
            .find(|run| run.workflow == workflow && run.shape == shape);
        run.unwrap().run
    };
    let waits = |run| (run, "wait-ended", WAIT, Some("time-limit"));
    let limits = |run, step| (run, "limit-reached", step, None);
    let (went_on, came_back) = (find(ALPHA, Shape::Running), find(ALPHA, Shape::Finished));
    let (unknown, expired) = (find(BETA, Shape::Unknown), find(ALPHA, Shape::Unconfirmed));
    let told = [
        (waits(went_on), 3),
        // Two visits of one run, and then its case limit at another step.
        (waits(came_back), 100),
        (waits(came_back), 5),
        (limits(came_back, CALL), 2),
        (limits(expired, WAIT), 24),
        // A stop for a person at the limit of the case.
        (limits(unknown, CALL), 30),
        (waits(find(HIDDEN, Shape::Finished)), 4),
        // Longer ago than seven days.
        (waits(find(ALPHA, Shape::Failed)), 10 * 24),
        (limits(find(BETA, Shape::Running), CALL), 20 * 24),
        // None of these is the time limit of the wait.
        ((expired, "wait-ended", WAIT, Some("case-limit")), 24),
        ((unknown, "wait-ended", WAIT, Some("service-deadline")), 6),
        ((unknown, "wait-ended", WAIT, Some("answer")), 6),
        ((unknown, "stopped", CALL, Some(LATE)), 6),
    ];
    for ((run, kind, step, cause), hours) in told {
        world.tell(run, kind, step, cause, hours).await;
    }

    let month = RunCountQuery {
        ran_out_after: Some(Utc::now() - Duration::days(31)),
        ran_out_before: Some(Utc::now() - Duration::days(1)),
        ..RunCountQuery::default()
    };
    let old = &world.runs[0].revision;
    let new = &world.active.as_ref().unwrap().digest;
    let beta = world.runs.iter().find(|run| run.workflow == BETA).unwrap();
    let hidden = world
        .runs
        .iter()
        .find(|run| run.workflow == HIDDEN)
        .unwrap();
    let week_of = |allowed: &[&str]| {
        // Most runs first, then by workflow, revision and step.
        let mut steps = vec![
            (ALPHA, old, WAIT, vec![expired], vec![came_back]),
            (ALPHA, old, CALL, vec![came_back], vec![]),
            (ALPHA, new, WAIT, vec![], vec![went_on]),
            (BETA, &beta.revision, CALL, vec![unknown], vec![]),
            (
                HIDDEN,
                &hidden.revision,
                WAIT,
                vec![],
                vec![find(HIDDEN, Shape::Finished)],
            ),
        ];
        steps.retain(|step| allowed.contains(&step.0));
        steps.sort_by_key(|(workflow, revision, step, case, wait)| {
            (
                std::cmp::Reverse(case.len() + wait.len()),
                *workflow,
                (*revision).clone(),
                *step,
            )
        });
        steps
    };
    let mut month_steps = vec![
        (
            ALPHA,
            old,
            WAIT,
            vec![expired],
            vec![came_back, find(ALPHA, Shape::Failed)],
        ),
        (
            BETA,
            &beta.revision,
            CALL,
            vec![unknown, find(BETA, Shape::Running)],
            vec![],
        ),
    ];
    month_steps.sort_by_key(|step| std::cmp::Reverse(step.3.len() + step.4.len()));
    for (query, allowed, expected) in [
        (
            RunCountQuery::default(),
            &[ALPHA, BETA, HIDDEN][..],
            week_of(&[ALPHA, BETA, HIDDEN]),
        ),
        (
            RunCountQuery::default(),
            &[ALPHA, BETA][..],
            week_of(&[ALPHA, BETA]),
        ),
        (RunCountQuery::default(), &[BETA][..], week_of(&[BETA])),
        (month, &[ALPHA, BETA][..], month_steps),
    ] {
        let counts = world.counted(&query, allowed).await;
        let (from, to) = (counts.ran_out.from, counts.ran_out.to);
        if query.ran_out_after.is_none() {
            assert_eq!((from, to), (to - Duration::days(7), counts.observed_at));
        } else {
            assert_eq!(Some(from), query.ran_out_after);
            assert_eq!(Some(to), query.ran_out_before);
        }
        let counted: Vec<_> = counts
            .ran_out
            .steps
            .iter()
            .map(|step| {
                (
                    step.workflow.as_str(),
                    &step.workflow_revision,
                    step.step.as_str(),
                    step.by_case_limit,
                    step.by_wait_limit,
                )
            })
            .collect();
        let numbers: Vec<_> = expected
            .iter()
            .map(|(workflow, revision, step, case, wait)| {
                let (case, wait) = (case.len() as i64, wait.len() as i64);
                (*workflow, *revision, *step, case, wait)
            })
            .collect();
        assert_eq!(counted, numbers, "{query:?} over {allowed:?}");
        // The names come from the active revision, and otherwise from a run
        // that keeps the revision, also when that run has ended.
        for step in &counts.ran_out.steps {
            let active = world.active.as_ref().unwrap();
            let label = if step.workflow_revision == active.digest {
                "Alpha today".to_owned()
            } else {
                format!("The {} procedure", step.workflow)
            };
            assert_eq!(step.workflow_label, Some(label));
            assert_eq!(
                step.step_label.as_deref(),
                (step.step == WAIT).then_some("Wait for the office")
            );
        }
        for (workflow, revision, step, case, wait) in &expected {
            for (which, runs) in [(RanOut::Case, case), (RanOut::Wait, wait)] {
                let filter = RunListFilter {
                    workflow: Some((*workflow).into()),
                    workflow_revision: Some((*revision).clone()),
                    ran_out_step: Some((*step).into()),
                    ..out_of_time(which, from, to)
                };
                assert_eq!(
                    world.listed(1, &filter, &actor(true), allowed).await,
                    world.expected(RunListOrder::Admitted, |run| runs.contains(&run.run)),
                    "{filter:?}"
                );
            }
        }
    }
    // Without a step the list holds every run that ran out, and other filters
    // still speak of the run as it is now.
    let (after, before) = (Utc::now() - Duration::days(7), Utc::now());
    for (state, runs) in [
        (None, vec![went_on, came_back]),
        (Some(RunListState::Running), vec![went_on]),
    ] {
        let filter = RunListFilter {
            state,
            ..out_of_time(RanOut::Wait, after, before)
        };
        assert_eq!(
            world
                .listed(10, &filter, &actor(true), &[ALPHA, BETA])
                .await,
            world.expected(RunListOrder::Admitted, |run| runs.contains(&run.run))
        );
    }
}

#[tokio::test]
async fn the_time_when_runs_ran_out_needs_a_period_of_at_most_31_days() {
    let world = World::empty().await;
    let now = Utc::now();
    let counted = |after: Option<DateTime<Utc>>, before: Option<DateTime<Utc>>| RunCountQuery {
        ran_out_after: after,
        ran_out_before: before,
        ..RunCountQuery::default()
    };
    for query in [
        counted(Some(now), None),
        counted(None, Some(now)),
        counted(Some(now), Some(now)),
        counted(
            Some(now - Duration::days(31) - Duration::seconds(1)),
            Some(now),
        ),
    ] {
        let listed = RunListFilter {
            ran_out: Some(RanOut::Case),
            ran_out_after: query.ran_out_after,
            ran_out_before: query.ran_out_before,
            ..RunListFilter::default()
        };
        let served = flows(&[ALPHA]);
        let refused = world
            .store
            .list_owned_page(5, None, listed, &actor(true), &served)
            .await;
        assert_eq!(refused.unwrap_err().code, "request.invalid");
        let refused = world
            .store
            .count_owned(&query, &actor(true), &served, |_| None)
            .await;
        assert_eq!(refused.unwrap_err().code, "request.invalid");
    }
    let longest = counted(Some(now - Duration::days(31)), Some(now));
    assert!(world
        .counted(&longest, &[ALPHA])
        .await
        .ran_out
        .steps
        .is_empty());
}

#[tokio::test]
async fn an_ended_run_stays_current_until_its_doubt_is_cleared() {
    let mut world = World::empty().await;
    let alpha = definition(ALPHA, "Confirm any earlier effects");
    let doubtful = world.place(&alpha, Shape::Doubtful, 30 * 24).await;
    let unconfirmed = world.place(&alpha, Shape::Unconfirmed, 30 * 24).await;
    world.place(&alpha, Shape::Finished, 30 * 24).await;
    let current = RunListFilter {
        current: true,
        ..of(ALPHA)
    };
    for (settle, left) in [
        ("SELECT 1", vec![unconfirmed, doubtful]),
        (
            "UPDATE {ns}.jobs SET uncertain=false WHERE uncertain",
            vec![unconfirmed],
        ),
        (
            "UPDATE {ns}.run_work SET state='rejected' WHERE state='unknown' AND visit=1",
            vec![unconfirmed],
        ),
        (
            "UPDATE {ns}.run_work SET state='rejected' WHERE state='unknown'",
            vec![],
        ),
    ] {
        world
            .client
            .batch_execute(&settle.replace("{ns}", &world.namespace))
            .await
            .unwrap();
        assert_eq!(
            world.listed(100, &current, &actor(true), &[ALPHA]).await,
            left,
            "{settle}"
        );
        let counts = world.counted(&RunCountQuery::default(), &[ALPHA]).await;
        assert_eq!(
            counts.groups.iter().map(|group| group.count).sum::<i64>(),
            left.len() as i64,
            "{settle}"
        );
    }
}

/// The office of the run closes its duty. Without an office, only the erasure
/// of the run takes it out of the lists.
#[tokio::test]
async fn an_unconfirmed_withdrawal_stays_current_until_its_duty_is_closed() {
    let mut world = World::empty().await;
    let alpha = definition(ALPHA, "Confirm any earlier effects");
    let alone = world.place(&alpha, Shape::Unwithdrawn, 30 * 24).await;
    let owned = world.place(&alpha, Shape::Unwithdrawn, 30 * 24).await;
    world.duty(owned).await;
    let current = RunListFilter {
        current: true,
        ..of(ALPHA)
    };
    for (settle, left) in [
        ("SELECT 1", vec![owned, alone]),
        (
            "UPDATE {ns}.run_work SET state='resolved',receipt='{}',resolved_at=clock_timestamp(),resolved_by='person'",
            vec![alone],
        ),
        (
            "UPDATE {ns}.runs SET snapshot=NULL,input=NULL,outputs=NULL,payload_erased_at=clock_timestamp()",
            vec![],
        ),
    ] {
        world
            .client
            .batch_execute(&settle.replace("{ns}", &world.namespace))
            .await
            .unwrap();
        assert_eq!(
            world.listed(100, &current, &actor(true), &[ALPHA]).await,
            left,
            "{settle}"
        );
        let counts = world.counted(&RunCountQuery::default(), &[ALPHA]).await;
        let grouped: i64 = counts.groups.iter().map(|group| group.count).sum();
        assert_eq!(grouped, left.len() as i64, "{settle}");
    }
}

#[tokio::test]
async fn an_operator_can_find_messages_that_were_not_sent() {
    let mut world = World::empty().await;
    let alpha = definition(ALPHA, "Confirm any earlier effects");
    let untold = world.place(&alpha, Shape::Waiting(240), 30 * 24).await;
    let unclear = world.place(&alpha, Shape::Waiting(240), 30 * 24).await;
    world.place(&alpha, Shape::Waiting(240), 30 * 24).await;
    let later = world.place(&alpha, Shape::Waiting(240), 30 * 24).await;
    world.work(untold, 1, "rejected", &json!({})).await;
    world.work(unclear, 1, "unknown", &json!({})).await;
    world.work(later, 1, "retry", &json!({})).await;
    for (state, found) in [("rejected", untold), ("unknown", unclear), ("retry", later)] {
        let filter = RunListFilter {
            rejected_reminders: state == "rejected",
            unknown_reminders: state == "unknown",
            retry_reminders: state == "retry",
            ..of(ALPHA)
        };
        assert!(filter.reads_operator_facts());
        assert_eq!(
            world.listed(100, &filter, &actor(true), &[ALPHA]).await,
            [found]
        );
    }
}

#[tokio::test]
async fn counts_name_their_groups_and_put_the_most_urgent_first() {
    let world = World::populated().await;
    let served = [ALPHA, BETA];
    let counts = world.counted(&RunCountQuery::default(), &served).await;
    let active = world.active.as_ref().unwrap();
    for group in &counts.groups {
        let label = if group.workflow_revision == active.digest {
            "Alpha today".to_owned()
        } else {
            format!("The {} procedure", group.workflow)
        };
        assert_eq!(group.workflow_label, Some(label));
        assert_eq!(
            group.step_label.as_deref(),
            (group.step == WAIT).then_some("Wait for the office")
        );
    }
    let offices: Vec<_> = counts
        .office_work
        .iter()
        .map(|work| (work.workflow.as_str(), work.office_label.as_deref()))
        .collect();
    assert_eq!(
        offices,
        [(ALPHA, Some("Permit desk")), (BETA, Some("Permit office"))]
    );
    let urgency: Vec<_> = counts
        .groups
        .iter()
        .map(|group| {
            (
                !matches!(group.state.as_str(), "attention" | "failed"),
                group.nearest_deadline_at.is_none(),
                group.nearest_deadline_at,
            )
        })
        .collect();
    assert!(urgency.is_sorted(), "{urgency:?}");

    let times = RunCountQuery {
        workflow: Some(ALPHA.into()),
        deadline_before: Some(Utc::now()),
        wait_ends_before: Some(Utc::now() + Duration::days(30)),
        ..RunCountQuery::default()
    };
    let narrowed = world.counted(&times, &served).await;
    assert_eq!(narrowed.scope.workflows, [ALPHA]);
    assert!(narrowed.groups.iter().all(|group| group.workflow == ALPHA));
    assert_eq!(
        narrowed
            .groups
            .iter()
            .map(|group| group.deadline_soon)
            .sum::<i64>(),
        1
    );
    assert_eq!(
        narrowed
            .groups
            .iter()
            .map(|group| group.waiting.ending_soon)
            .sum::<i64>(),
        105
    );
}

#[tokio::test]
async fn counts_of_a_workflow_outside_the_policy_look_like_an_absent_one() {
    let world = World::populated().await;
    for name in [HIDDEN, "absent"] {
        let query = RunCountQuery {
            workflow: Some(name.into()),
            ..RunCountQuery::default()
        };
        let counts = world.counted(&query, &[ALPHA, BETA]).await;
        let mut answer = serde_json::to_value(counts).unwrap();
        for time in ["observedAt", "deadlineBefore", "waitEndsBefore"] {
            assert!(answer.as_object_mut().unwrap().remove(time).is_some());
        }
        for time in ["from", "to"] {
            assert!(answer["ranOut"]
                .as_object_mut()
                .unwrap()
                .remove(time)
                .is_some());
        }
        assert_eq!(
            answer,
            json!({"scope": {"workflows": []}, "truncated": false, "groups": [],
                "officeWork": [], "runsWithUnconfirmedReminder": 0, "ranOut": {"steps": []}}),
            "{name}"
        );
    }
    let refused = world
        .store
        .count_owned(
            &RunCountQuery::default(),
            &actor(false),
            &flows(&[ALPHA]),
            |_| None,
        )
        .await;
    assert_eq!(refused.unwrap_err().code, "access.denied");
}

/// A revision that this version refuses still names the service of its step,
/// and one record that cannot be read hides nothing but its own office.
#[tokio::test]
async fn counts_go_on_when_a_definition_or_an_office_record_cannot_be_used() {
    let mut world = World::empty().await;
    let (alpha, beta) = (
        definition(ALPHA, "Confirm any earlier effects"),
        definition(BETA, "Confirm any earlier effects"),
    );
    let refused = world.place(&alpha, Shape::Waiting(240), 30 * 24).await;
    let mut snapshot: Value = serde_json::from_str(&alpha.snapshot().unwrap()).unwrap();
    snapshot["interpreterAbi"] = json!("unsupported-interpreter-abi");
    assert!(Definition::from_snapshot(&snapshot.to_string()).is_err());
    let snapshot = world.sealed(refused, "snapshot", "", &json!(snapshot.to_string()));
    let unreadable = world.place(&alpha, Shape::OfficeWork, 30 * 24).await;
    world.place(&beta, Shape::OfficeWork, 30 * 24).await;
    // Sealed for another purpose, so that opening it fails.
    let work = world.sealed(unreadable, "resolution", CALL, &json!({}));
    for (statement, run, value) in [
        (
            "UPDATE ns.runs SET snapshot=$2 WHERE run_id=$1",
            refused,
            &snapshot,
        ),
        (
            "UPDATE ns.run_work SET body=$2 WHERE run_id=$1",
            unreadable,
            &work,
        ),
    ] {
        let statement = statement.replace("ns.", &format!("{}.", world.namespace));
        let changed = world.client.execute(&statement, &[&run, value]).await;
        assert_eq!(changed.unwrap(), 1);
    }

    let counts = world
        .counted(&RunCountQuery::default(), &[ALPHA, BETA])
        .await;
    assert_eq!(counts.groups.len(), 1, "{:?}", counts.groups);
    assert_eq!(counts.groups[0].connection.as_deref(), Some("review"));
    assert_eq!(
        counts.groups[0].step_label.as_deref(),
        Some("Wait for the office")
    );
    let offices: Vec<_> = counts
        .office_work
        .iter()
        .map(|work| {
            (
                work.workflow.as_str(),
                work.office.as_deref(),
                work.office_label.as_deref(),
                work.count,
            )
        })
        .collect();
    assert_eq!(
        offices,
        [
            (ALPHA, None, None, 1),
            (BETA, Some("permits"), Some("Permit office"), 1)
        ]
    );
}

#[tokio::test]
async fn too_many_groups_are_cut_and_said_to_be() {
    let mut world = World::empty().await;
    let alpha = definition(ALPHA, "Confirm any earlier effects");
    let failed = world.place(&alpha, Shape::Failed, 30 * 24).await;
    world.copy(failed, 1000, "'failure_code','code-'||n").await;
    world.place(&alpha, Shape::Running, 1).await;
    let counts = world.counted(&RunCountQuery::default(), &[ALPHA]).await;
    assert!(counts.truncated);
    assert_eq!(counts.groups.len(), 1000);
    assert!(counts.groups.iter().all(|group| group.state == "failed"));
}

#[tokio::test]
async fn a_count_that_takes_too_long_is_unavailable() {
    let world = World::empty().await;
    world
        .client
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE {}.runs IN ACCESS EXCLUSIVE MODE",
            world.namespace
        ))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let refused = world
        .store
        .count_owned(
            &RunCountQuery::default(),
            &actor(true),
            &flows(&[ALPHA]),
            |_| None,
        )
        .await;
    assert_eq!(refused.unwrap_err().code, "store-unavailable");
    assert!(started.elapsed() < std::time::Duration::from_secs(15));
    world.client.batch_execute("ROLLBACK").await.unwrap();
    world.counted(&RunCountQuery::default(), &[ALPHA]).await;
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
        out_of_time(RanOut::Wait, Utc::now() - Duration::days(7), Utc::now()),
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

/// The workflow, whose owner named the version of the application as the
/// reference of a case.
fn with_reference(workflow: &str) -> Definition {
    let plain = definition(workflow, "Confirm any earlier effects");
    let mut frozen: Value = serde_json::from_str(&plain.snapshot().unwrap()).unwrap();
    frozen["workflow"]["caseReference"] =
        json!({"path": "/applicationVersion", "label": "Application number"});
    let named = Definition::from_snapshot(&frozen.to_string()).unwrap();
    assert_ne!(named.digest, plain.digest);
    named
}

fn referring(reference: &str) -> RunListFilter {
    RunListFilter {
        case_reference: Some(CaseReferenceValue::parse(reference).unwrap()),
        ..RunListFilter::default()
    }
}

impl World {
    async fn start(&self, definition: &Definition, key: &str, number: &str) -> Uuid {
        let input = json!({
            "applicationId": Uuid::nil(),
            "applicationVersion": number,
            "applicationDigest": format!("sha256:{}", "a".repeat(64)),
            "email": "applicant@example.invalid",
        });
        self.store
            .admit_owned(definition, input, &actor(false), key, "binding-a")
            .await
            .unwrap()
    }

    /// The reference as an operator and as the requester of the run read it.
    async fn references(&self, run: Uuid) -> [Value; 2] {
        let mut read = vec![];
        for operator in [true, false] {
            let status = self
                .store
                .status_owned(run, &actor(operator))
                .await
                .unwrap();
            read.push(serde_json::to_value(status).unwrap()["caseReference"].take());
        }
        read.try_into().unwrap()
    }

    /// What the database holds of the reference: the sealed value and the key.
    async fn stored(&self, run: Uuid) -> (Option<Value>, Option<String>) {
        let row = self
            .client
            .query_one(
                &format!(
                    "SELECT case_reference,case_reference_key FROM {}.runs WHERE run_id=$1",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    }
}

#[tokio::test]
async fn a_reference_is_read_once_at_the_start_and_only_operators_see_it() {
    let world = World::empty().await;
    let named = with_reference(ALPHA);
    let shown = |value: Option<&str>| json!({"label": "Application number", "value": value});
    let run = world.start(&named, "first", "AP-2026-00017").await;
    assert_eq!(
        world.references(run).await,
        [shown(Some("AP-2026-00017")), Value::Null]
    );
    for (operator, expected) in [(true, json!("AP-2026-00017")), (false, Value::Null)] {
        let inspection = world
            .store
            .inspect_owned(run, "binding-a", &actor(operator))
            .await
            .unwrap();
        let inspection = serde_json::to_value(inspection).unwrap();
        assert_eq!(inspection["run"]["caseReference"]["value"], expected);
    }

    let (sealed, key) = world.stored(run).await;
    let in_clear = format!("{} {}", sealed.as_ref().unwrap(), key.as_ref().unwrap());
    assert!(!in_clear.contains("00017"), "{in_clear}");

    // The same start again is the same case, with the reference it has.
    assert_eq!(world.start(&named, "first", "AP-2026-00017").await, run);
    assert_eq!(world.stored(run).await, (sealed, key));

    let reason = CoordinatorReason {
        reason_code: CoordinatorReasonCode::RequestWithdrawn,
        operator_reference: None,
    };
    let stopped = world.start(&named, "stopped", "AP-2026-00018").await;
    for operator in [false, true] {
        let status = world
            .store
            .cancel_owned(stopped, &actor(operator), &reason)
            .await
            .unwrap();
        assert_eq!(status.case_reference.is_some(), operator);
    }

    // A start is never refused for its reference.
    let unfit = world.start(&named, "second", "Ada Lovelace").await;
    assert_eq!(world.references(unfit).await, [shown(None), Value::Null]);
    assert_eq!(world.stored(unfit).await, (None, None));

    // A procedure without the choice goes on as before, and its requester
    // reads the same as the one of a procedure with it.
    let plain = definition(BETA, "Confirm any earlier effects");
    let plain = world.start(&plain, "third", "AP-2026-00017").await;
    assert_eq!(world.references(plain).await, [Value::Null, Value::Null]);
    assert_eq!(world.stored(plain).await, (None, None));

    // A value that cannot be opened is not shown as a start without one.
    world
        .client
        .execute(
            &format!(
                "UPDATE {}.runs SET case_reference=input WHERE run_id=$1",
                world.namespace
            ),
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(world.references(run).await, [Value::Null, Value::Null]);
    // The search still finds it, and the run in the page shows no reference.
    let search = referring("AP-2026-00017");
    let page = world
        .store
        .list_owned_page(10, None, search, &actor(true), &flows(&[ALPHA]))
        .await
        .unwrap();
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].run_id, run);
    assert!(page.runs[0].case_reference.is_none());
}

#[tokio::test]
async fn a_search_for_a_reference_tells_nothing_of_another_workflow() {
    let world = World::empty().await;
    let mut placed = vec![];
    for name in [ALPHA, BETA, HIDDEN] {
        let named = with_reference(name);
        for (key, number) in [("one", "AP-17"), ("two", "AP-17"), ("three", "AP-170")] {
            let run = world.start(&named, &format!("{name}-{key}"), number).await;
            placed.push((name, number, run));
        }
    }
    let runs = |names: &[&str], number: &str| -> BTreeSet<Uuid> {
        let found = placed
            .iter()
            .filter(|(name, of, _)| names.contains(name) && *of == number);
        found.map(|(_, _, run)| *run).collect()
    };
    for names in [&[ALPHA, BETA][..], &[BETA]] {
        for limit in [1, 100] {
            let found = world
                .listed(limit, &referring("AP-17"), &actor(true), names)
                .await;
            assert_eq!(found.len(), 2 * names.len());
            assert_eq!(BTreeSet::from_iter(found), runs(names, "AP-17"));
        }
    }
    let of_beta = RunListFilter {
        workflow: Some(BETA.into()),
        ..referring("AP-170")
    };
    let found = world
        .listed(10, &of_beta, &actor(true), &[ALPHA, BETA])
        .await;
    assert_eq!(BTreeSet::from_iter(found), runs(&[BETA], "AP-170"));

    // A part of a reference, another case and a case of a workflow outside the
    // policy all look like a reference that does not exist.
    let of_hidden = RunListFilter {
        workflow: Some(HIDDEN.into()),
        ..referring("AP-17")
    };
    for filter in [
        referring("AP-1"),
        referring("AP-1700"),
        referring("ap-17"),
        referring("AP-404"),
        of_hidden,
    ] {
        let page = world
            .store
            .list_owned_page(1, None, filter, &actor(true), &flows(&[ALPHA, BETA]))
            .await
            .unwrap();
        assert_eq!(serde_json::to_value(page).unwrap(), json!({"runs": []}));
    }
    // The stored keys do not relate the workflows either.
    let mut keys = BTreeSet::new();
    for (_, _, run) in &placed {
        keys.insert(world.stored(*run).await.1.unwrap());
    }
    assert_eq!(keys.len(), 6, "one for each reference in each workflow");

    let refused = world
        .store
        .list_owned_page(
            10,
            None,
            referring("AP-17"),
            &actor(false),
            &flows(&[ALPHA]),
        )
        .await;
    assert_eq!(refused.unwrap_err().code, "access.denied");

    // A page continues only its own search, and shows no reference.
    let first = world
        .store
        .list_owned_page(1, None, referring("AP-17"), &actor(true), &flows(&[ALPHA]))
        .await
        .unwrap();
    let cursor = first.next_cursor.unwrap();
    let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(&cursor).unwrap()).unwrap();
    assert!(!decoded.contains("AP-17"), "{decoded}");
    let other = world
        .store
        .list_owned_page(
            1,
            Some(&cursor),
            referring("AP-170"),
            &actor(true),
            &flows(&[ALPHA]),
        )
        .await;
    assert_eq!(other.unwrap_err().code, "request.invalid");
}

#[tokio::test]
async fn retention_erases_a_reference_with_the_payload() {
    let mut world = World::empty().await;
    let named = with_reference(ALPHA);
    let run = world.place(&named, Shape::Finished, 30 * 24).await;
    let kept = world.place(&named, Shape::Running, 30 * 24).await;
    let search = referring("1");
    let found = world.listed(10, &search, &actor(true), &[ALPHA]).await;
    assert_eq!(BTreeSet::from_iter(found), BTreeSet::from([run, kept]));
    let ended = format!(
        "UPDATE {}.runs SET completed_at=clock_timestamp()-interval '2 days' WHERE run_id=$1",
        world.namespace
    );
    world.client.execute(&ended, &[&run]).await.unwrap();
    let erased = world
        .store
        .retain_terminal(Utc::now() - Duration::days(1), 100, &actor(true))
        .await
        .unwrap();
    assert_eq!(erased, 1);
    assert_eq!(world.stored(run).await, (None, None));
    assert_eq!(world.references(run).await, [Value::Null, Value::Null]);
    let found = world.listed(10, &search, &actor(true), &[ALPHA]).await;
    assert_eq!(found, [kept]);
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
            current: true,
            workflow: Some(ALPHA.into()),
            ..out_of_time(RanOut::Wait, now - Duration::days(7), now)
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

/// The rows that a measured plan read from each large table, and whether it
/// read one of them from start to end.
fn reads(node: &Value, rows: &mut f64, scanned: &mut BTreeSet<String>) {
    let number = |name: &str| node[name].as_f64().unwrap_or_default();
    if let Some(table) = node["Relation Name"].as_str() {
        *rows += number("Actual Loops")
            * (number("Actual Rows")
                + number("Rows Removed by Filter")
                + number("Rows Removed by Index Recheck"));
        if node["Node Type"] == "Seq Scan" {
            scanned.insert(table.to_owned());
        }
    }
    for child in node["Plans"].as_array().into_iter().flatten() {
        reads(child, rows, scanned);
    }
}

/// About 200,000 runs, most of them ended, to see which rows each read takes.
/// It runs alone, with `--ignored --nocapture`. The rows are the proof. The
/// times are only for reading.
#[tokio::test]
#[ignore = "workload of about 200,000 runs, run alone"]
async fn reads_of_a_large_installation_follow_the_runs_that_they_need() {
    let mut world = World::empty().await;
    let rare = definition(ALPHA, "Confirm any earlier effects");
    let busy = definition(ALPHA, "Confirm every earlier effect");
    let small = definition(BETA, "Confirm any earlier effects");
    let spread = "'admitted_at',o.admitted_at-n*interval '1 minute','deadline_at',o.deadline_at+n*interval '1 minute'";
    for (definition, shape, times) in [
        (&rare, Shape::Finished, 20),
        (&rare, Shape::Waiting(240), 5),
        (&busy, Shape::Finished, 184_000),
        (&busy, Shape::Waiting(240), 15_000),
        (&busy, Shape::Failed, 300),
        (&busy, Shape::Unknown, 100),
        (&busy, Shape::Doubtful, 50),
        (&busy, Shape::OfficeWork, 400),
        (&busy, Shape::Unconfirmed, 50),
        (&busy, Shape::Unwithdrawn, 50),
        (&small, Shape::Finished, 40),
        (&small, Shape::Waiting(240), 10),
    ] {
        let run = world.place(definition, shape, 30 * 24).await;
        world.copy(run, times, spread).await;
    }
    // One applicant with three cases among those of all others.
    let applicant = world.place(&busy, Shape::Waiting(240), 30 * 24).await;
    world.copy(applicant, 2, spread).await;
    // Every case of the busy workflow has a reference of its own.
    let referred = world
        .place(&with_reference(ALPHA), Shape::Waiting(240), 30 * 24)
        .await;
    let ns = &world.namespace;
    world
        .client
        .batch_execute(&format!(
            "UPDATE {ns}.runs SET case_reference='{{}}',case_reference_key=md5(run_id::text)
             WHERE run_id<>'{referred}' AND workflow_id='{ALPHA}'"
        ))
        .await
        .unwrap();
    let own = format!(
        "UPDATE {ns}.runs SET owner_hash='somebody else' WHERE owner_hash=(SELECT owner_hash FROM {ns}.runs WHERE run_id='{applicant}')
           AND run_id<>ALL(ARRAY['{applicant}'::uuid,md5('{applicant}'||1)::uuid,md5('{applicant}'||2)::uuid])"
    );
    world.client.batch_execute(&own).await.unwrap();
    // Every run ran out of a wait when it was admitted, so two hours of the
    // busy workflow hold about 120 of them.
    world
        .client
        .batch_execute(&format!(
            "INSERT INTO {ns}.run_history(run_id,workflow_id,recorded_at,kind,step,cause)
             SELECT run_id,workflow_id,admitted_at,'wait-ended','{WAIT}','time-limit' FROM {ns}.runs"
        ))
        .await
        .unwrap();
    // Every ended run sent one message, and an outage keeps 20 of them back.
    world
        .client
        .batch_execute(&format!(
            "INSERT INTO {ns}.run_work(run_id,workflow_id,step,visit,state,body,receipt)
             SELECT run_id,workflow_id,step,1,'accepted','{{}}','{{}}' FROM {ns}.runs WHERE state='finished'
             ON CONFLICT DO NOTHING;
             UPDATE {ns}.run_work SET state='retry',receipt=NULL WHERE (run_id,step,visit) IN (
               SELECT run_id,step,visit FROM {ns}.run_work
               WHERE workflow_id='{ALPHA}' AND state='accepted' ORDER BY run_id LIMIT 20)"
        ))
        .await
        .unwrap();
    for table in [
        "runs",
        "jobs",
        "completion_waits",
        "run_work",
        "run_history",
    ] {
        world
            .client
            .batch_execute(&format!("VACUUM ANALYZE {}.{table}", world.namespace))
            .await
            .unwrap();
    }
    let current = 15_500.0;
    let everything = flows(&[ALPHA, BETA]);
    let narrow = flows(&[BETA]);
    let mut plans = vec![];
    // Each number is the most rows that the read may take. 500 is far above the
    // rows of one page and far below the runs of the busy workflow, so a read
    // that goes through that workflow fails. The larger number is about four
    // rows for each current run. It shows a plan that got worse, and does not
    // prove that the plan is good.
    let operator = actor(true);
    let requester = actor(false);
    for (name, reader, filter, allowed, most) in [
        (
            "the runs of one applicant",
            &requester,
            RunListFilter::default(),
            &everything,
            500.0,
        ),
        (
            "the nearest time limits of one applicant",
            &requester,
            RunListFilter {
                order: RunListOrder::Deadline,
                ..RunListFilter::default()
            },
            &everything,
            500.0,
        ),
        (
            "a filter of one applicant that matches nothing",
            &requester,
            RunListFilter {
                failure_code: Some("no-such-code".into()),
                ..RunListFilter::default()
            },
            &everything,
            500.0,
        ),
        (
            "the cases with one reference",
            &operator,
            referring("1"),
            &everything,
            500.0,
        ),
        (
            "an old revision with few runs",
            &operator,
            RunListFilter {
                workflow_revision: Some(rare.digest.clone()),
                ..of(ALPHA)
            },
            &everything,
            500.0,
        ),
        (
            "the current revision with most runs",
            &operator,
            RunListFilter {
                workflow_revision: Some(busy.digest.clone()),
                ..of(ALPHA)
            },
            &everything,
            500.0,
        ),
        (
            "current runs of a busy workflow",
            &operator,
            RunListFilter {
                current: true,
                ..of(ALPHA)
            },
            &everything,
            4.0 * current,
        ),
        (
            "the nearest time limits",
            &operator,
            RunListFilter {
                order: RunListOrder::Deadline,
                ..RunListFilter::default()
            },
            &everything,
            500.0,
        ),
        (
            "messages that have not gone out",
            &operator,
            RunListFilter {
                retry_reminders: true,
                ..of(ALPHA)
            },
            &everything,
            500.0,
        ),
        (
            "current runs of a small workflow",
            &operator,
            RunListFilter {
                current: true,
                ..RunListFilter::default()
            },
            &narrow,
            500.0,
        ),
    ] {
        let plan = world
            .store
            .explain_run_list(50, &filter, reader, allowed)
            .await
            .unwrap();
        plans.push((name, plan, most));
    }
    let after = Utc::now() - Duration::days(60);
    let before = after + Duration::hours(2);
    let plan = world
        .store
        .explain_run_list(
            50,
            &out_of_time(RanOut::Wait, after, before),
            &operator,
            &everything,
        )
        .await
        .unwrap();
    plans.push(("runs out of time in two hours", plan, 1_000.0));
    let plan = world
        .store
        .explain_ran_out_counts(&everything, after, before)
        .await
        .unwrap();
    plans.push(("counts of two hours out of time", plan, 1_000.0));
    for (name, allowed, most) in [
        ("counts of everything", &everything, f64::INFINITY),
        ("counts of a small workflow", &narrow, 500.0),
    ] {
        let plan = world.store.explain_run_counts(allowed).await.unwrap();
        plans.push((name, plan, most));
    }
    let mut missed = vec![];
    for (name, plan, most) in &plans {
        let (mut rows, mut scanned) = (0.0, BTreeSet::new());
        reads(&plan[0]["Plan"], &mut rows, &mut scanned);
        println!(
            "{name}: {rows} rows, at most {most} expected, {} ms, read whole: {scanned:?}",
            plan[0]["Execution Time"]
        );
        // A prepared statement can get a plan that fits any values. It has no
        // measured rows.
        let mut generic = BTreeSet::new();
        reads(&plan[1]["Plan"], &mut 0.0, &mut generic);
        println!("{name}, for any values: read whole: {generic:?}");
        scanned.append(&mut generic);
        // The unconfirmed withdrawals are found by their own index.
        if name.starts_with("current runs") || *name == "counts of a small workflow" {
            for plan in plan.as_array().unwrap() {
                assert!(
                    plan.to_string().contains("runs_unconfirmed_idx"),
                    "{name}: {plan:#}"
                );
            }
        }
        // Counting 15,000 current runs may rightly read whole tables, so that
        // plan is only printed.
        if *name != "counts of everything" && (rows > *most || scanned.contains("runs")) {
            missed.push((name, plan));
        }
    }
    assert!(
        missed.is_empty(),
        "{}",
        serde_json::to_string_pretty(&missed).unwrap()
    );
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

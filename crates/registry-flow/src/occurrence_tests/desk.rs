// SPDX-License-Identifier: Apache-2.0
//! A desk that accepts each question and answers once told to, for tests that
//! run the engine over time.
use super::*;
use crate::engine::Engine;
use std::{
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
        Mutex,
    },
    time::{Duration as StdDuration, Instant},
};
use tokio::time::sleep;
use uuid::Uuid;

pub(super) struct Desk {
    pub modes: Mutex<Vec<(Uuid, Mode)>>,
    pub polls: AtomicUsize,
    pub answered: AtomicBool,
    pub available_seconds: AtomicI64,
    /// How many of the next lookups get no answer.
    pub lost_lookups: AtomicUsize,
    /// A question with the finding "blocked" never gets a reply.
    pub hang: bool,
    /// The next dispatch certainly never leaves.
    pub absent: AtomicBool,
    /// Hold back the next reply to a dispatch, a lookup or a close, or the
    /// permission before any of them, until released.
    pub pause: AtomicBool,
    pub pause_lookup: AtomicBool,
    pub pause_close: AtomicBool,
    pub pause_access: AtomicBool,
    /// When the desk was asked to close a question.
    pub closed: Mutex<Vec<chrono::DateTime<Utc>>>,
    /// A lookup finds a question whose acceptance never reached the run.
    pub found: AtomicBool,
    pub in_flight: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

impl Default for Desk {
    fn default() -> Self {
        Self {
            modes: Default::default(),
            polls: Default::default(),
            answered: Default::default(),
            available_seconds: AtomicI64::new(7200),
            lost_lookups: Default::default(),
            hang: false,
            absent: Default::default(),
            pause: Default::default(),
            pause_lookup: Default::default(),
            pause_close: Default::default(),
            pause_access: Default::default(),
            closed: Default::default(),
            found: Default::default(),
            in_flight: Default::default(),
            release: Default::default(),
        }
    }
}

impl Desk {
    pub fn modes(&self, run: Uuid) -> Vec<Mode> {
        self.modes
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, _)| *r == run)
            .map(|(_, m)| *m)
            .collect()
    }

    pub fn sends(&self, run: Uuid) -> usize {
        let modes = self.modes(run);
        modes.iter().filter(|m| **m == Mode::Dispatch).count()
    }

    async fn hold_back(&self, once: &AtomicBool) {
        if once.swap(false, Ordering::SeqCst) {
            self.in_flight.notify_one();
            self.release.notified().await;
        }
    }
}

#[async_trait]
impl Owner for Desk {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }
    // The first check of every call, also of a close.
    async fn fits(&self, _: &Invocation, _: Mode) -> Result<()> {
        self.hold_back(&self.pause_access).await;
        Ok(())
    }
    async fn observe(&self, r: &Invocation, mode: Mode, known: Option<&Acceptance>) -> Observation {
        self.modes.lock().unwrap().push((r.run, mode));
        let now = Utc::now();
        // The desk's own evidence dates the acceptance at the time of the reply.
        let accepted = || {
            Observation::Accepted(Acceptance {
                binding: json!({"id":r.protected["workId"]}),
                created_at: now,
                due_at: None,
                available_until: now
                    + Duration::seconds(self.available_seconds.load(Ordering::SeqCst)),
            })
        };
        match mode {
            Mode::Dispatch => {
                if self.hang && r.call["values"]["finding"] == "blocked" {
                    std::future::pending::<()>().await;
                }
                if self.absent.load(Ordering::SeqCst) {
                    return Observation::NotDispatched;
                }
                self.hold_back(&self.pause).await;
                accepted()
            }
            Mode::Lookup => {
                self.polls.fetch_add(1, Ordering::SeqCst);
                // The reply tells what the desk knew when it was asked.
                let answered = self.answered.load(Ordering::SeqCst);
                self.hold_back(&self.pause_lookup).await;
                if self.lost_lookups.load(Ordering::SeqCst) > 0 {
                    self.lost_lookups.fetch_sub(1, Ordering::SeqCst);
                    return Observation::Unknown;
                }
                if known.is_none() && self.found.load(Ordering::SeqCst) {
                    return accepted();
                }
                if answered {
                    return Observation::Confirmed {
                        output: json!({"status":"known"}),
                        evidence: json!({"id":r.protected["workId"]}),
                        completed_at: Some(now),
                    };
                }
                Observation::Pending
            }
            Mode::Close => {
                self.closed.lock().unwrap().push(now);
                self.hold_back(&self.pause_close).await;
                Observation::Closed {
                    evidence: json!({"id":r.protected["workId"]}),
                }
            }
            Mode::ResumeUpload => panic!("no upload"),
        }
    }
}

pub(super) fn office(interval: u32) -> registry_flow_core::Index<Vec<u8>> {
    let mut files = recovery::project(true);
    let mut export: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    export["operations"]["check"][0]["recovery"]["reconciliationIntervalSeconds"] = json!(interval);
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&export).unwrap(),
    );
    files
}

pub(super) async fn desk(owner: Arc<Desk>, interval: u32) -> (Flow, Principal, tempfile::TempDir) {
    let (flow, mut caller, dir) = customer_fixture(owner, true, office(interval)).await;
    caller
        .permissions
        .extend([Permission::Wake, Permission::ReadAll]);
    (flow, caller, dir)
}

pub(super) async fn admit(flow: &Flow, caller: &Principal, key: &str, finding: &str) -> Uuid {
    flow.admit(caller, "accept", key, json!({"finding":finding}), None)
        .await
        .unwrap()
        .run
}

pub(super) async fn reach(
    flow: &Flow,
    engine: &Engine,
    caller: &Principal,
    run: Uuid,
    states: &[&str],
    limit: u64,
) -> Status {
    let began = Instant::now();
    loop {
        if let Err(error) = engine.sweep().await {
            eprintln!("The sweep starts again in a moment: {error:?}");
        }
        let s = flow.status(caller, run).await.unwrap();
        if states.contains(&s.state.as_str()) || (states.contains(&"completed") && went_on(&s)) {
            return s;
        }
        assert!(
            began.elapsed() < StdDuration::from_secs(limit),
            "wanted {states:?}: {}",
            json!(s)
        );
        sleep(StdDuration::from_millis(100)).await;
    }
}

/// The answer arrived and the run did its next step: the example process
/// waits 14 more days for its own timer after the desk has answered.
pub(super) fn went_on(s: &Status) -> bool {
    s.state == "completed" || (s.state == "waiting" && s.waiting_for.as_deref() == Some("timer"))
}

pub(super) async fn accepted(flow: &Flow, engine: &Engine, wanted: i64) {
    let db = flow.db.protected_session().await.unwrap();
    let began = Instant::now();
    loop {
        engine.sweep().await.unwrap();
        let n: i64 = db
            .query_one(
                "SELECT count(*) FROM flow_effects WHERE phase='accepted'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if n >= wanted {
            return;
        }
        assert!(
            began.elapsed() < StdDuration::from_secs(900),
            "only {n} accepted"
        );
        sleep(StdDuration::from_millis(500)).await;
    }
}

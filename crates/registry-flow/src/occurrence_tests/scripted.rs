// SPDX-License-Identifier: Apache-2.0
//! An owner that answers in a given order, and a worker that keeps going.
use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use uuid::Uuid;

/// `None` is a worker that died after the request left and before its answer
/// was recorded.
pub(super) struct Scripted {
    answers: Mutex<VecDeque<Option<Observation>>>,
    calls: Mutex<Vec<Mode>>,
    prepared: Option<Value>,
    preparations: Mutex<usize>,
    /// The step whose record changes before it can be prepared.
    pub(super) changed: Mutex<Option<&'static str>>,
    absent: Mutex<BTreeMap<String, usize>>,
    /// The checks without an answer lack a token for the owner.
    pub(super) signed_out: Mutex<bool>,
    /// The calls that must wait, because the owner does not fit.
    unfit: Mutex<Vec<Mode>>,
    /// Where the owner is now, and each answer about it.
    pub(super) address: Mutex<&'static str>,
    routes: Mutex<Vec<&'static str>>,
    pub(super) left: tokio::sync::Notify,
    /// Make the next check wait for `go`, after it said so on `checking`.
    pub(super) pause: Mutex<bool>,
    pub(super) checking: tokio::sync::Notify,
    pub(super) go: tokio::sync::Notify,
}

impl Scripted {
    pub(super) fn new(answers: impl IntoIterator<Item = Option<Observation>>) -> Arc<Self> {
        Self::prepared(None, answers)
    }

    pub(super) fn prepared(
        prepared: Option<Value>,
        answers: impl IntoIterator<Item = Option<Observation>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().collect()),
            calls: Mutex::new(Vec::new()),
            prepared,
            preparations: Mutex::default(),
            changed: Mutex::default(),
            absent: Mutex::default(),
            signed_out: Mutex::default(),
            unfit: Mutex::default(),
            address: Mutex::new("first"),
            routes: Mutex::default(),
            left: tokio::sync::Notify::new(),
            pause: Mutex::default(),
            checking: tokio::sync::Notify::new(),
            go: tokio::sync::Notify::new(),
        })
    }

    /// Answers for the next run, whose calls are counted from here.
    pub(super) fn then(&self, answers: impl IntoIterator<Item = Option<Observation>>) {
        *self.answers.lock().unwrap() = answers.into_iter().collect();
        self.calls.lock().unwrap().clear();
    }

    /// The next checks for this step get no answer.
    pub(super) fn absent(&self, step: &str, checks: usize) {
        self.absent.lock().unwrap().insert(step.into(), checks);
    }

    /// From now on the owner fits for every call but these.
    pub(super) fn unfit(&self, modes: &[Mode]) {
        *self.unfit.lock().unwrap() = modes.to_vec();
    }

    /// Each route that a request was told before it left.
    pub(super) fn routes(&self) -> Vec<&'static str> {
        self.routes.lock().unwrap().clone()
    }

    /// How often the request was prepared.
    pub(super) fn preparations(&self) -> usize {
        *self.preparations.lock().unwrap()
    }

    pub(super) fn modes(&self) -> Vec<Mode> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Owner for Scripted {
    async fn fits(&self, _: &Invocation, mode: Mode) -> Result<()> {
        if self.unfit.lock().unwrap().contains(&mode) {
            return Err(Error::Incompatible);
        }
        Ok(())
    }

    async fn route(&self, _: &Invocation) -> Result<Option<Value>> {
        let address = *self.address.lock().unwrap();
        self.routes.lock().unwrap().push(address);
        Ok(Some(json!(address)))
    }

    async fn access(&self, request: &Invocation) -> Result<()> {
        let pause = std::mem::take(&mut *self.pause.lock().unwrap());
        if pause {
            self.checking.notify_one();
            self.go.notified().await;
        }
        let step = request.protected["step"].as_str().unwrap_or_default();
        match self.absent.lock().unwrap().get_mut(step) {
            Some(left) if *left > 0 => {
                *left -= 1;
                Err(match *self.signed_out.lock().unwrap() {
                    true => Error::NoToken,
                    false => Error::Unavailable,
                })
            }
            _ => Ok(()),
        }
    }

    async fn permits(&self, _: &Invocation) -> bool {
        true
    }

    // A host is installed only with an officer for each step that its owner
    // cannot settle, and with none for the others.
    fn reconciliation_role(&self, request: &Invocation) -> Option<&str> {
        (request.destination == "district").then_some("operator")
    }

    async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        assert!(request.protected.get("prepared").is_none());
        *self.preparations.lock().unwrap() += 1;
        // A call of the first interpreter names no step here.
        if let Some(changed) = *self.changed.lock().unwrap() {
            if request.protected["step"] == changed {
                return Err(Error::Conflict);
            }
        }
        Ok(self.prepared.clone())
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        _: Option<&Acceptance>,
    ) -> Observation {
        assert_eq!(request.protected.get("prepared"), self.prepared.as_ref());
        // Every later call names the route that the request was sent with.
        let route = self.routes().last().map(|route| json!(route));
        assert_eq!(request.protected.get("route"), route.as_ref());
        self.calls.lock().unwrap().push(mode);
        let answer = self.answers.lock().unwrap().pop_front();
        match answer.expect("no further call to the owner") {
            // An owner closes a key by its name.
            Some(Observation::Closed { mut evidence }) => {
                evidence["key"] = json!(request.operation_key);
                Observation::Closed { evidence }
            }
            Some(Observation::Confirmed {
                output,
                mut evidence,
                completed_at,
            }) if evidence["prevented"] == true => {
                evidence["key"] = json!(request.operation_key);
                Observation::Confirmed {
                    output,
                    evidence,
                    completed_at,
                }
            }
            Some(answer) => answer,
            None => {
                self.left.notify_one();
                std::future::pending().await
            }
        }
    }
}

/// Work on the run until it ends, blocks, or waits for longer than a retry.
pub(super) async fn work(flow: &Flow, run: Uuid, invocation: &mut i64) -> Turn {
    let mut finalize = false;
    loop {
        let turn = step(flow, run, *invocation, finalize).await;
        *invocation += 1;
        match turn {
            Turn::Wait(ms) if ms < 10_000 => {
                tokio::time::sleep(std::time::Duration::from_millis(ms + 20)).await
            }
            Turn::Finalize => finalize = true,
            Turn::Continue => {}
            turn => return turn,
        }
    }
}

pub(super) async fn disposition(flow: &Flow, run: Uuid) -> String {
    let db = flow.db.protected_session().await.unwrap();
    db.query_one(
        "SELECT disposition FROM flow_effects WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap()
    .get(0)
}

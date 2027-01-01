// SPDX-License-Identifier: Apache-2.0
//! Flow serves while an owner is away or does not fit. Only the steps that
//! need this owner wait, and nothing goes to it before its check was right
//! once. That check is the one with which `plan` and `apply` refuse.
use super::{BoundOwner, Dispatch};
use registry_flow::{
    Acceptance, Error, Invocation, Kind, Mode, NotServing, Observation, Owner, Plan, Result,
};
use registry_platform_yaml::Diagnostic;
use registry_review_protocol::ContentDigest;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{Mutex, PoisonError},
    task::Poll,
    time::{Duration, Instant},
};

const FIRST_PAUSE: Duration = Duration::from_secs(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(300);

/// Why a step waits for its owner. The later one needs more to be repaired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Cause {
    Away,
    NoToken,
    Unfit,
}

impl Cause {
    fn of(error: &Error) -> Self {
        match error {
            Error::Unavailable => Self::Away,
            Error::NoToken => Self::NoToken,
            _ => Self::Unfit,
        }
    }

    /// The reason that a waiting run shows.
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Away => "owner-unavailable",
            Self::NoToken => "token-unavailable",
            Self::Unfit => "owner-incompatible",
        }
    }
}

/// One step of one installed version.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Place {
    revision: String,
    process: String,
    step: String,
}

/// What each check said last in this process. `None` is a right one, and it
/// stays: what the owner withdraws later is a refusal of the request itself.
/// Next to it, the operations whose owner refuses the sign-in now.
#[derive(Default)]
pub(super) struct Checks(
    Mutex<BTreeMap<Place, Option<Cause>>>,
    Mutex<BTreeSet<String>>,
);

impl Checks {
    fn right(&self, place: &Place) -> bool {
        self.last().get(place) == Some(&None)
    }

    fn note(&self, place: &Place, answer: &Result<()>) {
        let cause = answer.as_ref().err().map(Cause::of);
        let mut last = self.last();
        if last.get(place) != Some(&None) {
            last.insert(place.clone(), cause);
        }
    }

    /// Say once that an owner refuses the sign-in, and not at each try.
    pub(super) fn refused_sign_in(&self, operation: &str) {
        if self.signed_out().insert(operation.to_owned()) {
            tracing::warn!(
                operation,
                "The owner refuses the sign-in of Flow. Its steps wait and go on by themselves with a token that it accepts."
            );
        }
    }

    /// An answer about a request shows that the owner accepts the sign-in.
    pub(super) fn answered(&self, operation: &str, answer: &Observation) {
        if !matches!(answer, Observation::Unknown | Observation::NotDispatched) {
            self.signed_out().remove(operation);
        }
    }

    fn signed_out(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.1.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn last(&self) -> std::sync::MutexGuard<'_, BTreeMap<Place, Option<Cause>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What `doctor` found at the owners.
pub struct Report {
    pub body: Value,
    worst: Option<Cause>,
}

impl Report {
    /// Tells a script what helps: 0 nothing is needed, 3 wait until an owner or
    /// a sign-in service answers, 1 somebody must correct something.
    pub fn exit(&self) -> u8 {
        match self.worst {
            None => 0,
            Some(Cause::Away | Cause::NoToken) => 3,
            Some(Cause::Unfit) => 1,
        }
    }
}

/// What an owner says that it did with a request counts before its check was
/// right too. That it knows nothing, or refuses, says nothing about the
/// request. A decision that this installation cannot read waits for a person.
fn proven(answer: Observation, taken_by_an_office: bool) -> Observation {
    match answer {
        Observation::Accepted(_)
        | Observation::Confirmed { .. }
        | Observation::DeliveredAccessInactive { .. }
        | Observation::Expired { .. }
        | Observation::Closed { .. }
        | Observation::Pending => answer,
        Observation::Invalid if taken_by_an_office => answer,
        _ => Observation::Unknown,
    }
}

impl BoundOwner {
    /// The place of a call, if its owner has a check.
    fn place(&self, request: &Invocation) -> Option<Place> {
        let selected = crate::selection::select(self.plan.checked(), request).ok()?;
        let process = selected.protected["process"].as_str()?;
        self.owner.step(process, &selected.step)?;
        Some(Place {
            revision: request.binding_revision.clone(),
            process: process.to_owned(),
            step: selected.step.clone(),
        })
    }
}

impl Dispatch {
    /// What refuses a command. `plan` and `apply` need every owner. A start
    /// needs only the files that the operator gave to Flow.
    pub(super) async fn refusal(
        &self,
        strict: bool,
    ) -> std::result::Result<(), (Error, Option<Diagnostic>)> {
        for bound in self
            .by_revision
            .get()
            .into_iter()
            .flat_map(BTreeMap::values)
        {
            if strict {
                if let Err((process, step, error)) = bound.owner.preflight_components().await {
                    return Err(bound
                        .preflight_problem(&self.site, process, step, error)
                        .await);
                }
            } else if let Err((process, step, error)) = bound.owner.check_own_files() {
                let problem = bound.file_problem(&self.site, process, step, &error);
                return Err((error, problem));
            }
        }
        Ok(())
    }

    /// The place of a call whose owner has not passed its check.
    fn unchecked(&self, request: &Invocation) -> Option<Place> {
        let place = self.bound(request)?.place(request)?;
        (!self.checks.right(&place)).then_some(place)
    }

    /// Ask the owner of one step, with one fresh token after a refusal.
    pub(super) async fn check(&self, place: &Place, operation: &str) -> Result<()> {
        let answer = self.ask(place, operation).await;
        self.checks.note(place, &answer);
        answer
    }

    async fn ask(&self, place: &Place, operation: &str) -> Result<()> {
        let owner = self
            .by_revision
            .get()
            .and_then(|bound| bound.get(&place.revision))
            .and_then(|bound| bound.owner.step(&place.process, &place.step))
            .ok_or(Error::Denied)?;
        self.site.signed_in(operation).await?;
        let since = Instant::now();
        let answer = match owner.preflight().await {
            Err(Error::Denied | Error::Unauthenticated)
                if self.renewed(operation, since).await? =>
            {
                owner.preflight().await
            }
            answer => answer,
        };
        answer.map_err(crate::owner::not_allowed)
    }

    /// After the check, a refused sign-in is a missing token. The run waits
    /// for one that the owner accepts.
    pub(super) fn signed_out<T>(&self, operation: &str, answer: Result<T>) -> Result<T> {
        answer.map_err(|error| match error {
            Error::Unauthenticated => {
                self.checks.refused_sign_in(operation);
                Error::NoToken
            }
            other => other,
        })
    }

    /// Whether this call may go to its owner. Before the check was right, only
    /// a question about a request that this address and account already have.
    pub(super) async fn admits(&self, request: &Invocation, mode: Mode) -> Result<()> {
        let Some(place) = self.unchecked(request) else {
            return Ok(());
        };
        let Ok((owner, selected)) = self.owner(request) else {
            // `access` refuses it with the reason.
            return Ok(());
        };
        let Err(error) = self.check(&place, &request.operation).await else {
            return Ok(());
        };
        if matches!(mode, Mode::Lookup | Mode::Close)
            && Cause::of(&error) == Cause::Unfit
            && self.sent_from_here(request).await
            && owner.access(&selected).await.is_ok()
        {
            return Ok(());
        }
        Err(error)
    }

    /// One call, held to what may be said and believed before the check.
    pub(super) async fn guarded<F>(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
        exchange: F,
    ) -> Observation
    where
        F: Future<Output = Observation> + Send,
    {
        if matches!(mode, Mode::Dispatch | Mode::ResumeUpload) {
            return match self.admits(request, mode).await {
                Ok(()) => exchange.await,
                Err(_nothing_was_sent) if mode == Mode::Dispatch => Observation::NotDispatched,
                Err(_nothing_was_sent) => Observation::Unknown,
            };
        }
        if self.unchecked(request).is_none() {
            return exchange.await;
        }
        if !self.sent_from_here(request).await {
            return Observation::Unknown;
        }
        let answer = exchange.await;
        // The account may have changed since the question left.
        if !self.sent_from_here(request).await {
            return Observation::Unknown;
        }
        proven(answer, accepted.is_some() && self.office(request))
    }

    /// Whether the owner of this call may be asked before its check.
    fn asked_early(&self, request: &Invocation) -> bool {
        self.bound(request).is_some_and(|bound| {
            bound
                .place(request)
                .and_then(|place| bound.owner.step(&place.process, &place.step))
                .is_some_and(|owner| owner.asked_early())
        })
    }

    fn office(&self, request: &Invocation) -> bool {
        self.bound(request)
            .and_then(|bound| bound.plan.package().bindings.get(&request.operation))
            .is_some_and(|binding| matches!(binding.kind, Kind::Review | Kind::Answer))
    }

    /// Where a request goes now and under which account, as digests. A token
    /// that names nobody gives none, and the request then waits for the check.
    pub(super) async fn present_route(&self, request: &Invocation) -> Result<Option<Value>> {
        let Some(bound) = self.bound(request).filter(|_| self.asked_early(request)) else {
            return Ok(None);
        };
        let (alias, _) = request.operation.split_once('.').ok_or(Error::Invalid)?;
        let site = bound.prior.as_deref().unwrap_or(&self.site);
        let address = ContentDigest::for_bytes(site.endpoint(alias)?.as_str().as_bytes());
        let caller = crate::caller::Caller::current(&self.site.token(&request.operation)?).await?;
        Ok(caller
            .id()
            .map(|account| json!({"address":address,"account":account})))
    }

    async fn sent_from_here(&self, request: &Invocation) -> bool {
        let Some(kept) = request.protected.get("route") else {
            return false;
        };
        matches!(self.present_route(request).await, Ok(Some(present)) if present == *kept)
    }

    /// Each operation whose steps wait, with its worst cause.
    pub(super) fn waiting(&self) -> Vec<NotServing> {
        let checked = self.checks.last().clone();
        let mut waiting = BTreeMap::<String, Option<Cause>>::new();
        for (place, operation) in self.places() {
            let cause = match checked.get(&place) {
                Some(None) => continue,
                Some(cause) => *cause,
                None => None,
            };
            let worst = waiting.entry(operation).or_default();
            *worst = (*worst).max(cause);
        }
        waiting
            .into_iter()
            .map(|(operation, cause)| NotServing {
                operation,
                cause: cause.map_or("not-checked", Cause::code),
            })
            .collect()
    }

    /// Ask every owner until each was right once. Each connection has its own
    /// pace, so an owner that answers slowly holds up no other.
    pub(super) async fn open_all(&self) {
        let mut connections = BTreeMap::<String, Vec<(Place, String)>>::new();
        for (place, operation) in self.places() {
            let alias = operation.split('.').next().unwrap_or_default().to_owned();
            connections
                .entry(alias)
                .or_default()
                .push((place, operation));
        }
        let mut open: Vec<Pin<Box<dyn Future<Output = ()> + Send + '_>>> = Vec::new();
        for steps in connections.into_values() {
            open.push(Box::pin(self.open(steps)));
        }
        std::future::poll_fn(|context| {
            open.retain_mut(|one| one.as_mut().poll(context).is_pending());
            if open.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    async fn open(&self, steps: Vec<(Place, String)>) {
        let mut pause = FIRST_PAUSE;
        let mut said = BTreeMap::new();
        while self.open_once(&steps, &mut said).await {
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(LONGEST_PAUSE);
        }
    }

    /// Check what was never right, and say on one line what changed for an
    /// operation since `said`. Returns whether something still waits.
    pub(super) async fn open_once(
        &self,
        steps: &[(Place, String)],
        said: &mut BTreeMap<String, Cause>,
    ) -> bool {
        let mut waiting = BTreeMap::<&str, (Cause, &Place, Error)>::new();
        for (place, operation) in steps {
            if self.checks.right(place) {
                continue;
            }
            let Err(error) = self.check(place, operation).await else {
                continue;
            };
            let cause = Cause::of(&error);
            if waiting
                .get(operation.as_str())
                .is_none_or(|(worst, ..)| *worst < cause)
            {
                waiting.insert(operation, (cause, place, error));
            }
        }
        let served: Vec<_> = said
            .keys()
            .filter(|operation| !waiting.contains_key(operation.as_str()))
            .cloned()
            .collect();
        for operation in served {
            said.remove(&operation);
            tracing::warn!(
                operation,
                "A connection answers and fits now. Its steps go on by themselves."
            );
        }
        let still = !waiting.is_empty();
        for (operation, (cause, place, error)) in waiting {
            if said.insert(operation.to_owned(), cause) == Some(cause) {
                continue;
            }
            let problem = self.explain(place, error).await;
            tracing::warn!(
                operation,
                cause = cause.code(),
                step = place.step,
                finding = problem.as_ref().map(|p| p.message.as_str()),
                action = problem.as_ref().map(|p| p.suggested_action.as_str()),
                "A connection cannot be used. Its steps wait and go on by themselves, and Flow asks again."
            );
        }
        still
    }

    /// Check every step once. Waiting repairs neither a refused client nor a
    /// wrong file, so both count as something to correct.
    pub(super) async fn examine(&self) -> Report {
        let mut connections = Vec::new();
        let mut worst = None;
        for (revision, bound) in self.by_revision.get().into_iter().flatten() {
            for (process, step, operation) in bound.owner.steps() {
                let place = Place {
                    revision: revision.clone(),
                    process: process.to_owned(),
                    step: step.to_owned(),
                };
                let mut entry = json!({"operation":operation,"process":process,"step":step,
                    "version":bound.plan.package().version,"status":"serves"});
                if let Err(error) = self.check(&place, operation).await {
                    let own = bound
                        .owner
                        .step(process, step)
                        .map(|owner| owner.own_files());
                    let missing = self.site.missing_token(operation).await;
                    let refused = missing.is_some_and(|why| crate::no_token(why) == Error::Denied);
                    let (cause, problem) = if let Some(Err(file)) = own {
                        let problem = bound.file_problem(&self.site, process, step, &file);
                        (Cause::Unfit, problem)
                    } else {
                        let cause = if refused {
                            Cause::Unfit
                        } else {
                            Cause::of(&error)
                        };
                        (cause, self.explain(&place, error).await)
                    };
                    worst = worst.max(Some(cause));
                    entry["status"] = json!(cause.code());
                    if let Some(problem) = problem {
                        entry["diagnostic"] = json!(problem);
                    }
                }
                connections.push(entry);
            }
        }
        Report {
            body: json!({"connections":connections}),
            worst,
        }
    }

    async fn explain(&self, place: &Place, error: Error) -> Option<Diagnostic> {
        let bound = self.by_revision.get()?.get(&place.revision)?;
        let (_, problem) = bound
            .preflight_problem(&self.site, &place.process, &place.step, error)
            .await;
        problem
    }

    /// Every installed step with a check, and its operation.
    pub(super) fn places(&self) -> Vec<(Place, String)> {
        self.by_revision
            .get()
            .into_iter()
            .flatten()
            .flat_map(|(revision, bound)| {
                bound.owner.steps().map(move |(process, step, operation)| {
                    let place = Place {
                        revision: revision.clone(),
                        process: process.to_owned(),
                        step: step.to_owned(),
                    };
                    (place, operation.to_owned())
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;

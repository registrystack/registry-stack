// SPDX-License-Identifier: Apache-2.0
//! All dimensions refer to one admitted run. Time is elapsed seconds.
//! Merge alternatives component-wise, add a checked callee at each use.
use crate::{
    problem, work::object_bound, Checked, Control, Index, Kind, Plan, Process, Step, Type, Wait,
};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Bounds {
    pub depth: u64,
    pub steps: u64,
    pub items: u64,
    pub bytes: u64,
    pub proof_bytes: u64,
    pub requests: u64,
    pub attempts: u64,
    pub waits: u64,
    #[serde(rename = "runningTimeSeconds")]
    pub duration_seconds: u64,
    #[serde(rename = "providerRecoverySeconds")]
    pub recovery_seconds: u64,
}

impl Bounds {
    pub const LIMITS: Self = Self {
        depth: 16,
        steps: 10000,
        items: 10000,
        bytes: 64 * 1048576,
        proof_bytes: 64 * 1048576,
        requests: 4096,
        attempts: 10000,
        waits: 256,
        duration_seconds: 315360000,
        recovery_seconds: 31536000,
    };
    fn maximum(self, other: Self) -> Self {
        Self {
            depth: self.depth.max(other.depth),
            steps: self.steps.max(other.steps),
            items: self.items.max(other.items),
            bytes: self.bytes.max(other.bytes),
            proof_bytes: self.proof_bytes.max(other.proof_bytes),
            requests: self.requests.max(other.requests),
            attempts: self.attempts.max(other.attempts),
            waits: self.waits.max(other.waits),
            duration_seconds: self.duration_seconds.max(other.duration_seconds),
            recovery_seconds: self.recovery_seconds.max(other.recovery_seconds),
        }
    }
    pub fn within(self, limit: Self) -> bool {
        self.maximum(limit) == limit
    }
    fn sequence(self, other: Self) -> Option<Self> {
        Some(Self {
            depth: self.depth.max(other.depth),
            steps: self.steps.checked_add(other.steps)?,
            items: self.items.checked_add(other.items)?,
            bytes: self.bytes.checked_add(other.bytes)?,
            proof_bytes: self.proof_bytes.checked_add(other.proof_bytes)?,
            requests: self.requests.checked_add(other.requests)?,
            attempts: self.attempts.checked_add(other.attempts)?,
            waits: self.waits.max(other.waits),
            duration_seconds: self.duration_seconds.checked_add(other.duration_seconds)?,
            recovery_seconds: self.recovery_seconds.max(other.recovery_seconds),
        })
    }

    fn parallel(self, other: Self) -> Option<Self> {
        Some(Self {
            waits: self.waits.checked_add(other.waits)?,
            duration_seconds: self.duration_seconds.max(other.duration_seconds),
            ..self.sequence(other)?
        })
    }

    // An upper limit on concurrency guarantees no minimum service rate.
    // Allow time for serial work even when several children may be live.
    fn occurrences(self, count: u64, slots: u64) -> Option<Self> {
        if slots == 0 || slots > count {
            return None;
        }
        Some(Self {
            steps: self.steps.checked_mul(count)?,
            items: self.items.checked_mul(count)?,
            bytes: self.bytes.checked_mul(count)?,
            proof_bytes: self.proof_bytes.checked_mul(count)?,
            requests: self.requests.checked_mul(count)?,
            attempts: self.attempts.checked_mul(count)?,
            waits: self.waits.checked_mul(slots)?,
            duration_seconds: self.duration_seconds.checked_mul(count)?,
            ..self
        })
    }

    fn call(mut self, step: &Step) -> Option<(Self, u64)> {
        self.depth = self.depth.checked_add(1)?;
        let count = step.call_count()?;
        match &step.control {
            None => Some((self, 1)),
            Some(Control::Items { concurrency, .. }) => {
                self.items = self.items.checked_add(1)?;
                let slots = u64::from(*concurrency).min(count);
                let mut cost = self.occurrences(count, slots)?;
                // Store the collected return once.
                cost.bytes = cost.bytes.checked_add(object_bound(&step.local_outputs))?;
                Some((cost, slots))
            }
            Some(Control::Repeat { delay_days, .. }) => {
                let mut cost = self.occurrences(count, 1)?;
                if *delay_days > 0 && count > 1 {
                    let delays = count - 1;
                    let elapsed = delays
                        .checked_mul(u64::from(*delay_days))?
                        .checked_mul(86400)?;
                    cost.duration_seconds = cost.duration_seconds.checked_add(elapsed)?;
                    cost.steps = cost.steps.checked_add(delays)?;
                    cost.waits = cost.waits.max(1);
                }
                Some((cost, 1))
            }
        }
    }

    fn include(&mut self, other: &Self, path: PathMerge) -> Option<()> {
        *self = match path {
            PathMerge::Sequence(1) => self.sequence(*other)?,
            PathMerge::Sequence(count) => {
                let total = self.sequence(other.occurrences(count, 1)?)?;
                total.within(Self::LIMITS).then_some(total)?
            }
            PathMerge::Parallel => self.parallel(*other)?,
            PathMerge::Alternative => self.maximum(*other),
        };
        Some(())
    }
}

impl Step {
    /// Logical child invocations per call site. The checked output includes
    /// any stricter collection cap on this call, independent of concurrency.
    pub(crate) fn call_count(&self) -> Option<u64> {
        match &self.control {
            None => Some(1),
            Some(Control::Repeat { maximum, .. }) => Some(u64::from(*maximum)),
            Some(Control::Items { output, .. }) => {
                let field = self.local_outputs.get(output)?;
                if field.kind != Type::Collection || field.maximum_bytes.is_none() {
                    return None;
                }
                Some(u64::from(field.maximum_items?.get()))
            }
        }
    }
}

fn include(peaks: &mut Index<u64>, child: &Index<u64>, slots: u64) -> Option<()> {
    for (name, count) in child {
        let current = peaks.entry(name.clone()).or_default();
        *current = (*current).max(count.checked_mul(slots)?);
    }
    Some(())
}

impl Plan {
    /// Simultaneous calls per named operation in one run of a checked process.
    /// An empty map means no operations. Unknown processes and legacy plans
    /// have no composition bounds.
    pub fn operation_peaks(&self, process: &str) -> Option<&Index<u64>> {
        self.composition.as_ref()?.operation_peaks.get(process)
    }

    pub(crate) fn bounds_for(&self, p: &Process) -> Checked<(Bounds, Index<u64>)> {
        // Absolute waits share their enclosing run's deadline. Compose
        // and validate the finite costs first.
        self.costs(p, 0)
    }

    /// Reproduce the old report only when checking previously approved
    /// bytes. Callables already report the full horizon in both versions.
    pub(crate) fn restore_date_costs(&mut self) -> Option<()> {
        let c = self.composition.as_ref()?;
        if c.deadlines_days.is_empty() {
            return None;
        }
        for (id, process) in &self.processes {
            let (bounds, _) = self.costs(process, Bounds::LIMITS.duration_seconds).ok()?;
            self.composition
                .as_mut()?
                .bounds
                .get_mut(id)?
                .duration_seconds = bounds.duration_seconds;
        }
        Some(())
    }

    fn costs(&self, p: &Process, date_seconds: u64) -> Checked<(Bounds, Index<u64>)> {
        let c = self.composition.as_ref().unwrap();
        // Sequential steps and exclusive alternatives share a maximum in
        // their enclosing arm. Carry its edge ID instead of copying a map
        // along each path. None denotes the enclosing process. A round
        // encloses only whole fork/join regions, so measuring it again
        // leaves no open arms and contributes the same peak.
        let mut arms = BTreeMap::<Option<&str>, Index<u64>>::new();
        let visit = |step: &Step, arm, cost: &mut Bounds| {
            let mut add = Bounds {
                steps: 1,
                depth: 1,
                ..Bounds::default()
            };
            match step.kind {
                Kind::Call => {
                    let (body, slots) = c.bounds[&step.reference].call(step)?;
                    add = add.sequence(body)?;
                    let child = self.operation_peaks(&step.reference)?;
                    include(arms.entry(arm).or_default(), child, slots)?;
                }
                Kind::Join => {
                    let mut simultaneous = Index::<u64>::new();
                    for edge in &p.steps[&step.reference].outgoing {
                        for (name, count) in arms.remove(&Some(edge.as_str())).unwrap_or_default() {
                            let total = simultaneous.entry(name).or_default();
                            *total = total.checked_add(count)?;
                        }
                    }
                    include(arms.entry(arm).or_default(), &simultaneous, 1)?;
                }
                Kind::Wait => {
                    add.waits = 1;
                    add.duration_seconds = match &step.wait {
                        Some(Wait::Delay(s)) => *s,
                        Some(Wait::Field(_) | Wait::Instant(_)) => date_seconds,
                        None => return None,
                    };
                }
                Kind::Service | Kind::User => {
                    let op = self.operation(step)?;
                    arms.entry(arm)
                        .or_default()
                        .entry(step.reference.clone())
                        .or_insert(1);
                    add.requests = 1;
                    add.attempts = op.recovery.maximum_attempts.get().into();
                    add.recovery_seconds = op.recovery.window_seconds.get().into();
                    add.duration_seconds = add
                        .recovery_seconds
                        .checked_add(p.timers.get(&step.id).map_or(0, |t| t.seconds))?;
                    add.waits = 1;
                    add.bytes = object_bound(&op.inputs).checked_add(object_bound(&op.outputs))?;
                    add.proof_bytes = object_bound(&op.outputs);
                    // The repeated read runs beside the wait. It keeps one
                    // request and, at most, the one answer that ends the wait.
                    if let Some(recheck) = p.rechecks.get(&step.id) {
                        let read = p.steps.get(recheck.step())?;
                        let shape = self.operation(read)?;
                        arms.entry(arm)
                            .or_default()
                            .entry(read.reference.clone())
                            .or_insert(1);
                        add.waits = 2;
                        add.bytes = add
                            .bytes
                            .checked_add(object_bound(&shape.inputs))?
                            .checked_add(object_bound(&shape.outputs))?;
                        add.proof_bytes =
                            add.proof_bytes.checked_add(object_bound(&shape.outputs))?;
                    }
                }
                Kind::Callable | Kind::Event | Kind::Request => add.bytes = object_bound(&p.input),
                Kind::End | Kind::Local => add.bytes = object_bound(&step.local_outputs),
                Kind::Fork
                | Kind::Decide
                | Kind::Merge
                | Kind::Split
                | Kind::Timer
                | Kind::Recheck => {}
            }
            *cost = cost.sequence(add)?;
            cost.within(Bounds::LIMITS).then_some(())
        };
        let peak = p.path_bound(visit, Bounds::include)?;
        Ok((peak, arms.remove(&None).unwrap_or_default()))
    }
}

impl Process {
    /// The same checked routes, event alternatives, and balanced fork regions
    /// govern scalar execution limits and per-recipient request bounds.
    pub(crate) fn path_bound<'a, T: Default + Clone>(
        &'a self,
        mut visit: impl FnMut(&Step, Option<&'a str>, &mut T) -> Option<()>,
        include: impl Fn(&mut T, &T, PathMerge) -> Option<()>,
    ) -> Checked<T> {
        // A return can include a complete inner circle. Measure one return
        // from each merge, innermost first, without unrolling any visits.
        let mut order: Vec<_> = self.rounds.iter().collect();
        order.sort_by_key(|(_, rule)| rule.members.len());
        let mut returns = Index::new();
        for (merge, _) in order {
            let cost = self.walk_bound(merge, &returns, &mut visit, &include)?;
            returns.insert(merge.clone(), cost);
        }
        self.walk_bound(&self.start, &returns, &mut visit, &include)
    }

    fn walk_bound<'a, T: Default + Clone>(
        &'a self,
        start: &'a str,
        returns: &Index<T>,
        visit: &mut impl FnMut(&Step, Option<&'a str>, &mut T) -> Option<()>,
        include: &impl Fn(&mut T, &T, PathMerge) -> Option<()>,
    ) -> Checked<T> {
        let region = self.rounds.get(start);
        let mut todo = VecDeque::from([start]);
        let mut seen: Index<usize> = Index::new();
        let mut costs: Index<(T, Option<&str>)> = Index::new();
        let mut prefixes: Index<(T, Option<&str>)> = Index::new();
        let mut peak = T::default();
        while let Some(id) = todo.pop_front() {
            let fail = || {
                if let Some(rule) = self.rounds.get(id) {
                    return problem(
                        "call.limit",
                        id,
                        &format!(
                            "The {} rounds at \"{id}\" exceed a limit for one run.",
                            rule.maximum_rounds
                        ),
                        "Reduce flow:maximumRounds or the work and waits in each round.",
                    );
                }
                problem(
                    "call.limit",
                    id,
                    "The expanded procedure exceeds an execution limit.",
                    "Reduce call depth, mapped sizes, elapsed duration or repeated operations.",
                )
            };
            let step = &self.steps[id];
            let (mut cost, mut arm) = costs.remove(id).unwrap_or_default();
            if step.kind == Kind::Join {
                let (prefix, parent) = prefixes.remove(&step.reference).ok_or_else(fail)?;
                include(&mut cost, &prefix, PathMerge::Sequence(1)).ok_or_else(fail)?;
                arm = parent;
            }
            // Exhaustion follows the last return directly. A normal exit
            // can follow at most N - 1 returns and one final visit.
            let mut exhausted = None;
            if let Some(body) = returns.get(id) {
                let rule = &self.rounds[id];
                let n = u64::from(rule.maximum_rounds);
                let mut last = cost.clone();
                include(&mut last, body, PathMerge::Sequence(n)).ok_or_else(fail)?;
                include(&mut cost, body, PathMerge::Sequence(n - 1)).ok_or_else(fail)?;
                exhausted = Some((&rule.exhausted, last));
            }
            visit(step, arm, &mut cost).ok_or_else(fail)?;
            if region.is_none() {
                include(&mut peak, &cost, PathMerge::Alternative).ok_or_else(fail)?;
            }
            // Measure each arm from zero. The matching join restores the
            // common prefix exactly once, including for nested regions.
            if step.kind == Kind::Fork {
                prefixes.insert(id.to_owned(), (cost, arm));
                cost = T::default();
            }
            for (dest, edge, scope) in step
                .outgoing
                .iter()
                .map(|edge| {
                    let scope = if step.kind == Kind::Fork {
                        Some(edge.as_str())
                    } else {
                        arm
                    };
                    (&self.routes[edge].target, Some(edge), scope)
                })
                .chain(self.events(id).map(|event| (event, None, arm)))
            {
                let charge = match &exhausted {
                    Some((exit, last)) if edge == Some(*exit) => last,
                    _ => &cost,
                };
                if edge.is_some_and(|e| self.returning(e)) {
                    if dest == start {
                        include(&mut peak, charge, PathMerge::Alternative).ok_or_else(fail)?;
                    }
                    continue;
                }
                if region.is_some_and(|rule| !rule.members.contains(dest)) {
                    continue;
                }
                let (v, next) = costs.entry(dest.clone()).or_default();
                *next = scope;
                let path = if self.steps[dest].kind == Kind::Join {
                    PathMerge::Parallel
                } else {
                    PathMerge::Alternative
                };
                include(v, charge, path).ok_or_else(fail)?;
                let n = seen.entry(dest.clone()).or_default();
                *n += 1;
                let incoming = self.steps[dest].incoming.len()
                    - self.rounds.get(dest).map_or(0, |r| r.back.len());
                if *n == incoming.max(1) {
                    todo.push_back(dest)
                }
            }
        }
        Ok(peak)
    }
}

pub(crate) enum PathMerge {
    Sequence(u64),
    Parallel,
    Alternative,
}

#[cfg(test)]
mod tests;

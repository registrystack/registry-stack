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
        match &step.control {
            None => Some((self, 1)),
            Some(Control::Items {
                output,
                concurrency,
                ..
            }) => {
                // Use the checker's effective collection cap, including any
                // stricter limit on this call. Store the collected return once.
                let field = step.local_outputs.get(output)?;
                if field.kind != Type::Collection || field.maximum_bytes.is_none() {
                    return None;
                }
                let count = u64::from(field.maximum_items?.get());
                self.items = self.items.checked_add(1)?;
                let slots = u64::from(*concurrency).min(count);
                let mut cost = self.occurrences(count, slots)?;
                cost.bytes = cost.bytes.checked_add(object_bound(&step.local_outputs))?;
                Some((cost, slots))
            }
            Some(Control::Repeat {
                maximum,
                delay_days,
                ..
            }) => {
                let passes = u64::from(*maximum);
                let mut cost = self.occurrences(passes, 1)?;
                if *delay_days > 0 && passes > 1 {
                    let delays = passes - 1;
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
        let c = self.composition.as_ref().unwrap();
        let mut todo = VecDeque::from([p.start.as_str()]);
        let mut seen: Index<usize> = Index::new();
        // Sequential steps and exclusive alternatives share a maximum in
        // their enclosing arm. Carry its edge ID instead of copying a map
        // along each path. None denotes the enclosing process.
        let mut arms = BTreeMap::<Option<&str>, Index<u64>>::new();
        let mut costs: Index<(Bounds, Option<&str>)> = Index::new();
        let mut prefixes: Index<(Bounds, Option<&str>)> = Index::new();
        let mut peak = Bounds::default();
        while let Some(id) = todo.pop_front() {
            let fail = || {
                problem(
                    "call.limit",
                    id,
                    "The expanded procedure exceeds an execution limit.",
                    "Reduce call depth, mapped sizes, elapsed duration or repeated operations.",
                )
            };
            let step = &p.steps[id];
            let (before, mut arm) = costs.remove(id).unwrap_or_default();
            let mut add = Bounds {
                steps: 1,
                depth: 1,
                ..Bounds::default()
            };
            match step.kind {
                Kind::Call => {
                    let (body, slots) = c.bounds[&step.reference].call(step).ok_or_else(fail)?;
                    add = add.sequence(body).ok_or_else(fail)?;
                    let child = self.operation_peaks(&step.reference).ok_or_else(fail)?;
                    include(arms.entry(arm).or_default(), child, slots).ok_or_else(fail)?;
                }
                Kind::Join => {
                    let (prefix, parent) = prefixes.remove(&step.reference).ok_or_else(fail)?;
                    add = prefix.sequence(add).ok_or_else(fail)?;
                    arm = parent;
                    let mut simultaneous = Index::<u64>::new();
                    for edge in &p.steps[&step.reference].outgoing {
                        for (name, count) in arms.remove(&Some(edge.as_str())).unwrap_or_default() {
                            let total = simultaneous.entry(name).or_default();
                            *total = total.checked_add(count).ok_or_else(fail)?;
                        }
                    }
                    include(arms.entry(arm).or_default(), &simultaneous, 1).ok_or_else(fail)?;
                }
                Kind::Wait => {
                    add.waits = 1;
                    add.duration_seconds = match &step.wait {
                        Some(Wait::Delay(s)) => *s,
                        Some(Wait::Field(_) | Wait::Instant(_)) => Bounds::LIMITS.duration_seconds,
                        None => return Err(fail()),
                    };
                }
                Kind::Service | Kind::User => {
                    let op = self.operation(step).ok_or_else(fail)?;
                    arms.entry(arm)
                        .or_default()
                        .entry(step.reference.clone())
                        .or_insert(1);
                    add.requests = 1;
                    add.attempts = op.recovery.maximum_attempts.get().into();
                    add.recovery_seconds = op.recovery.window_seconds.get().into();
                    add.duration_seconds = add
                        .recovery_seconds
                        .checked_add(p.timers.get(id).map_or(0, |t| t.seconds))
                        .ok_or_else(fail)?;
                    add.waits = 1;
                    add.bytes = object_bound(&op.inputs)
                        .checked_add(object_bound(&op.outputs))
                        .ok_or_else(fail)?;
                    add.proof_bytes = object_bound(&op.outputs);
                }
                Kind::Callable | Kind::Event | Kind::Request => add.bytes = object_bound(&p.input),
                Kind::End | Kind::Local => add.bytes = object_bound(&step.local_outputs),
                Kind::Fork | Kind::Decide | Kind::Merge | Kind::Split | Kind::Timer => {}
            }
            let mut cost = before.sequence(add).ok_or_else(fail)?;
            if !cost.within(Bounds::LIMITS) {
                return Err(fail());
            }
            peak = peak.maximum(cost);
            // Measure each arm from zero. The matching join restores the
            // common prefix exactly once, including for nested regions.
            if step.kind == Kind::Fork {
                prefixes.insert(id.to_owned(), (cost, arm));
                cost = Bounds::default();
            }
            for (dest, scope) in step
                .outgoing
                .iter()
                .map(|edge| {
                    let scope = if step.kind == Kind::Fork {
                        Some(edge.as_str())
                    } else {
                        arm
                    };
                    (&p.routes[edge].target, scope)
                })
                .chain(p.timers.get(id).map(|t| (&t.id, arm)))
            {
                let (v, next) = costs.entry(dest.clone()).or_default();
                *next = scope;
                *v = if p.steps[dest].kind == Kind::Join {
                    v.parallel(cost).ok_or_else(fail)?
                } else {
                    v.maximum(cost)
                };
                let n = seen.entry(dest.clone()).or_default();
                *n += 1;
                if *n == p.steps[dest].incoming.len().max(1) {
                    todo.push_back(dest)
                }
            }
        }
        Ok((peak, arms.remove(&None).unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests;

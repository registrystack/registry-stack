// SPDX-License-Identifier: Apache-2.0
//! All dimensions refer to one admitted run. Time is elapsed seconds.
//! Merge alternatives component-wise, add a checked callee at each use.
use crate::{problem, work::object_bound, Checked, Index, Kind, Plan, Process, Wait};
use serde::Serialize;
use std::collections::VecDeque;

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
}

impl Plan {
    pub(crate) fn bounds_for(&self, p: &Process) -> Checked<Bounds> {
        let c = self.composition.as_ref().unwrap();
        let mut todo = VecDeque::from([p.start.as_str()]);
        let mut seen: Index<usize> = Index::new();
        let mut costs: Index<Bounds> = Index::new();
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
            let mut add = Bounds {
                steps: 1,
                depth: 1,
                ..Bounds::default()
            };
            match step.kind {
                Kind::Call => {
                    let mut body = c.bounds[&step.reference];
                    body.depth = body.depth.checked_add(1).ok_or_else(fail)?;
                    add = add.sequence(body).ok_or_else(fail)?;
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
                Kind::Decide | Kind::Merge | Kind::Split | Kind::Timer => {}
            }
            let cost = costs
                .remove(id)
                .unwrap_or_default()
                .sequence(add)
                .ok_or_else(fail)?;
            if !cost.within(Bounds::LIMITS) {
                return Err(fail());
            }
            peak = peak.maximum(cost);
            for dest in step
                .outgoing
                .iter()
                .map(|edge| &p.routes[edge].target)
                .chain(p.timers.get(id).map(|t| &t.id))
            {
                let v = costs.entry(dest.clone()).or_default();
                *v = v.maximum(cost);
                let n = seen.entry(dest.clone()).or_default();
                *n += 1;
                if *n == p.steps[dest].incoming.len().max(1) {
                    todo.push_back(dest)
                }
            }
        }
        Ok(peak)
    }
}

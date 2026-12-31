// SPDX-License-Identifier: Apache-2.0
//! Pure decisions for an admitted v2 run. Only the host verifies owner
//! observations and commits a decision. A scope contains no credentials.
use crate::{
    composition::instant,
    execute::{invalid, project},
    fields::validate,
    problem, Call, Checked, FlowExample, Index, Kind, Plan, Process, Progress, Step, Wait,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::sha256_uri;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

mod controls;
mod rounds;
mod scripts;
use controls::Returned;

const QUANTUM: usize = 32;

fn duration(seconds: u64) -> String {
    format!("{seconds} second{}", if seconds == 1 { "" } else { "s" })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Frame {
    Call {
        site: String,
        target: String,
        digest: String,
    },
    Branch {
        site: String,
        edge: String,
    },
    Pass {
        site: String,
        pass: u32,
    },
    Item {
        site: String,
        key: String,
    },
    /// A read that is repeated while the step at this site waits.
    Recheck {
        site: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Occurrence {
    pub run: String,
    pub scope: Vec<Frame>,
    pub step: String,
}

fn digest(value: Value) -> Checked<String> {
    canonicalize_json(&value)
        .map(|v| sha256_uri(&v))
        .map_err(|_may_quote_occurrence_keys| invalid("occurrence"))
}
fn segment(text: &str) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            result.push(char::from(b))
        } else {
            write!(result, "%{b:02X}").unwrap()
        }
    }
    result
}
impl Occurrence {
    pub fn key(&self) -> Checked<String> {
        digest(json!(["flow.occurrence/2", self]))
    }
    pub fn effect(
        &self,
        institution: &str,
        project: &str,
        operation: &str,
        destination: &str,
        slot: &str,
    ) -> Checked<String> {
        digest(json!([
            "flow.effect/2",
            institution,
            project,
            self,
            operation,
            destination,
            slot
        ]))
    }
    /// Only for invented data in an offline example. Never use as an ID.
    pub fn example_path(&self) -> String {
        let mut path = Vec::new();
        let mut decorated = None;
        for frame in &self.scope {
            match frame {
                Frame::Branch { edge, .. } => path.push(segment(edge)),
                Frame::Recheck { site } => path.push(segment(site)),
                Frame::Item { site, key } => {
                    path.push(format!("{}[{}]", segment(site), segment(key)));
                    decorated = Some(site);
                }
                Frame::Pass { site, pass } => {
                    path.push(format!("{}[{pass}]", segment(site)));
                    decorated = Some(site);
                }
                Frame::Call { site, .. } => {
                    if decorated.take() != Some(site) {
                        path.push(segment(site))
                    }
                }
            }
        }
        path.push(segment(&self.step));
        path.join("/")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Intent {
    pub occurrence: Occurrence,
    pub process: String,
    /// Local checked call. A display path is never submitted to an owner.
    pub call: Call,
    pub producers: BTreeSet<String>,
    pub roles: Index<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Completion {
    pub occurrence: Occurrence,
    pub source: String,
    pub edge: Option<String>,
    pub output: Value,
    pub receipt: Option<String>,
    pub at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    script: Option<scripts::ScriptCompletion>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    path: Vec<Frame>,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    rounds: Index<rounds::Round>,
    /// Exact pass of a saved calculation retained through an ordinary exit.
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    script_rounds: Index<u32>,
    process: String,
    at: String,
    values: Index<Value>,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    script_refs: Index<String>,
    origins: Index<BTreeSet<String>>,
    private: Index<Index<Vec<String>>>,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    paths: crate::local::Paths,
    control: BTreeSet<String>,
    waiting: Option<Waiting>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Waiting {
    Child,
    Branches(BTreeSet<String>),
    Items {
        keys: Vec<String>,
        next: usize,
        slots: u32,
        results: Index<Returned>,
    },
    Pass {
        pass: u32,
        due: Option<i64>,
        prior: Option<String>,
    },
    Due(i64),
    Owner(String),
    /// An answer of the repeated read ends the wait for this owner. The event
    /// is taken once the owner's work is closed, unless a result came first.
    Leaving {
        owner: String,
        event: String,
    },
}

/// An answer has the reviewed shape and is about what this call named.
fn answers(op: &crate::Operation, output: &Value, call: &Call) -> Checked<()> {
    validate(&op.outputs, output, &call.step)?;
    for (returned, sent) in &op.correlates {
        if output
            .get(returned)
            .is_some_and(|v| Some(v) != call.values.get(sent))
        {
            return Err(invalid(&call.step));
        }
    }
    Ok(())
}

impl Scope {
    fn new(p: &Process, path: Vec<Frame>, input: &Value) -> Checked<Self> {
        validate(&p.input, input, &p.start)?;
        let mut values = Index::new();
        let prefix = if p.steps[&p.start].kind == Kind::Callable {
            "start"
        } else {
            &p.start
        };
        for (k, v) in input.as_object().ok_or_else(|| invalid(&p.id))? {
            values.insert(format!("{prefix}.{k}"), v.clone());
        }
        Ok(Self {
            path,
            rounds: Index::new(),
            script_rounds: Index::new(),
            process: p.id.clone(),
            at: p.start.clone(),
            values,
            script_refs: Index::new(),
            origins: Index::new(),
            private: Index::new(),
            paths: Index::new(),
            control: BTreeSet::new(),
            waiting: None,
        })
    }
    fn occurrence(&self, run: &str) -> Occurrence {
        Occurrence {
            run: run.into(),
            scope: self.path.clone(),
            step: self.at.clone(),
        }
    }
    /// The repeated read while the step here waits.
    fn rechecks(&self, run: &str, recheck: &crate::Recheck) -> Occurrence {
        let mut occurrence = self.occurrence(run);
        occurrence.scope.push(Frame::Recheck {
            site: std::mem::replace(&mut occurrence.step, recheck.step().to_owned()),
        });
        occurrence
    }
    fn causes(&self, step: &Step) -> BTreeSet<String> {
        let mut producers = self.control.clone();
        for src in step.sources() {
            if let Some(keys) = self.origins.get(src) {
                producers.extend(keys.iter().cloned())
            }
        }
        producers
    }
    fn assign(&mut self, values: &Value, producers: &BTreeSet<String>) {
        if let Some(object) = values.as_object() {
            for (field, v) in object {
                let key = format!("{}.{field}", self.at);
                self.origins.insert(key.clone(), producers.clone());
                self.values.insert(key, v.clone());
            }
        }
    }
}

/// The orders of a person to send one request again whose first copy may have
/// arrived.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Resend {
    /// How often the request went again after such an order.
    pub orders: u32,
    /// The owner answered the last ordered check that it does not know the key.
    pub absent: bool,
    /// The person whose order waits for the answer of the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Execution {
    pub version: u8,
    pub run: String,
    pub root: String,
    pub admitted: i64,
    pub deadline: i64,
    pub logical_time: i64,
    pub stopping: bool,
    pub holds: Index<BTreeSet<String>>,
    pub pending: Index<Intent>,
    pub completed: Index<Completion>,
    pub progress: Progress,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    pub resends: Index<Resend>,
    scopes: Vec<Scope>,
    cursor: usize,
    steps: u64,
}

#[derive(Clone, Debug)]
pub enum Stimulus {
    Wake,
    Stop,
    Hold {
        key: String,
        reason: String,
    },
    Verified {
        key: String,
        output: Value,
        receipt: String,
    },
    /// The owner's work that the run leaves is closed without a result.
    Closed {
        key: String,
    },
}

#[derive(Clone, Debug)]
pub struct Change {
    pub state: Execution,
    /// Future command, defining procedure and private business key. Reserve
    /// the complete group before any send. Never log or checkpoint this list.
    pub claims: Vec<(Occurrence, String, Value)>,
    pub intents: Vec<Intent>,
    /// Repeated reads that no step needs any more. Close them at any time.
    pub dropped: Vec<String>,
    pub more: bool,
    pub due: Option<i64>,
    pub trace: Vec<String>,
}

impl Plan {
    /// Start an already admitted run or a synthetic test. Does not authorize.
    pub fn begin(&self, run: &str, process: &str, input: &Value, now: i64) -> Checked<Execution> {
        let c = self.composition.as_ref().ok_or_else(|| invalid(process))?;
        let p = self
            .processes
            .get(process)
            .ok_or_else(|| invalid(process))?;
        let seconds = c.horizon_seconds(process);
        let deadline = now
            .checked_add(i64::try_from(seconds * 1000).map_err(|_| invalid(process))?)
            .ok_or_else(|| invalid(process))?;
        Ok(Execution {
            version: 2,
            run: run.into(),
            root: process.into(),
            admitted: now,
            logical_time: now,
            deadline,
            stopping: false,
            holds: Index::new(),
            pending: Index::new(),
            completed: Index::new(),
            progress: Progress {
                output: json!({}),
                ..Progress::default()
            },
            resends: Index::new(),
            scopes: vec![Scope::new(p, Vec::new(), input)?],
            cursor: 0,
            steps: 0,
        })
    }

    /// One deterministic quantum. The caller must fence and commit the
    /// replacement, claims and intents together before attempting any send.
    pub fn decide(&self, base: &Execution, now: i64, event: Stimulus) -> Checked<Change> {
        let c = self
            .composition
            .as_ref()
            .ok_or_else(|| invalid(&base.root))?;
        let bounds = c
            .bounds
            .get(&base.root)
            .ok_or_else(|| invalid(&base.root))?;
        if base.version != 2 || now < base.logical_time {
            return Err(invalid(&base.root));
        }
        let mut state = base.clone();
        if !c.scripts.is_empty() {
            state.restore_scripts(self)?;
        }
        let mut claims = Vec::new();
        let mut intents = Vec::new();
        let mut trace = Vec::new();
        if state.progress.end.is_none() {
            state.logical_time = now;
            if now >= state.deadline || matches!(event, Stimulus::Stop) {
                state.stopping = true;
            }
        }
        match event {
            Stimulus::Wake | Stimulus::Stop => {}
            Stimulus::Hold { key, reason } => {
                if !state.pending.contains_key(&key) {
                    return Err(invalid("hold"));
                }
                state.holds.entry(key).or_default().insert(reason);
            }
            Stimulus::Verified {
                key,
                output,
                receipt,
            } => state.observe(self, &key, output, receipt, &mut trace)?,
            Stimulus::Closed { key } => state.closed(self, &key, &mut trace)?,
        }
        for _ in 0..QUANTUM {
            let Some(i) = state.ready() else { break };
            let mut scope = state.scopes.remove(i);
            let keep = state.step(self, &mut scope, &mut claims, &mut intents, &mut trace)?;
            if keep {
                state.scopes.insert(i, scope)
            }
            state.cursor = (i + usize::from(keep)) % state.scopes.len().max(1);
            if state.steps > bounds.steps || state.progress.calls.len() as u64 > bounds.requests {
                return Err(invalid(&state.root));
            }
        }
        let more = state.ready().is_some();
        let due = if state.stopping || state.progress.end.is_some() {
            None
        } else {
            state
                .scopes
                .iter()
                .filter_map(|s| match s.waiting {
                    Some(Waiting::Due(t) | Waiting::Pass { due: Some(t), .. })
                        if state.holds.is_empty() =>
                    {
                        Some(t)
                    }
                    _ => None,
                })
                .chain([state.deadline])
                .min()
        };
        let dropped = state
            .pending
            .iter()
            .filter(|(_, intent)| {
                matches!(intent.occurrence.scope.last(), Some(Frame::Recheck { .. }))
                    && !state.live(&intent.occurrence)
            })
            .map(|(key, _)| key.clone())
            .collect();
        state.strip_script_values();
        Ok(Change {
            state,
            claims,
            intents,
            dropped,
            more,
            due,
            trace,
        })
    }
}

impl Execution {
    /// The event that the run takes once the work of this owner is closed.
    pub fn leaving(&self, key: &str) -> Option<&str> {
        self.scopes.iter().find_map(|scope| match &scope.waiting {
            Some(Waiting::Leaving { owner, event }) if owner == key => Some(event.as_str()),
            _ => None,
        })
    }

    /// The repeated read of this occurrence, if it is one.
    pub fn recheck<'a>(&self, plan: &'a Plan, key: &str) -> Option<&'a crate::Recheck> {
        let intent = self.pending.get(key)?;
        let Some(Frame::Recheck { site }) = intent.occurrence.scope.last() else {
            return None;
        };
        plan.processes.get(&intent.process)?.rechecks.get(site)
    }

    /// The event for this answer of a repeated read. An answer outside the
    /// reviewed shape, or about something else than the call named, is refused.
    pub fn answered<'a>(
        &self,
        plan: &'a Plan,
        key: &str,
        output: &Value,
    ) -> Checked<Option<&'a str>> {
        let fail = || invalid("observation");
        let recheck = self.recheck(plan, key).ok_or_else(fail)?;
        let intent = self.pending.get(key).ok_or_else(fail)?;
        let op = plan
            .processes
            .get(&intent.process)
            .and_then(|p| p.steps.get(recheck.step()))
            .and_then(|read| plan.operation(read))
            .ok_or_else(fail)?;
        answers(op, output, &intent.call)?;
        Ok(recheck.event(output))
    }

    /// Only admission values for the active occurrence's own invocation.
    /// A caller's fields cannot stand in for the callable's mapped input.
    pub fn scope_input(&self, process: &Process, occurrence: &Occurrence) -> Checked<Value> {
        let scope = self
            .scopes
            .iter()
            .find(|scope| scope.process == process.id && scope.occurrence(&self.run) == *occurrence)
            .ok_or_else(|| invalid(&process.id))?;
        let prefix = if process.steps[&process.start].kind == Kind::Callable {
            "start"
        } else {
            &process.start
        };
        Ok(Value::Object(
            process
                .input
                .keys()
                .filter_map(|field| {
                    scope
                        .values
                        .get(&format!("{prefix}.{field}"))
                        .map(|v| (field.clone(), v.clone()))
                })
                .collect(),
        ))
    }

    fn ready(&self) -> Option<usize> {
        if self.stopping || !self.holds.is_empty() || self.progress.end.is_some() {
            return None;
        }
        (0..self.scopes.len())
            .map(|i| (self.cursor + i) % self.scopes.len())
            .find(|i| match &self.scopes[*i].waiting {
                None => true,
                Some(Waiting::Due(t) | Waiting::Pass { due: Some(t), .. }) => {
                    self.logical_time >= *t
                }
                Some(Waiting::Items {
                    keys,
                    next,
                    slots,
                    results,
                }) => *next < keys.len() && *next - results.len() < *slots as usize,
                Some(
                    Waiting::Child
                    | Waiting::Owner(_)
                    | Waiting::Leaving { .. }
                    | Waiting::Branches(_)
                    | Waiting::Pass { due: None, .. },
                ) => false,
            })
    }

    fn complete(
        &mut self,
        p: &Process,
        scope: &mut Scope,
        edge: Option<String>,
        output: Value,
        receipt: Option<String>,
        trace: &mut Vec<String>,
    ) -> Checked<()> {
        let occurrence = scope.occurrence(&self.run);
        let key = occurrence.key()?;
        if self.completed.contains_key(&key) {
            return Err(invalid(&scope.at));
        }
        self.progress
            .cover(p, &p.steps[&scope.at], edge.as_deref(), &scope.values);
        if let Some(name) = &edge {
            scope.follow(p, name, &mut self.progress, trace)?;
            trace.push(format!(
                "{} follows {name} to {}.",
                occurrence.example_path(),
                scope.occurrence(&self.run).example_path()
            ));
        }
        self.completed.insert(
            key,
            Completion {
                occurrence,
                source: p.definition.file.clone(),
                edge,
                output,
                receipt,
                at: self.logical_time,
                script: None,
            },
        );
        scope.waiting = None;
        Ok(())
    }

    fn observe(
        &mut self,
        plan: &Plan,
        key: &str,
        output: Value,
        receipt: String,
        trace: &mut Vec<String>,
    ) -> Checked<()> {
        if let Some(prior) = self.completed.get(key) {
            if prior.script.is_some() {
                return Err(invalid("observation"));
            }
            if prior.receipt.as_ref() != Some(&receipt) || prior.output != output {
                self.holds
                    .entry(key.into())
                    .or_default()
                    .insert("evidence-conflict".into());
            } else if let Some(reasons) = self.holds.get_mut(key) {
                // Older checkpoints may already contain the authenticated
                // completion, with a stale recovery cutoff still attached.
                if !reasons.contains("evidence-conflict") {
                    reasons.remove("recovery-expired");
                    if reasons.is_empty() {
                        self.holds.remove(key);
                    }
                }
            }
            return Ok(());
        }
        if let Some(recheck) = self.recheck(plan, key) {
            return self.rechecked(plan, recheck, key, output, receipt, trace);
        }
        let Some(intent) = self.pending.remove(key) else {
            return Err(invalid("observation"));
        };
        let i = self.waits_for(key)?;
        let mut scope = self.scopes.remove(i);
        let p = &plan.processes[&scope.process];
        let step = &p.steps[&scope.at];
        let op = plan.operation(step).ok_or_else(|| invalid(&step.id))?;
        let expired = output == json!({"status":"expired"});
        let edge = if expired {
            if !p.timers.contains_key(&step.id) {
                return Err(invalid(&step.id));
            }
            None
        } else {
            answers(op, &output, &intent.call)?;
            if op.activity == crate::Activity::RunRegistryAction {
                scope.refused(&output);
                // Remember the observation when it arrives. Parallel arms
                // can join in a different order, and a call has its own scope.
                for parent in &mut self.scopes {
                    if scope.path.starts_with(&parent.path) {
                        parent.refused(&output);
                    }
                }
            }
            let mut causes = intent.producers;
            causes.insert(key.into());
            scope.assign(&output, &causes);
            // An optional absence can select a rule. Track the observation
            // that established it without synthesising a value or a receipt.
            for (field, shape) in &op.outputs {
                if shape.optional
                    && output.get(field).is_none()
                    && (shape.on.is_empty()
                        || shape.on.iter().any(|c| {
                            output.get("status").and_then(Value::as_str) == Some(c.as_str())
                        }))
                {
                    scope
                        .origins
                        .insert(format!("{}.{field}", step.id), causes.clone());
                }
            }
            scope.private.insert(
                step.id.clone(),
                Index::from([(String::new(), vec![key.into()])]),
            );
            step.outgoing.first().cloned()
        };
        self.complete(p, &mut scope, edge, output, Some(receipt), trace)?;
        if expired {
            scope.go(p, &p.timers[&step.id].id)?;
            trace.push(format!(
                "{} at {}. Continue to {}.",
                if op.wait.is_some() {
                    "The change was still open at the deadline"
                } else {
                    "The owner reported expiry"
                },
                intent.occurrence.example_path(),
                scope.occurrence(&self.run).example_path()
            ));
        }
        if let Some(reasons) = self.holds.get_mut(key) {
            if !reasons.contains("evidence-conflict") {
                reasons.remove("recovery-expired");
            }
            reasons.retain(|reason| {
                !matches!(reason.as_str(), "unknown" | "pending" | "attempt-budget")
            });
            if reasons.is_empty() {
                self.holds.remove(key);
            }
        }
        self.scopes.insert(i, scope);
        Ok(())
    }

    fn waits_for(&self, key: &str) -> Checked<usize> {
        self.scopes
            .iter()
            .position(|s| {
                matches!(&s.waiting,
                    Some(Waiting::Owner(k) | Waiting::Leaving { owner: k, .. }) if k == key)
            })
            .ok_or_else(|| invalid("observation"))
    }

    /// The step still waits for its owner, so its repeated read has a use.
    fn live(&self, recheck: &Occurrence) -> bool {
        let Some((Frame::Recheck { site }, path)) = recheck.scope.split_last() else {
            return false;
        };
        self.scopes.iter().any(|s| {
            matches!(s.waiting, Some(Waiting::Owner(_))) && s.at == *site && s.path == path
        })
    }

    /// One answer of a repeated read. Without an event for it, the step waits
    /// on and the read is repeated.
    fn rechecked(
        &mut self,
        plan: &Plan,
        recheck: &crate::Recheck,
        key: &str,
        output: Value,
        receipt: String,
        trace: &mut Vec<String>,
    ) -> Checked<()> {
        let fail = || invalid(recheck.step());
        let intent = self.pending.get(key).cloned().ok_or_else(fail)?;
        let p = plan.processes.get(&intent.process).ok_or_else(fail)?;
        let event = self.answered(plan, key, &output)?;
        let path = intent.occurrence.example_path();
        if self.live(&intent.occurrence) {
            let i = self
                .scopes
                .iter()
                .position(|s| s.rechecks(&self.run, recheck) == intent.occurrence)
                .ok_or_else(fail)?;
            let waiting = self.scopes[i].occurrence(&self.run).example_path();
            let Some(event) = event else {
                trace.push(format!(
                    "The answer at {path} ends no wait. Still waiting at {waiting}."
                ));
                return Ok(());
            };
            let Some(Waiting::Owner(owner)) = &self.scopes[i].waiting else {
                return Err(fail());
            };
            let owner = owner.clone();
            trace.push(format!(
                "The answer at {path} ends the wait at {waiting}. Close it, then continue to {event}."
            ));
            self.scopes[i].waiting = Some(Waiting::Leaving {
                owner,
                event: event.to_owned(),
            });
        } else {
            trace.push(format!(
                "The answer at {path} came after the wait. The result of the step counts."
            ));
        }
        self.pending.remove(key);
        self.completed.insert(
            key.to_owned(),
            Completion {
                occurrence: intent.occurrence,
                source: p.definition.file.clone(),
                edge: None,
                output,
                receipt: Some(receipt),
                at: self.logical_time,
                script: None,
            },
        );
        Ok(())
    }

    /// The left step has no result, so it is never complete. Its reservation
    /// stays among the pending ones as the record of what was closed.
    fn closed(&mut self, plan: &Plan, key: &str, trace: &mut Vec<String>) -> Checked<()> {
        let i = self.waits_for(key)?;
        let Some(Waiting::Leaving { event, .. }) = self.scopes[i].waiting.take() else {
            return Err(invalid("observation"));
        };
        trace.push(format!(
            "The work at {} is closed without a result. Continue to {event}.",
            self.scopes[i].occurrence(&self.run).example_path()
        ));
        let scope = &mut self.scopes[i];
        scope.go(&plan.processes[&scope.process], &event)?;
        self.holds.remove(key);
        Ok(())
    }

    fn returned(
        &mut self,
        plan: &Plan,
        p: &Process,
        scope: &mut Scope,
        step: &Step,
        trace: &mut Vec<String>,
    ) -> Checked<()> {
        let error = || invalid(&step.id);
        let mut private = Index::new();
        let mut origins = Index::new();
        let mut paths = Index::new();
        let mut output = if let Some(c) = plan.callable(&p.id) {
            let mut mapped = json!({});
            let contract = c
                .returns
                .iter()
                .find(|(k, _)| k.as_str() == step.id)
                .map(|(_, r)| r)
                .ok_or_else(error)?;
            for (name, field) in &contract.fields {
                mapped[name] = scope.values.get(&field.from).ok_or_else(error)?.clone();
                controls::copy_paths(&scope.paths, &field.from, &mut paths, name);
                let mut causes = scope.control.clone();
                causes.extend(
                    scope
                        .origins
                        .get(&field.from)
                        .into_iter()
                        .flatten()
                        .cloned(),
                );
                origins.insert(name.clone(), causes);
            }
            validate(&step.local_outputs, &mapped, &step.id)?;
            for (role, source) in &contract.sources {
                let name = source.source.as_ref().map_or("", |s| s.as_str());
                let refs = scope
                    .private
                    .get(source.step.as_str())
                    .and_then(|v| v.get(name))
                    .ok_or_else(error)?;
                private.insert(role.to_string(), refs.clone());
            }
            mapped
        } else {
            json!(project(step, &scope.values, None)?)
        };
        self.complete(p, scope, None, output.clone(), None, trace)?;
        if scope.path.is_empty() {
            self.progress.end = Some(step.id.clone());
            self.progress.output = output;
            return Ok(());
        }
        let Some((Frame::Call { site, target, .. }, path)) = scope.path.split_last() else {
            return Err(error());
        };
        let (decoration, path) = match path.split_last() {
            Some((
                frame @ (Frame::Item { site: id, .. } | Frame::Pass { site: id, .. }),
                prefix,
            )) if id == site => (Some(frame), prefix),
            _ => (None, path),
        };
        let index = self
            .scopes
            .iter()
            .position(|s| s.path == path && s.at == *site)
            .ok_or_else(error)?;
        let mut parent = self.scopes.remove(index);
        let caller = &plan.processes[&parent.process];
        let call = &caller.steps[site];
        if &call.reference != target || target != &p.id {
            return Err(error());
        }
        output["outcome"] = json!(step.id);
        // A revisit is a private permission for this repeat only. It is
        // never an ordinary return or a candidate final answer.
        if let Some(crate::Control::Repeat { while_outcome, .. }) = &call.control {
            if step.id == *while_outcome {
                let mut answers = p.steps.values().filter(|s| {
                    plan.operation(s)
                        .is_some_and(|op| op.activity == crate::Activity::AskAnOffice)
                });
                if let Some(ask) = answers.next() {
                    let keys = scope
                        .private
                        .get(&ask.id)
                        .and_then(|r| r.get(""))
                        .ok_or_else(error)?;
                    if answers.next().is_some() || keys.len() != 1 {
                        return Err(error());
                    }
                    private.clear();
                    private.insert("@previous".into(), keys.clone());
                }
            }
        }
        let result = Returned {
            output,
            proofs: private,
            causes: scope.control.clone(),
            paths,
        };
        let Some(Returned {
            output,
            proofs,
            causes,
            paths,
        }) = self.finish_control(&mut parent, call, decoration, result, trace)?
        else {
            self.scopes.insert(index, parent);
            return Ok(());
        };
        parent.assign(&output, &causes);
        for (field, keys) in paths {
            parent.paths.insert(format!("{site}.{field}"), keys);
        }
        if !matches!(decoration, Some(Frame::Item { .. })) {
            for (field, causes) in origins {
                if output.get(&field).is_some() {
                    parent.origins.insert(format!("{site}.{field}"), causes);
                }
            }
        }
        parent.private.insert(site.clone(), proofs);
        self.complete(
            caller,
            &mut parent,
            call.outgoing.first().cloned(),
            output,
            None,
            trace,
        )?;
        self.scopes.insert(index, parent);
        Ok(())
    }

    /// The call of this step with what the scope holds now.
    fn intent(
        &self,
        plan: &Plan,
        p: &Process,
        scope: &Scope,
        step: &Step,
        occurrence: Occurrence,
    ) -> Checked<Intent> {
        let error = || invalid(&step.id);
        let op = plan.operation(step).ok_or_else(error)?;
        let values = plan.operation_values(p, step, &scope.values, &op.inputs)?;
        let initiator = step
            .initiator_source()
            .map(|k| {
                scope
                    .values
                    .get(k)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(error)
            })
            .transpose()?;
        let call = Call {
            step: step.id.clone(),
            operation: step.reference.clone(),
            values,
            policy: step.settings.get("policy").cloned(),
            initiator,
            deadline_seconds: p.timers.get(&step.id).map(|t| t.seconds),
        };
        let mut producers = scope.causes(step);
        let mut roles = Index::new();
        for (role, address) in step.roles.iter().chain(&step.sources) {
            let producer = address.split_once('.').map_or(address.as_str(), |(s, _)| s);
            let name = if producer == "start" && plan.callable(&p.id).is_some() {
                address.split_once('.').map_or("", |(_, field)| field)
            } else {
                step.source_names.get(role).map_or("", String::as_str)
            };
            let Some(references) = scope.private.get(producer).and_then(|r| r.get(name)) else {
                // A local decision has no receipt. The checked output keeps
                // its underlying owner causes through Scope::assign.
                if producer == p.start
                    || producer == "start"
                    || (p
                        .steps
                        .get(producer)
                        .is_some_and(|s| s.kind == Kind::Decide)
                        && scope.origins.contains_key(address))
                {
                    continue;
                }
                return Err(error());
            };
            producers.extend(references.iter().cloned());
            roles.insert(role.clone(), references.clone());
        }
        if let Some(previous) = scope.private.get("@previous").and_then(|m| m.get("")) {
            if op.activity == crate::Activity::AskAnOffice {
                producers.extend(previous.iter().cloned());
                roles.insert("@previous".into(), previous.clone());
            }
        }
        if let Some(rules) = op
            .native
            .as_ref()
            .and_then(|native| native.answer_roles.as_ref())
        {
            // A successful route is not permission. Only the exact ordered,
            // nonempty set of completed calls can supply a decision.
            for (role, rule) in rules {
                let producer = step.sources.get(role).ok_or_else(error)?;
                let refs = roles.get(role).ok_or_else(error)?;
                let eligible = |code: &Value| {
                    code.as_str()
                        .is_some_and(|v| rule.outcomes.iter().any(|o| o.as_str() == v))
                };
                let exact = match &p.steps[producer].control {
                    Some(crate::Control::Items { output, .. }) => {
                        let rows = scope
                            .values
                            .get(&format!("{producer}.{output}"))
                            .and_then(Value::as_array)
                            .ok_or_else(error)?;
                        !rows.is_empty()
                            && rows.len() == refs.len()
                            && rows.iter().all(|row| eligible(&row["outcome"]))
                    }
                    _ => {
                        refs.len() == 1
                            && scope
                                .values
                                .get(&format!("{producer}.outcome"))
                                .is_some_and(eligible)
                    }
                };
                if !exact || refs.iter().collect::<BTreeSet<_>>().len() != refs.len() {
                    return Err(error());
                }
            }
        }
        Ok(Intent {
            occurrence,
            process: p.id.clone(),
            call,
            producers,
            roles,
        })
    }

    fn reserve(&mut self, intent: &Intent) -> Checked<String> {
        let key = intent.occurrence.key()?;
        if self.pending.insert(key.clone(), intent.clone()).is_some()
            || self.completed.contains_key(&key)
        {
            return Err(invalid(&intent.occurrence.step));
        }
        Ok(key)
    }

    fn send(
        &mut self,
        plan: &Plan,
        p: &Process,
        scope: &mut Scope,
        step: &Step,
    ) -> Checked<Vec<Intent>> {
        let error = || invalid(&step.id);
        let intent = self.intent(plan, p, scope, step, scope.occurrence(&self.run))?;
        let op = plan.operation(step).ok_or_else(error)?;
        let call = &intent.call;
        let path = intent.occurrence.example_path();
        self.progress.disclosures.insert(path.clone(),json!({
            "operation":step.reference,"recipient":op.recipient,"purpose":op.purpose,
            "settings":step.settings,"fields":call.values.as_object().unwrap().keys().collect::<Vec<_>>(),
            "verifiedInitiator":call.initiator.is_some()
        }));
        self.progress.calls.push(Call {
            step: path,
            ..call.clone()
        });
        scope.waiting = Some(Waiting::Owner(self.reserve(&intent)?));
        let mut intents = vec![intent];
        if let Some(recheck) = p.rechecks.get(&step.id) {
            // The read keeps its own reservation. It is no attempt of this step.
            let read = p.steps.get(recheck.step()).ok_or_else(error)?;
            let again = self.intent(plan, p, scope, read, scope.rechecks(&self.run, recheck))?;
            self.reserve(&again)?;
            intents.push(again);
        }
        Ok(intents)
    }

    fn step(
        &mut self,
        plan: &Plan,
        scope: &mut Scope,
        claims: &mut Vec<(Occurrence, String, Value)>,
        intents: &mut Vec<Intent>,
        trace: &mut Vec<String>,
    ) -> Checked<bool> {
        let p = plan
            .processes
            .get(&scope.process)
            .ok_or_else(|| invalid(&scope.process))?;
        let step = p.steps.get(&scope.at).ok_or_else(|| invalid(&scope.at))?;
        let error = || invalid(&step.id);
        let path = scope.occurrence(&self.run).example_path();
        if step.kind == Kind::Join && self.arrive(scope, step)? {
            return Ok(false);
        }
        if scope.waiting.is_none() {
            if step.kind == Kind::Fork || matches!(step.control, Some(crate::Control::Items { .. }))
            {
                let group = plan.exclusive_group(p, &scope.occurrence(&self.run), &scope.values)?;
                // Different checked sources can still yield one business key.
                // Compare all slots, including those that cannot yet run.
                let mut seen = BTreeSet::new();
                for (at, process, key) in &group {
                    let command = &plan.processes[process].steps[&at.step];
                    let (alias, _) = command.reference.split_once('.').ok_or_else(error)?;
                    let owner = &plan.contracts[alias].provider;
                    let action = command.settings.get("action").ok_or_else(error)?;
                    let value =
                        canonicalize_json(key).map_err(|_may_quote_business_key| error())?;
                    if !seen.insert((owner, action, value)) {
                        return Err(problem(
                            "exclusive.conflict",
                            &step.id,
                            "Two commands in this group use the same business key for one owner action.",
                            "Check the mapped inputs. Supply a distinct confirmed key for each command.",
                        ));
                    }
                }
                claims.extend(group);
            }
            self.steps = self.steps.checked_add(1).ok_or_else(error)?;
            self.progress.route.push(path.clone());
            let round = plan
                .round_label(&self.root, &scope.process, &step.id, &scope.path)
                .map(|label| format!(" · {label}"))
                .unwrap_or_default();
            trace.push(format!("{path} · {:?}{round}", step.kind));
            if !step.inputs.is_empty() {
                trace.push(format!("{path} maps {}.", step.mapped_fields()));
            }
        }
        let mut edge = step
            .outgoing
            .iter()
            .find(|e| p.rounds.get(&step.id).is_none_or(|r| r.exhausted != **e))
            .cloned();
        let mut output = json!({});
        match step.kind {
            Kind::Request
            | Kind::Event
            | Kind::Callable
            | Kind::Timer
            | Kind::Recheck
            | Kind::Merge
            | Kind::Join => {}
            Kind::Fork => {
                self.fork(p, scope, step, trace)?;
                return Ok(true);
            }
            Kind::Call => {
                self.enter_call(plan, p, scope, step, trace)?;
                return Ok(true);
            }
            Kind::End => {
                self.returned(plan, p, scope, step, trace)?;
                return Ok(false);
            }
            Kind::Wait => {
                if scope.waiting.is_none() {
                    let wait = step.wait.as_ref().ok_or_else(error)?;
                    let due = match wait {
                        Wait::Delay(seconds) => self.logical_time.checked_add(
                            i64::try_from(*seconds)
                                .ok()
                                .and_then(|s| s.checked_mul(1000))
                                .ok_or_else(error)?,
                        ),
                        Wait::Instant(t) => instant(t),
                        Wait::Field(k) => scope
                            .values
                            .get(k)
                            .and_then(Value::as_str)
                            .and_then(instant),
                    }
                    .ok_or_else(error)?;
                    if due > self.logical_time {
                        scope.waiting = Some(Waiting::Due(due));
                        // Absolute logical time can reveal the value of a
                        // private field here and in every later transition.
                        let when = match wait {
                            Wait::Delay(seconds) => format!("for {}", duration(*seconds)),
                            Wait::Instant(_) => "until the configured instant".to_owned(),
                            Wait::Field(field) => format!("until the time in {field}"),
                        };
                        trace.push(format!("Waiting at {path} {when}."));
                        return Ok(true);
                    }
                }
                trace.push(format!("The wait at {path} is complete."));
            }
            Kind::Service | Kind::User => {
                intents.extend(self.send(plan, p, scope, step)?);
                trace.push(format!("Waiting at {path} for {}.", step.reference));
                if let Some(recheck) = p.rechecks.get(&step.id) {
                    trace.push(format!(
                        "While {path} waits, {} is read again.",
                        recheck.field()
                    ));
                }
                return Ok(true);
            }
            Kind::Split => {
                edge = step
                    .outgoing
                    .iter()
                    .find(|edge| {
                        p.routes[*edge]
                            .condition
                            .as_ref()
                            .is_some_and(|c| c.holds(|field| scope.values.get(field)))
                    })
                    .or(step.default.as_ref())
                    .cloned();
                for name in &step.outgoing {
                    if let Some(condition) = &p.routes[name].condition {
                        scope.control.extend(
                            scope
                                .origins
                                .get(&condition.field)
                                .into_iter()
                                .flatten()
                                .cloned(),
                        )
                    }
                }
            }
            Kind::Local if matches!(step.local, Some(crate::local::Local::Script(_))) => {
                self.run_script(plan, p, step, scope, edge, trace)?;
                return Ok(true);
            }
            Kind::Local => {
                let (values, paths) = crate::local::execute_with_paths(
                    plan,
                    p,
                    step,
                    &scope.values,
                    &mut self.progress,
                    &scope.paths,
                    (&path, Some(trace)),
                )?;
                scope.paths.extend(paths);
                output = json!(values);
            }
            Kind::Decide => {
                let decision = &plan.decisions[&step.reference];
                let inputs = project(step, &scope.values, None)?;
                output = json!(decision.apply(&inputs, &path, &mut self.progress, Some(trace))?);
            }
        }
        if edge.is_none() {
            return Err(error());
        }
        let causes = scope.causes(step);
        scope.assign(&output, &causes);
        for (k, v) in output.as_object().into_iter().flatten() {
            self.progress
                .values
                .insert(format!("{path}.{k}"), v.clone());
        }
        self.complete(p, scope, edge, output, None, trace)?;
        Ok(true)
    }
}

impl FlowExample {
    pub(crate) fn ordered(
        &self,
        plan: &Plan,
        timeline: &crate::composition::Timeline,
        trace: &mut Vec<String>,
        asserted: &mut Index<Value>,
    ) -> Checked<Progress> {
        trace.push("Synthetic example. No requests are sent.".into());
        // Only a new example resolves a local date. An admitted run keeps
        // the original fields and never recomputes them during replay.
        let mut now = match plan.schedule(&self.process) {
            Some(schedule) => {
                let current = plan.schedule_rules() == Some(crate::schedule::RULES_REVISION);
                schedule.example_start(&self.input, timeline.start, current)?
            }
            None => timeline.start.unwrap_or_default(),
        };
        let mut state = plan
            .begin("example", &self.process, &self.input, now)
            .map_err(|mut d| {
                d.finding.path = match d.field.split_once('.') {
                    Some((_, name)) => format!("/input/{name}"),
                    None => "/input".into(),
                };
                d
            })?;
        let mut due;
        let mut stimulus = Stimulus::Wake;
        let mut events = timeline.events.iter().enumerate();
        let mut through = None;
        let mut reply: Option<(usize, &str, &str)> = None;
        loop {
            let answered = reply.take();
            let change = plan.decide(&state, now, stimulus).map_err(|mut d| {
                if let Some((i, path, operation)) = answered
                    .filter(|(_, step, _)| step.rsplit('/').next() == Some(d.object_id.as_str()))
                {
                    d.finding.path = format!("/events/{i}/response");
                    if let Some((_, name)) = d.field.split_once('.') {
                        d.finding.path.push_str(&format!("/{name}"));
                        d.field = format!("{path}.{name}");
                    } else {
                        d.field = path.into();
                    }
                    d.object_id = path.into();
                    d.finding.message =
                        format!("Invalid response for {operation} at {path}. {}", d.message);
                }
                d
            })?;
            trace.extend(change.trace);
            state = change.state;
            due = change.due;
            let dropped = change.dropped;
            stimulus = Stimulus::Wake;
            // An example closes the work at once. It has no owner to ask.
            if !state.stopping {
                let left = state
                    .pending
                    .keys()
                    .find(|key| state.leaving(key).is_some());
                if let Some(key) = left {
                    stimulus = Stimulus::Closed { key: key.clone() };
                    continue;
                }
            }
            if change.more {
                continue;
            }
            if let Some(target) = through.take() {
                if let Some(t) = due.filter(|d| *d <= target) {
                    now = t;
                    through = Some(target);
                    continue;
                }
                now = target;
            }
            let mismatch = |i: usize| {
                let mut pending = Vec::new();
                for s in &state.scopes {
                    let path = s.occurrence(&state.run).example_path();
                    let step = &plan.processes[&s.process].steps[&s.at];
                    match &s.waiting {
                        Some(Waiting::Owner(_)) => {
                            pending.push(format!("a response for {} at {path}", step.reference))
                        }
                        Some(Waiting::Pass {
                            pass, due: Some(_), ..
                        }) => pending.push(format!("the delay before pass {pass} at {path}")),
                        Some(Waiting::Due(_)) => pending.push(match step.wait.as_ref() {
                            Some(Wait::Delay(t)) => format!("the {t}-second wait at {path}"),
                            Some(Wait::Field(f)) => format!("the time in {f} at {path}"),
                            _ => format!("the configured instant at {path}"),
                        }),
                        _ => {}
                    }
                }
                let (message, action) = if state.stopping {
                    (
                        "The run reached its deadline.".into(),
                        "Review the example timing against the service deadline.",
                    )
                } else if pending.is_empty() {
                    (
                        "No more events are expected.".into(),
                        "Remove events after the simulated end.",
                    )
                } else {
                    (format!("Still waiting for {}.", pending.join(" or ")),
                        "Supply one response for a listed task or advance the clock by enough seconds for the wait.")
                };
                // A missing event cannot itself have a source span. Show the
                // last authored clock change, or the event list if empty.
                let field = match timeline.events.get(i) {
                    Some(e) if e.advance_seconds.is_some() => format!("events.{i}.advanceSeconds"),
                    Some(_) => format!("events.{i}.step"),
                    None if timeline
                        .events
                        .last()
                        .is_some_and(|e| e.advance_seconds.is_some()) =>
                    {
                        format!("events.{}.advanceSeconds", i - 1)
                    }
                    None => "events".to_owned(),
                };
                problem("example.order", &field, &message, action)
            };
            let Some((i, event)) = events.next() else {
                if state.progress.end.is_none() {
                    return Err(mismatch(timeline.events.len()));
                }
                // Only synthetic assertions use display paths. Never publish
                // the private checkpoint or its arguments in test progress.
                for done in state.completed.values() {
                    let Some(script) = &done.script else { continue };
                    let path = done.occurrence.example_path();
                    for (field, value) in script.record.output.as_object().into_iter().flatten() {
                        let name = format!("{path}.{field}");
                        if self.expect.values.contains_key(&name) {
                            asserted.insert(name, value.clone());
                        }
                    }
                }
                return Ok(state.progress);
            };
            if state.progress.end.is_some() || state.stopping {
                return Err(mismatch(i));
            }
            if let Some(seconds) = event.advance_seconds {
                trace.push(format!(
                    "Event {} advances the example clock by {}.",
                    i + 1,
                    duration(seconds.get().into())
                ));
                let target = now
                    .checked_add(i64::from(seconds.get()) * 1000)
                    .ok_or_else(|| mismatch(i))?;
                now = due.map_or(target, |d| d.min(target));
                through = Some(target);
            } else {
                let step = event.step.as_deref().ok_or_else(|| mismatch(i))?;
                let mut candidates = state.pending.iter().filter(|(key, job)| {
                    job.occurrence.example_path() == step
                        && !dropped.contains(key)
                        && (state.waits_for(key).is_ok() || state.recheck(plan, key).is_some())
                });
                let Some((key, intent)) = candidates.next() else {
                    return Err(mismatch(i));
                };
                if candidates.next().is_some() {
                    return Err(mismatch(i));
                }
                let response = event.response.clone().ok_or_else(|| mismatch(i))?;
                let operation = plan.processes[&intent.process].steps[&intent.occurrence.step]
                    .reference
                    .as_str();
                reply = Some((i, step, operation));
                trace.push(format!(
                    "Event {} supplies a response for {operation} at {step}.",
                    i + 1
                ));
                for field in self.expect.values.keys() {
                    if let Some(value) = field
                        .split_once('.')
                        .filter(|(s, _)| *s == step)
                        .and_then(|(_, k)| response.get(k))
                    {
                        state.progress.values.insert(field.clone(), value.clone());
                    }
                }
                stimulus = Stimulus::Verified {
                    key: key.clone(),
                    output: response,
                    receipt: format!("example-{i}"),
                };
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
//! A successful calculation belongs to the existing occurrence completion.
//! Active scopes reference it by full key. Business projections are transient.
use super::*;
use crate::{
    local::Local,
    script::{ResultRecord, Run},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScriptCompletion {
    pub(super) record: ResultRecord,
    producers: BTreeSet<String>,
    digest: String,
}

fn recovery(id: &str) -> crate::Diagnostic {
    problem(
        "script.recovery",
        id,
        "The private result does not match the completed calculation.",
        "Check the approved package and the original occurrence checkpoint.",
    )
}

// Bind the exact interpreter, helper and source pins already in the plan.
// This also protects retired child results after their scope has gone away.
fn record_digest(
    plan: &Plan,
    key: &str,
    record: &ResultRecord,
    producers: &BTreeSet<String>,
) -> Checked<String> {
    let absent = || recovery(&record.script);
    let c = plan.composition.as_ref().ok_or_else(absent)?;
    let pins = c.script_pins.get(&record.script).ok_or_else(absent)?;
    let script = c.scripts.get(&record.script).ok_or_else(absent)?;
    digest(json!([key, pins, script.entry, record, producers]))
}

// A fork inherits its parent's completed inputs and a join gathers each arm.
// A round inherits earlier results, never a sibling arm or another pass.
fn visible(from: &[Frame], to: &[Frame]) -> bool {
    let shared = from.iter().zip(to).take_while(|(a, b)| a == b).count();
    let (a, b) = (&from[shared..], &to[shared..]);
    a.iter().all(|f| matches!(f, Frame::Branch { .. }))
        && b.iter()
            .all(|f| matches!(f, Frame::Branch { .. } | Frame::Pass { .. }))
        && !matches!((a.first(),b.first()),(Some(Frame::Branch{site:x,..}),Some(Frame::Branch{site:y,..})) if x==y)
}

impl Execution {
    pub(super) fn run_script(
        &mut self,
        plan: &Plan,
        p: &Process,
        step: &Step,
        scope: &mut Scope,
        edge: Option<String>,
        trace: &mut Vec<String>,
    ) -> Checked<()> {
        let key = scope.occurrence(&self.run).key()?;
        if self.completed.contains_key(&key)
            || scope.script_refs.contains_key(&step.id)
            || edge.is_none()
        {
            return Err(recovery(&step.id));
        }
        let record = plan.script_result(step, &scope.values, Run::New)?;
        let producers = scope.causes(step);
        let digest = record_digest(plan, &key, &record, &producers)?;
        scope.assign(&record.output, &producers);
        scope.script_refs.insert(step.id.clone(), key.clone());
        self.complete(p, scope, edge, json!({}), None, trace)?;
        let done = self
            .completed
            .get_mut(&key)
            .ok_or_else(|| recovery(&step.id))?;
        done.script = Some(ScriptCompletion {
            record,
            producers,
            digest,
        });
        Ok(())
    }

    pub(super) fn strip_script_values(&mut self) {
        for scope in &mut self.scopes {
            if scope.script_refs.is_empty() {
                continue;
            }
            let ordinary = |name: &String| {
                !name
                    .split_once('.')
                    .is_some_and(|(id, _)| scope.script_refs.contains_key(id))
            };
            scope.values.retain(|name, _| ordinary(name));
            scope.origins.retain(|name, _| ordinary(name));
        }
    }

    pub(super) fn restore_scripts(&mut self, plan: &Plan) -> Checked<()> {
        // Every entered activity either completed or is still parked. A fork
        // has completed already while its parent waits for branch arrivals.
        let parked = self
            .scopes
            .iter()
            .filter(|s| !matches!(s.waiting, None | Some(Waiting::Branches(_))))
            .count();
        // A repeated read answers beside the route. A step that was left on an
        // event entered the route and has no result.
        let beside = |at: &Occurrence| matches!(at.scope.last(), Some(Frame::Recheck { .. }));
        let done = self
            .completed
            .values()
            .filter(|done| !beside(&done.occurrence))
            .count();
        let left = self
            .pending
            .iter()
            .filter(|(key, job)| !beside(&job.occurrence) && self.waits_for(key).is_err())
            .count();
        if done + parked + left != self.progress.route.len() {
            return Err(recovery(&self.root));
        }
        for (key, done) in &self.completed {
            let at = &done.occurrence;
            let process = at
                .scope
                .iter()
                .rev()
                .find_map(|frame| match frame {
                    Frame::Call { target, .. } => Some(target),
                    _ => None,
                })
                .unwrap_or(&self.root);
            let fail = || recovery(&at.step);
            let p = plan.processes.get(process).ok_or_else(fail)?;
            let step = p.steps.get(&at.step).ok_or_else(fail)?;
            let Some(Local::Script(name)) = &step.local else {
                if done.script.is_some() {
                    return Err(fail());
                }
                continue;
            };
            let saved = done.script.as_ref().ok_or_else(fail)?;
            if &saved.record.script != name
                || at.run != self.run
                || at.key()? != *key
                || done.source != p.definition.file
                || done.edge.as_ref() != step.outgoing.first()
                || done.receipt.is_some()
                || done.output != json!({})
                || saved.digest != record_digest(plan, key, &saved.record, &saved.producers)?
            {
                return Err(fail());
            }
        }
        for scope in &mut self.scopes {
            // Restore the entire private projection before checking input
            // digests. A script may use another script's output regardless
            // of their lexical order. No continuation runs until all agree.
            for (id, key) in &scope.script_refs {
                let fail = || recovery(id);
                let done = self.completed.get(key).ok_or_else(fail)?;
                if &done.occurrence.step != id || !visible(&done.occurrence.scope, &scope.path) {
                    return Err(fail());
                }
                let saved = done.script.as_ref().ok_or_else(fail)?;
                for (field, value) in saved.record.output.as_object().ok_or_else(fail)? {
                    let name = format!("{id}.{field}");
                    if scope.values.insert(name.clone(), value.clone()).is_some()
                        || scope
                            .origins
                            .insert(name, saved.producers.clone())
                            .is_some()
                    {
                        return Err(fail());
                    }
                }
            }
            for (id, key) in &scope.script_refs {
                let step = plan
                    .processes
                    .get(&scope.process)
                    .and_then(|p| p.steps.get(id))
                    .ok_or_else(|| recovery(id))?;
                let prior = self.completed[key]
                    .script
                    .as_ref()
                    .map(|saved| &saved.record);
                plan.script_result(step, &scope.values, Run::Recover(prior))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_current_or_enclosing_calculation_can_be_restored() {
        let path = |pass| {
            [Frame::Pass {
                site: "retry".into(),
                pass,
            }]
        };
        assert!(visible(&[], &path(2)));
        assert!(visible(&path(2), &path(2)));
        assert!(!visible(&path(1), &path(2)));
        assert!(!visible(&path(1), &[]));
    }
}

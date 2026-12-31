// SPDX-License-Identifier: Apache-2.0
//! The merge owns the visit number. Following the return and changing
//! scope are a single transition, including at the end of a quantum.
use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Round {
    control: BTreeSet<String>,
    refusal: Option<String>,
}

impl Scope {
    fn forget(&mut self, rule: &crate::Rounds) {
        self.values.retain(|name, _| !rule.owns(name));
        self.origins.retain(|name, _| !rule.owns(name));
        self.paths.retain(|name, _| !rule.owns(name));
        self.script_refs.retain(|id, _| !rule.members.contains(id));
        self.script_rounds
            .retain(|id, _| !rule.members.contains(id));
        self.private.retain(|id, _| !rule.members.contains(id));
    }

    /// Ordinary exits close the visit but retain its values and exact proofs.
    pub(super) fn go(&mut self, p: &Process, destination: &str) -> Checked<()> {
        while let Some(Frame::Pass { site, pass }) = self.path.last() {
            let rule = p.rounds.get(site).ok_or_else(|| invalid(site))?;
            if rule.members.contains(destination) {
                break;
            }
            self.rounds.remove(site).ok_or_else(|| invalid(site))?;
            if self.script_refs.keys().any(|id| rule.members.contains(id)) {
                self.script_rounds.insert(site.clone(), *pass);
            }
            self.path.pop();
        }
        self.at = destination.to_owned();
        Ok(())
    }

    pub(super) fn follow(
        &mut self,
        p: &Process,
        edge: &str,
        progress: &mut Progress,
        trace: &mut Vec<String>,
    ) -> Checked<()> {
        let mut route = p.routes.get(edge).ok_or_else(|| invalid(edge))?;
        loop {
            let site = &route.target;
            self.go(p, site)?;
            let Some(rule) = p.rounds.get(site) else {
                return Ok(());
            };
            let fail = || invalid(site);
            if !rule.back.contains(&route.id) {
                self.path.push(Frame::Pass {
                    site: site.clone(),
                    pass: 1,
                });
                self.rounds.insert(
                    site.clone(),
                    Round {
                        control: self.control.clone(),
                        refusal: None,
                    },
                );
                return Ok(());
            }
            let Some(Frame::Pass {
                site: current,
                pass,
            }) = self.path.last_mut()
            else {
                return Err(fail());
            };
            if current != site || !(1..=rule.maximum_rounds).contains(pass) {
                return Err(fail());
            }
            let exhausted = *pass == rule.maximum_rounds;
            if !exhausted {
                *pass += 1;
            }
            self.forget(rule);
            let round = self.rounds.get_mut(site).ok_or_else(fail)?;
            self.control.clone_from(&round.control);
            if let Some(reason) = round.refusal.take() {
                self.values
                    .insert(format!("{site}.previousReason"), Value::String(reason));
            }
            if !exhausted {
                return Ok(());
            }
            // The final return follows the drawn exit directly. That arrow
            // can itself return to the merge of an enclosing round.
            progress.cover(p, &p.steps[site], Some(&rule.exhausted), &self.values);
            trace.push(format!(
                "{site} reached its limit of {} rounds. Follow {}.",
                rule.maximum_rounds, rule.exhausted
            ));
            route = &p.routes[&rule.exhausted];
        }
    }

    pub(super) fn refused(&mut self, output: &Value) {
        let Some(reason @ ("refused" | "conflict")) = output["status"].as_str() else {
            return;
        };
        for round in self.rounds.values_mut() {
            round.refusal = Some(reason.into());
        }
    }
}

impl Plan {
    /// Only a checked merge contributes a round. A repeat also has a pass
    /// frame, but it belongs to its call and has a separate limit.
    pub fn round_label<'a>(
        &self,
        root: &str,
        procedure: &str,
        mut local: &'a str,
        frames: &'a [Frame],
    ) -> Option<String> {
        use crate::Control;
        let mut process = self.processes.get(root)?;
        let mut labels = Vec::new();
        let mut pending = Vec::new();
        for frame in frames {
            match frame {
                Frame::Pass { site, pass } => {
                    if let Some(rule) = process.rounds.get(site) {
                        if !(1..=rule.maximum_rounds).contains(pass) {
                            return None;
                        }
                        pending.push(rule);
                        labels.push(format!("round {pass} of {}", rule.maximum_rounds));
                    } else if !matches!(
                        process.steps.get(site)?.control,
                        Some(Control::Repeat { .. })
                    ) {
                        return None;
                    }
                }
                Frame::Call {
                    site,
                    target,
                    digest,
                } => {
                    let call = process.steps.get(site)?;
                    if &call.reference != target
                        || self.composition.as_ref()?.definitions.get(target)? != digest
                        || pending.iter().any(|rule| !rule.members.contains(site))
                    {
                        return None;
                    }
                    process = self.processes.get(target)?;
                    pending.clear();
                }
                Frame::Recheck { site } if process.rechecks.get(site)?.step() == local => {
                    local = site;
                }
                Frame::Branch { .. } | Frame::Item { .. } => {}
                _ => return None,
            }
        }
        if labels.is_empty()
            || process.id != procedure
            || pending.iter().any(|rule| !rule.members.contains(local))
        {
            return None;
        }
        Some(labels.join(" / "))
    }
}

impl Process {
    /// A direct step in one round can be written as review[2]. Preserve
    /// the complete occurrence path for nested rounds, arms and calls.
    pub(crate) fn expand_round(&self, path: &mut String) {
        let Some((id, pass)) = path.strip_suffix(']').and_then(|s| s.split_once('[')) else {
            return;
        };
        if pass.is_empty() || !pass.bytes().all(|c| c.is_ascii_digit()) {
            return;
        }
        let mut sites = self
            .rounds
            .iter()
            .filter(|(_, rule)| rule.members.contains(id));
        if let (Some((site, _)), None) = (sites.next(), sites.next()) {
            *path = format!("{site}[{pass}]/{id}");
        }
    }
}

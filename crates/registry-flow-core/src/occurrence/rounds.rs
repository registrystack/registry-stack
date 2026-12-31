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
        self.private.retain(|id, _| !rule.members.contains(id));
    }

    /// Leaving through a result or a boundary event closes each enclosing
    /// round that does not contain the destination.
    pub(super) fn go(&mut self, p: &Process, destination: &str) -> Checked<()> {
        while let Some(Frame::Pass { site, .. }) = self.path.last() {
            let rule = p.rounds.get(site).ok_or_else(|| invalid(site))?;
            if rule.members.contains(destination) {
                break;
            }
            self.control = self
                .rounds
                .remove(site)
                .ok_or_else(|| invalid(site))?
                .control;
            self.path.pop();
            self.forget(rule);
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
            if *pass < rule.maximum_rounds {
                *pass += 1;
                self.forget(rule);
                let round = self.rounds.get_mut(site).ok_or_else(fail)?;
                self.control.clone_from(&round.control);
                if let Some(reason) = round.refusal.take() {
                    self.values
                        .insert(format!("{site}.previousReason"), Value::String(reason));
                }
                return Ok(());
            }
            // The final return follows the drawn exit directly. That arrow
            // can itself return to the merge of an enclosing round.
            progress.cover(p, &p.steps[site], Some(&rule.exhausted), &self.values);
            trace.push(format!(
                "{site} reached its limit of {pass} rounds. Follow {}.",
                rule.exhausted
            ));
            route = &p.routes[&rule.exhausted];
        }
    }

    pub(super) fn refused(&mut self, output: &Value) {
        let Some(reason @ ("refused" | "conflict")) = output["status"].as_str() else {
            return;
        };
        for frame in self.path.iter().rev() {
            if let Frame::Pass { site, .. } = frame {
                if let Some(round) = self.rounds.get_mut(site) {
                    round.refusal = Some(reason.into());
                }
                break;
            }
        }
    }
}

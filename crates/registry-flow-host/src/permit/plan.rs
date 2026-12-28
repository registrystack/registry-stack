// SPDX-License-Identifier: Apache-2.0
//! Check the register and decision history on each structural path. The host
//! selects office receipts by the checked mappings before reviewing facts.
//! A merge followed by a second test of the same field can still be refused
//! if its values rule out the ambiguous path. Keep mutually exclusive work
//! on separate routes until its last use.

use super::call::{ASK, ISSUE, READ, REVIEW};
use super::limits::{FIRE, PLACES};
use crate::installation::Policy;
use registry_flow::{Error, Result};
use registry_flow_core::{Activity, Kind, Plan, Process, Settings};
use std::collections::BTreeSet;

// Each count is absent, unique or ambiguous. At a merge, process each distinct
// set of counts once (at most 3^3 states per step), without combining branches.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Proofs {
    reads: u8,
    reviews: u8,
    issues: u8,
}

// Match the exact receipt set Dispatch supplies to reviewed_facts. A later
// question can control routing without contributing any facts. Mixing facts
// from two rounds of one office would need two receipts for the same policy.
fn unique_answers(process: &Process, id: &str) -> bool {
    let Some(sources) = process.receipt_sources(id) else {
        return false;
    };
    let mut required = BTreeSet::from([PLACES, FIRE]);
    for step in sources.values().filter(|step| step.reference == ASK) {
        if !step
            .settings
            .get("policy")
            .is_some_and(|p| required.remove(p.as_str()))
        {
            return false;
        }
    }
    required.is_empty()
}

pub(crate) fn check_plan(checked: &Plan, policy: &Policy) -> Result<()> {
    if checked.contracts.get("offices").is_none_or(|office| {
        office.operations.get("review").is_none_or(|ops| {
            !ops.iter().any(|op| {
                op.settings.get("policy").map(String::as_str) == Some(policy.id.as_str())
                    && op.settings.get("version").map_or("1", String::as_str)
                        == policy.version.as_str()
            })
        })
    }) {
        return Err(Error::Incompatible);
    }
    // PermitOwner::install_with_peer_policy pairs version 2 exclusively
    // with the attendance profile. Version 1 omits the version on the wire.
    let attendance = policy.version.as_str() == "2";
    let mut review = Settings::from([("policy".into(), policy.id.to_string())]);
    if attendance {
        review.insert("version".into(), policy.version.to_string());
    }
    for process in checked.processes.values() {
        let mut pending = vec![(&process.start, Proofs::default())];
        let mut seen = BTreeSet::new();
        while let Some((id, mut proofs)) = pending.pop() {
            if !seen.insert((id, proofs)) {
                continue;
            }
            let step = &process.steps[id];
            if matches!(step.kind, Kind::Service | Kind::User) {
                let op = step.reference.as_str();
                // PermitOwner::publication rebuilds the decision on every
                // handoff. Only a refusal consumes it without an issuance.
                let activity = checked.operation(step).ok_or(Error::Incompatible)?.activity;
                let template = step.settings.get("template").map(String::as_str);
                let required_issues = match (activity, template) {
                    (Activity::SendMessage, Some("refused")) => Some(0),
                    (
                        Activity::RenderDocument
                        | Activity::StoreDocument
                        | Activity::GrantDocumentAccess
                        | Activity::SendMessage,
                        _,
                    ) => Some(1),
                    _ => None,
                };
                let needs_decision = op == ISSUE || required_issues.is_some();
                let needs_facts = op == REVIEW || needs_decision;
                if required_issues.is_some_and(|issues| !attendance || proofs.issues != issues)
                    || (op == ASK || needs_facts) && proofs.reads != 1
                    || needs_decision && proofs.reviews != 1
                    || op == REVIEW && step.settings != review
                    || attendance && needs_facts && !unique_answers(process, id)
                {
                    return Err(Error::Incompatible);
                }
                match op {
                    READ => proofs.reads = (proofs.reads + 1).min(2),
                    REVIEW => proofs.reviews = (proofs.reviews + 1).min(2),
                    ISSUE => proofs.issues = (proofs.issues + 1).min(2),
                    ASK if attendance
                        && !matches!(
                            step.settings.get("policy").map(String::as_str),
                            Some(PLACES | FIRE)
                        ) =>
                    {
                        return Err(Error::Incompatible)
                    }
                    _ => {}
                }
            }
            for edge in &step.outgoing {
                pending.push((&process.routes[edge].target, proofs));
            }
            // Owner-confirmed expiry leaves the human effect in protected.steps.
            if let Some(timer) = process.timers.get(id) {
                pending.push((&timer.id, proofs));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "plan_tests.rs"]
pub(super) mod tests;

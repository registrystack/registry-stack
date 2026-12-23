// SPDX-License-Identifier: Apache-2.0
//! A decision can ask for a newer version of the record. The procedure then
//! returns to the reading that the decision uses, and every activity between
//! that reading and the decision runs again on the new version.
use super::{
    super::{question::Ask, record_read::RevisionEvidence},
    cautions::upstream,
    located::named,
    Choices, Offers, Placement, SourceChoice,
};
use crate::authoring::procedure::packs::Office;
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Where the correction of one decision returns to.
#[derive(Clone)]
pub(super) struct Correction {
    /// The record reading that the decision uses.
    pub read: String,
    pub evidence: RevisionEvidence,
    /// The activities that run again before the decision does.
    pub repeats: Vec<String>,
}

impl Correction {
    pub(super) fn describe(&self) -> Value {
        let mut found = self.evidence.describe();
        found["read"] = json!(self.read);
        if !self.repeats.is_empty() {
            found["repeats"] = json!(self.repeats);
        }
        found
    }

    fn runs(&self, id: &str) -> bool {
        self.read == id || self.repeats.iter().any(|step| step == id)
    }
}

/// The activities after a reading, on any route to this activity.
pub(super) fn between(read: &str, id: &str, choices: &Choices) -> Vec<String> {
    let before = upstream(id, choices);
    let placed = choices.placements.iter().map(|p| p.id.as_str());
    placed
        .filter(|step| before.contains(step) && upstream(step, choices).contains(read))
        .map(str::to_owned)
        .collect()
}

/// The review policy and the reading that this activity asks its office about.
pub(super) fn asked<'a>(
    placement: &Placement,
    offers: &'a Offers,
    sources: &'a BTreeMap<String, Vec<SourceChoice>>,
) -> Option<(&'a str, &'a str)> {
    let offer = offers.get(&placement.offer)?;
    // Each question of an owner is a piece of work of its own.
    let ask = offer.ask().filter(|ask| ask.own.is_none())?;
    let subject = offer.inputs[ask.subject_slot()?];
    let policy = ask.offices.get(placement.office.as_ref()?)?.policy()[0];
    let mut chosen = sources.get(&placement.id)?.iter();
    let source = chosen.find(|source| source.fact(offer.alias) == subject)?;
    Some((policy, source.from.as_str()))
}

/// Casework keeps one request for each version and policy. A second question to
/// the same office would return the earlier answer, and nobody would look again.
pub(super) fn asked_before(
    id: &str,
    (ask, office): (&Ask, &LocalId),
    inputs: &BTreeMap<&str, &str>,
    choices: &Choices,
    offers: &Offers,
    sources: &BTreeMap<String, Vec<SourceChoice>>,
    offices: &BTreeMap<LocalId, Office>,
) -> Option<(String, String)> {
    let mut waits = choices.placements.iter();
    if ask.own.is_some() || !waits.any(|p| p.correction_wait_seconds.is_some()) {
        return None;
    }
    let policy = ask.offices.get(office)?.policy()[0];
    let read = inputs.get(ask.subject_slot()?.as_str())?;
    let before = upstream(id, choices);
    let earlier = choices.placements.iter().find(|p| {
        before.contains(p.id.as_str()) && asked(p, offers, sources) == Some((policy, *read))
    })?;
    let who = named(id, choices, offers);
    let first = named(&earlier.id, choices, offers);
    let office = super::located::office(office, offices);
    Some((
        format!("{who} would ask the office {office} about the same version as {first}, under the same policy. The office would not see a new request, and the earlier answer would come back."),
        format!("Choose another office for {id}, or a reading of a newer version."),
    ))
}

/// Why this correction could not run its activities again, and the repair.
/// Casework keeps one request for each version of a subject. A question about
/// anything else would get the answer of the earlier visit.
pub(super) fn refusal(
    decision: &str,
    (read, steps): (&str, &[String]),
    choices: &Choices,
    offers: &Offers,
    sources: &BTreeMap<String, Vec<SourceChoice>>,
    others: &BTreeMap<String, Correction>,
) -> Option<(String, String)> {
    let who = named(decision, choices, offers);
    let placed = |id: &str| choices.placements.iter().find(|p| p.id == id);
    let waits = |p: &Placement| p.correction_wait_seconds.is_some();
    let nested = others.iter().find(|(other, correction)| {
        *other != decision
            && placed(other).is_some_and(waits)
            && (correction.runs(read) || steps.contains(other) || steps.contains(&correction.read))
    });
    if let Some((other, _)) = nested {
        let first = named(other, choices, offers);
        return Some((
            format!("The corrections of {first} and {who} would run the same activities again."),
            format!("Read the record again after {other} and let {decision} decide on that reading, or keep one of the two corrections."),
        ));
    }
    steps.iter().find_map(|step| {
        let offer = offers.get(placed(step)?.selected())?;
        let name = named(step, choices, offers);
        if offer.disposition().is_some() || offer.service_function().is_some() {
            return Some((
                format!("A correction of {who} would run {name} again, and only reads, report checks and questions may run again."),
                format!("Place {step} after {decision}, or remove the correction wait."),
            ));
        }
        let ask = offer.ask()?;
        let subject = ask.subject_slot().map(|slot| offer.inputs[slot]);
        let mut chosen = sources.get(step).into_iter().flatten();
        let source = chosen.find(|source| Some(source.fact(offer.alias)) == subject);
        let about = match (subject, source) {
            (Some(_), Some(source)) if source.from == read => return None,
            // The missing source is reported as an open point of the draft.
            (Some(_), None) => return None,
            (_, Some(source)) => format!("the reading of {}", source.from),
            (None, None) => "other information".to_owned(),
        };
        Some((
            format!("A correction of {who} brings a newer version of the reading {read}, but {name} asks about {about}. The office would get the same question again."),
            format!("Choose {read} as the source of {step}, or place {step} after {decision}."),
        ))
    })
}

// SPDX-License-Identifier: Apache-2.0
//! A decision can ask for a newer version of the record. The procedure then
//! returns to the reading that the decision uses, and every activity between
//! that reading and the decision runs again on the new version.
use super::{
    super::{record_read::RevisionEvidence, InstalledOffer},
    cautions::upstream,
    located::named,
    Choices, Offers, Placement, SourceChoice,
};
use crate::authoring::procedure::packs::Office;
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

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

/// What an activity asks its office about, as far as the review service can
/// tell two requests apart.
#[derive(PartialEq)]
pub(super) struct Asked<'a> {
    connection: &'a str,
    policy: &'a str,
    subject: [&'a str; 4],
    /// The start or the reading that supplies the record and its version.
    pub read: &'a str,
}

impl Asked<'_> {
    /// Whether both ask the same office about the same kind of record.
    pub(super) fn alike(&self, other: &Self) -> bool {
        (self.connection, self.policy, self.subject)
            == (other.connection, other.policy, other.subject)
    }
}

/// The question of this activity. Each question of an owner is a piece of work
/// of its own, so it has none here.
fn question<'a>(offer: &InstalledOffer<'a>, office: &LocalId, read: &'a str) -> Option<Asked<'a>> {
    let ask = offer.ask().filter(|ask| ask.own.is_none())?;
    Some(Asked {
        connection: offer.service.operations[&offer.work.operation]
            .connection
            .as_str(),
        policy: ask.offices.get(office)?.policy()[0],
        subject: ask.subject_identity(),
        read,
    })
}

pub(super) fn asked<'a>(
    placement: &Placement,
    offers: &Offers<'a>,
    sources: &'a BTreeMap<String, Vec<SourceChoice>>,
) -> Option<Asked<'a>> {
    let offer = offers.get(&placement.offer)?;
    let read = subject_from(placement, offers, sources)?;
    question(offer, placement.office.as_ref()?, read)
}

/// The start or the reading that names the record this request is about.
pub(super) fn subject_from<'a>(
    placement: &Placement,
    offers: &Offers,
    sources: &'a BTreeMap<String, Vec<SourceChoice>>,
) -> Option<&'a str> {
    let offer = offers.get(&placement.offer)?;
    let subject = offer.inputs[offer.ask()?.subject_slot()?];
    let mut chosen = sources.get(&placement.id)?.iter();
    let source = chosen.find(|source| source.fact(offer.alias) == subject)?;
    Some(source.from.as_str())
}

/// Whether every route to this activity passes the earlier one.
pub(super) fn always_before(earlier: &str, id: &str, choices: &Choices) -> bool {
    let mut seen = BTreeSet::new();
    let mut open = vec![id];
    while let Some(to) = open.pop() {
        let placed = choices.placements.iter().filter(|p| p.id == to);
        let joined = choices.joins.iter().filter(|join| join.to == to);
        for from in placed.map(|p| &p.from).chain(joined.map(|join| &join.from)) {
            if from == "start" {
                return false;
            }
            if from != earlier && seen.insert(from.as_str()) {
                open.push(from);
            }
        }
    }
    true
}

/// An activity that asks its office what an earlier one asked already.
pub(super) struct Repeated {
    pub placement: usize,
    pub message: String,
    pub action: String,
}

/// Casework keeps one request for each version and policy. A second question to
/// the same office would return the earlier request, and nobody would look
/// again. The draft can still be opened and changed, and no case can be tried.
/// Without a correction, this is only a question that no case could send. One
/// that some cases could not send is pointed out instead.
pub(super) fn asked_before(
    id: &str,
    (installed, office): (&InstalledOffer<'_>, &LocalId),
    inputs: &BTreeMap<&str, &str>,
    choices: &Choices,
    offers: &Offers,
    sources: &BTreeMap<String, Vec<SourceChoice>>,
    offices: &BTreeMap<LocalId, Office>,
) -> Option<Repeated> {
    let read = inputs.get(installed.ask()?.subject_slot()?.as_str())?;
    let requested = question(installed, office, read)?;
    let mut waits = choices.placements.iter();
    let corrects = waits.any(|p| p.correction_wait_seconds.is_some());
    let before = upstream(id, choices);
    let earlier = choices.placements.iter().find(|p| {
        before.contains(p.id.as_str())
            && (corrects || always_before(&p.id, id, choices))
            && asked(p, offers, sources).is_some_and(|earlier| earlier == requested)
    })?;
    let who = named(id, choices, offers);
    let first = named(&earlier.id, choices, offers);
    let office = super::located::office(office, offices);
    Some(Repeated {
        placement: choices.placements.iter().position(|p| p.id == id)?,
        message: format!("{who} would ask the office {office} about the same version as {first}, under the same policy. Casework would return that request, also when it was withdrawn, and nobody would be asked."),
        action: format!("Choose another office for {id}, or a reading of a newer version. You can also write your own question for an office that takes one. It brings an answer and no approval, so no register change can follow it. To wait longer, raise waitSeconds (the time limit) of {} instead.", earlier.id),
    })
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

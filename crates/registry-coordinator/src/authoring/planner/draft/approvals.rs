// SPDX-License-Identifier: Apache-2.0
//! The service can say that an order needs a decision. The order then belongs
//! only where that decision was made about the same information, on every way.
//! Anywhere else is a problem of the draft. It opens and can be repaired, also
//! after the service started to say so for a version that was saved before.
use super::{
    cautions::upstream,
    located::{named, worded},
    Choices, InstalledOffer, Offers, SourceChoice,
};
use std::collections::{BTreeMap, BTreeSet};

/// An order that a way reaches without the decision that it needs.
pub(super) struct Undecided {
    pub placement: usize,
    pub message: String,
    pub action: String,
}

/// The decisions before one place in the procedure.
pub(super) struct Decisions<'p> {
    pub choices: &'p Choices,
    pub sources: &'p BTreeMap<String, Vec<SourceChoice>>,
    /// The activities on every way to this place, with the result they had.
    pub passed: &'p BTreeMap<&'p str, &'p str>,
    /// Every activity on any way to this place.
    pub before: &'p BTreeSet<&'p str>,
}

impl<'p> Decisions<'p> {
    /// Where this decision took the information that the order needs too.
    fn source(&self, id: &str, installed: &InstalledOffer) -> Option<&'p str> {
        let role = installed.needed_decision()?.role;
        let mut chosen = self.sources.get(id)?.iter();
        let own = installed.alias.as_str();
        chosen
            .find(|source| source.fact(own) == (own, role))
            .map(|source| source.from.as_str())
    }

    /// The approvals on every way about one of these sources. Each comes with the
    /// last step that asks for the same decision after it, if there is one.
    fn approvals(
        &self,
        installed: &InstalledOffer,
        uses: &dyn Fn(&str) -> bool,
    ) -> Vec<(&'p str, Option<&'p str>)> {
        let Some(needed) = installed.needed_decision() else {
            return Vec::new();
        };
        let offer = format!("{}.{}", installed.alias, needed.decision);
        let placed = self.choices.placements.iter();
        let asked = placed.filter(|p| p.offer == offer).map(|p| p.id.as_str());
        let asked = asked.collect::<Vec<_>>();
        let again = |first: &str| {
            let mut asked = asked.iter().copied().rev();
            asked.find(|later| {
                self.before.contains(later) && upstream(later, self.choices).contains(first)
            })
        };
        let approved = asked.iter().copied().filter(|id| {
            self.passed.get(id) == Some(&needed.on_decision)
                && self.source(id, installed).is_some_and(uses)
        });
        approved.map(|id| (id, again(id))).collect()
    }

    /// The step that made the needed decision, if it counts for an order that
    /// can take its information from one of these sources. Only the last answer
    /// of the decision counts, whatever it was. It can be about a newer reading,
    /// and the drawing does not tell whether two places name one record.
    pub fn approval(
        &self,
        installed: &InstalledOffer,
        uses: &dyn Fn(&str) -> bool,
    ) -> Option<&'p str> {
        let mut approvals = self.approvals(installed, uses).into_iter();
        approvals.find_map(|(id, again)| again.is_none().then_some(id))
    }

    /// Say what the order at this place lacks. `source` is where it takes the
    /// information that the decision has to be about.
    pub fn undecided(
        &self,
        placement: usize,
        installed: &InstalledOffer,
        source: Option<&str>,
        offers: &Offers,
    ) -> Option<Undecided> {
        let needed = installed.needed_decision()?;
        let id = self.choices.placements[placement].id.as_str();
        let who = named(id, self.choices, offers);
        let place = |id: &str| match id {
            "start" => "the start".to_owned(),
            id => named(id, self.choices, offers),
        };
        let uses = |other: &str| source.is_none_or(|source| source == other);
        let overtaken = self.approvals(installed, &uses).into_iter();
        let overtaken = overtaken.rev().find_map(|(id, again)| Some((id, again?)));
        let elsewhere = self.approval(installed, &|_| true);
        let (message, action) = match (overtaken, elsewhere, source) {
            (Some((first, later)), _, _) => {
                let decided = self.source(later, installed);
                let follow = match decided.filter(|decided| Some(*decided) != source) {
                    Some(decided) => format!(" and choose {} as its source", place(decided)),
                    None => String::new(),
                };
                (
                    format!(
                        "{who} would use the result of {}, but {} asks for the same decision after it, and only the last answer counts.",
                        named(first, self.choices, offers),
                        named(later, self.choices, offers),
                    ),
                    format!(
                        "Place {id} on the result {} of {later}{follow}, or place it before {later}.",
                        worded(needed.on_decision, offers.get(&format!("{}.{}", installed.alias, needed.decision))),
                    ),
                )
            }
            (None, Some(visit), Some(source)) => {
                let decided = self.source(visit, installed).unwrap_or("start");
                (
                    format!(
                        "{} decided on the information from {}, but {who} would use the one from {}.",
                        named(visit, self.choices, offers),
                        place(decided),
                        place(source),
                    ),
                    format!("Choose {} as the source of {id}, or ask for a decision on the information that it uses.", place(decided)),
                )
            }
            _ => {
                let offer = format!("{}.{}", installed.alias, needed.decision);
                let decision = offers.get(&offer);
                let label = decision.map_or(offer.as_str(), |o| o.work.label.as_str());
                (
                    format!(
                        "{who} needs the result {} of the activity {offer} ({label}) on every way to it, and no other request for that decision after it.",
                        worded(needed.on_decision, decision),
                    ),
                    format!("Place {id} on the route for that result. If several ways lead to it, ask for the decision once, before they divide or after they meet."),
                )
            }
        };
        Some(Undecided {
            placement,
            message,
            action,
        })
    }
}

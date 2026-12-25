// SPDX-License-Identifier: Apache-2.0
//! A decision can show what another office answered to a question of the owner.
//! The service names the office and the part of its answer. The answer informs
//! the person who decides. No route and no field of a register depends on it,
//! so the decision stays usable where nobody asks that office.
use super::{
    super::{lines, question::supplied},
    cautions::upstream,
    corrections::always_before,
    Choices, Fact, Offers,
};
use crate::authoring::FieldName;
use registry_platform_yaml::LocalId;

/// One answer that the service lists for a decision.
pub(super) struct Shown<'a> {
    pub name: &'a FieldName,
    pub office: &'a LocalId,
    pub pack: String,
    pub role: LocalId,
    pub field: &'static str,
    /// The questions to this office that every way to the decision passes.
    pub from: Vec<&'a str>,
    /// The questions to this office that only some ways to the decision pass.
    pub left_out: Vec<&'a str>,
}

impl Shown<'_> {
    pub fn fact(&self) -> Fact<'_> {
        (self.pack.as_str(), &self.role)
    }

    /// What the office that decides reads where no question lies on every way.
    /// A name without a value would look like nothing at all.
    pub fn absent(&self) -> Option<&'static str> {
        match (self.from.is_empty(), self.left_out.is_empty()) {
            (false, _) => None,
            (true, true) => Some(lines::NOT_ASKED),
            (true, false) => Some(lines::NOT_ALWAYS_ASKED),
        }
    }
}

/// The answers that the service lists for this activity.
pub(super) fn shown<'a>(id: &str, choices: &'a Choices, offers: &Offers<'a>) -> Vec<Shown<'a>> {
    let placed = choices.placements.iter().find(|p| p.id == id);
    let Some(ask) = placed.and_then(|p| offers.get(&p.offer)?.ask()) else {
        return Vec::new();
    };
    let listed = ask.results_of().map(|(name, result)| {
        let (pack, role, field) = supplied(result);
        let before = upstream(id, choices);
        let asked = choices.placements.iter().filter(|p| {
            p.ask.is_some()
                && p.office.as_ref() == Some(&result.office)
                && before.contains(p.id.as_str())
        });
        let asked = asked.map(|p| p.id.as_str());
        let (from, left_out) = asked.partition(|earlier| always_before(earlier, id, choices));
        Shown {
            name,
            office: &result.office,
            pack,
            role,
            field,
            from,
            left_out,
        }
    });
    listed.collect()
}

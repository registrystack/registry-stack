// SPDX-License-Identifier: Apache-2.0
//! Routes that the planner allows although they are easy to choose by mistake.
//! Each finding is a warning. The author may have a good reason.
use super::{
    super::question::{Purpose, CLOSED_EXIT},
    corrections::{asked, between},
    joins::ReadTarget,
    located::{self, named, result_of},
    Choices, Offers, Placement, SourceChoice, CORRECTION_OVERDUE_EXIT, PENDING_EXIT,
};
use crate::authoring::{activities::CLOSED_STATUSES, procedure::packs::Office};
use registry_platform_yaml::{Diagnostic, LocalId, Source};
use std::collections::{BTreeMap, BTreeSet};

/// One result that leads to an ending, and where the author wrote it.
struct Arrival<'a> {
    path: String,
    from: &'a str,
    exit: &'a str,
}

impl Arrival<'_> {
    /// What did not come in time, if this result is the end of a wait.
    fn awaited(&self, choices: &Choices) -> Option<&'static str> {
        // An ordinary read can have a result with the name of the other exit.
        let corrects = |p: &Placement| p.id == self.from && p.correction_wait_seconds.is_some();
        match self.exit {
            PENDING_EXIT => Some("an answer"),
            CORRECTION_OVERDUE_EXIT if choices.placements.iter().any(corrects) => {
                Some("a correction")
            }
            _ => None,
        }
    }

    /// Nobody gave an answer: the limit passed, or the request was closed.
    fn unanswered(&self, choices: &Choices) -> bool {
        self.awaited(choices).is_some()
            || self.exit == CLOSED_EXIT
            || CLOSED_STATUSES.contains(&self.exit)
    }
}

fn warning(code: &str, path: &str, message: String, action: &str) -> Diagnostic {
    let mut warning = Diagnostic::warning(code, path, message, action);
    warning.source = Some(Source {
        file: "choices.json".into(),
        line: None,
        column: None,
    });
    warning
}

/// A wait that ran out must not look like an answer, and somebody has to look
/// into it. The words of an ending are the author's own and are not judged.
pub(super) fn check(choices: &Choices, offers: &Offers) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (index, ending) in choices.endings.iter().enumerate() {
        let id = &ending.id;
        let first = Arrival {
            path: format!("/endings/{index}"),
            from: &ending.from,
            exit: &ending.exit,
        };
        let joined = choices
            .joins
            .iter()
            .enumerate()
            .filter(|(_, join)| join.to == *id)
            .map(|(index, join)| Arrival {
                path: format!("/joins/{index}"),
                from: &join.from,
                exit: &join.exit,
            });
        let arrivals = std::iter::once(first).chain(joined).collect::<Vec<_>>();
        let answers = arrivals
            .iter()
            .filter(|arrival| !arrival.unanswered(choices))
            .map(|arrival| {
                format!(
                    "the {}",
                    result_of(arrival.exit, arrival.from, choices, offers)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        for silent in &arrivals {
            let Some(awaited) = silent.awaited(choices) else {
                continue;
            };
            let activity = named(silent.from, choices, offers);
            if !answers.is_empty() {
                found.push(warning(
                    "procedure.no-answer.shared-ending",
                    &silent.path,
                    format!("Without {awaited} in time from {activity}, the procedure ends at {id}. These results end there too: {answers}."),
                    "Give this result an ending of its own, so that nobody takes silence for an answer.",
                ));
            }
            if ending.follow_up.is_none() {
                found.push(warning(
                    "procedure.no-answer.no-office",
                    &silent.path,
                    format!("Without {awaited} in time from {activity}, the procedure ends at {id}, which names no office."),
                    "Add followUp (the office that looks into it) to this ending.",
                ));
            }
        }
    }
    found
}

/// Every activity on any route that leads to this one.
pub(super) fn upstream<'a>(id: &str, choices: &'a Choices) -> BTreeSet<&'a str> {
    let mut found = BTreeSet::new();
    let mut open = vec![id];
    while let Some(to) = open.pop() {
        let placed = choices.placements.iter().filter(|p| p.id == to);
        let joined = choices.joins.iter().filter(|join| join.to == to);
        for from in placed.map(|p| &p.from).chain(joined.map(|join| &join.from)) {
            if from != "start" && found.insert(from.as_str()) {
                open.push(from);
            }
        }
    }
    found
}

/// Casework keeps one request for each version and policy. The later of two
/// readings can still hold the version that the office was asked about.
fn asked_again(
    index: usize,
    choices: &Choices,
    offers: &Offers,
    sources: &BTreeMap<String, Vec<SourceChoice>>,
    reads: &BTreeMap<&str, ReadTarget<'_>>,
    offices: &BTreeMap<LocalId, Office>,
) -> Option<Diagnostic> {
    let placement = &choices.placements[index];
    let (policy, read) = asked(placement, offers, sources)?;
    let target = reads.get(read)?;
    let mut waits = choices.placements.iter();
    if !waits.any(|p| p.correction_wait_seconds.is_some()) {
        return None;
    }
    let before = upstream(&placement.id, choices);
    let first = choices.placements.iter().find(|p| {
        before.contains(p.id.as_str())
            && asked(p, offers, sources).is_some_and(|(other, earlier)| {
                other == policy && earlier != read && reads.get(earlier) == Some(target)
            })
    })?;
    let office = located::office(placement.office.as_ref()?, offices);
    Some(warning(
        "procedure.decision.same-office-again",
        &format!("/placements/{index}/office"),
        format!(
            "{} asks the office {office} again under the same policy as {}. Without a newer version of the record by then, the request is refused and the case stops.",
            named(&placement.id, choices, offers),
            named(&first.id, choices, offers),
        ),
        "Choose another office for the later request, or keep this one if a newer version always comes first.",
    ))
}

/// The planner cannot tell whether two places name one record. A real case
/// compares the readings before it asks, and stops when they are the same.
pub(super) fn same_record(
    choices: &Choices,
    offers: &Offers,
    guards: &BTreeMap<String, Vec<(String, String)>>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (index, placement) in choices.placements.iter().enumerate() {
        for (later, earlier) in guards.get(&placement.id).into_iter().flatten() {
            found.push(warning(
                "procedure.decision.same-record",
                &format!("/placements/{index}"),
                format!(
                    "{} and {} take the record from different places. If both readings hold the same record, the case stops here, before {} asks the office.",
                    named(earlier, choices, offers),
                    named(later, choices, offers),
                    named(&placement.id, choices, offers),
                ),
                &format!("Complete the work on the record of {earlier} before {later} reads the other one, or keep this order if they are always different records."),
            ));
        }
    }
    found
}

/// A record can change between two readings. A decision should use the latest
/// one, and the checks before it should have looked at the same one.
pub(super) fn readings(
    choices: &Choices,
    offers: &Offers,
    sources: &BTreeMap<String, Vec<SourceChoice>>,
    decisions: &BTreeMap<&str, (&str, ReadTarget<'_>, &str)>,
    reads: &BTreeMap<&str, ReadTarget<'_>>,
    offices: &BTreeMap<LocalId, Office>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    let uses = |id: &str, read: &str| {
        let mut chosen = sources.get(id).into_iter().flatten();
        chosen.any(|source| source.from == read)
    };
    for (index, placement) in choices.placements.iter().enumerate() {
        found.extend(asked_again(index, choices, offers, sources, reads, offices));
        let Some((_, target, decided)) = decisions.get(placement.id.as_str()) else {
            continue;
        };
        let who = named(&placement.id, choices, offers);
        let before = upstream(&placement.id, choices);
        let same = |id: &&str| id != decided && reads.get(id) == Some(target);
        let others = before.iter().copied().filter(same).collect::<Vec<_>>();
        let corrects = |p: &Placement| p.correction_wait_seconds.is_some();
        for later in &others {
            if !upstream(later, choices).contains(decided) {
                continue;
            }
            let chosen = placement
                .sources
                .iter()
                .flatten()
                .position(|s| s.from == *decided);
            let path = chosen.map_or_else(
                || format!("/placements/{index}"),
                |source| format!("/placements/{index}/sources/{source}/from"),
            );
            found.push(warning(
                "procedure.decision.earlier-reading",
                &path,
                format!(
                    "{who} decides on the record as {} read it. {} reads the same record again before this decision.",
                    named(decided, choices, offers),
                    named(later, choices, offers),
                ),
                &format!("Choose {later} as the source to decide on the later reading, or keep {decided} if the decision is about the earlier one."),
            ));
        }
        // What a correction brings again: the reading, and every repeated step
        // that uses it or another one of these.
        let mut renewed = BTreeSet::from([*decided]);
        let steps = between(decided, &placement.id, choices);
        while let Some(step) = steps.iter().find(|step| {
            !renewed.contains(step.as_str()) && renewed.iter().any(|from| uses(step, from))
        }) {
            renewed.insert(step);
        }
        for (number, check) in choices
            .placements
            .iter()
            .enumerate()
            .filter(|(_, p)| before.contains(p.id.as_str()))
        {
            let Some(offer) = offers.get(check.selected()) else {
                continue;
            };
            let work = offer.work;
            let answers = work.ask().map_or(work.decision.is_some(), |ask| {
                ask.purpose == Purpose::Answer
            });
            let again = |p: &Placement| {
                before.contains(p.id.as_str())
                    && p.selected() == check.selected()
                    && uses(&p.id, decided)
            };
            if !answers || choices.placements.iter().any(again) {
                continue;
            }
            let Some(read) = others.iter().find(|read| uses(&check.id, read)) else {
                // An open source is reported as an open point of the draft, and
                // a correction does not change another record.
                let mut from = sources.get(&check.id).into_iter().flatten();
                let elsewhere = |id: &str| reads.get(id).is_some_and(|other| other != target);
                if corrects(placement)
                    && from.clone().any(|source| !elsewhere(&source.from))
                    && !from.any(|source| renewed.contains(source.from.as_str()))
                {
                    found.push(warning(
                        "procedure.decision.check-of-first-version",
                        &format!("/placements/{number}"),
                        format!(
                            "{} still asks about the first version after a correction of {who}, because it does not use the reading of {}.",
                            named(&check.id, choices, offers),
                            named(decided, choices, offers),
                        ),
                        &format!("Place {} after {decided} and choose {decided} as its source, or keep it if a correction cannot change what it checks.", check.id),
                    ));
                }
                continue;
            };
            found.push(warning(
                "procedure.decision.check-of-other-reading",
                &format!("/placements/{index}"),
                format!(
                    "{who} decides on the record as {} read it, but {} checked it as {read} read it.",
                    named(decided, choices, offers),
                    named(&check.id, choices, offers),
                ),
                &format!("Place {} between {decided} and the decision, or keep the order if that check holds for both readings.", check.id),
            ));
        }
    }
    found
}

// SPDX-License-Identifier: Apache-2.0
//! Resolve a verified draft to the ordinary compiler's input in memory.
//! The stored BPMN is the only source of routes and remains non-executable.
use super::super::{
    lines,
    question::{Purpose, CHANGES_REQUESTED_EXIT},
    AuthoredMapping, Member,
};
use super::{
    located::{listed, misplaced, named, offered, only_result, results, worded},
    refusal, Choices, Installation, Offers, Placement, Preview, Starts, WhenLate,
    CORRECTION_OVERDUE_EXIT, PENDING_EXIT,
};
use crate::{
    authoring::{API_VERSION, KIND},
    definition::{TimeLimit, MAXIMUM_CASES, MAXIMUM_STEPS},
    scenarios::MAX_FIXTURES_PER_PROJECT,
    CoordinatorError, Result,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Blocker {
    ReportWait,
    QuestionOffice,
    QuestionFollowUp,
    DeadlineFollowUp,
    ObservationLimit,
    // The report exposes the placement separately from the blocker name.
    DeadlineConflict(#[serde(skip)] Late),
    RequestMatch,
    ResultLimit,
    ResultMinimum,
    RecordUse,
    StepLimit,
    ExampleLimit,
    MissingInput(#[serde(skip)] Vec<Missing>),
}

/// The wait that can end too late, and its latest end in seconds after the start.
#[derive(Debug)]
pub(super) struct Late {
    member: &'static str,
    ends: u64,
}

/// A number of seconds as whole days, for a sentence.
fn in_days(days: u64) -> String {
    match days {
        0 => "less than a day".into(),
        1 => "1 day".into(),
        days => format!("{days} days"),
    }
}

/// An activity with input roles that have no source yet, or no chosen one.
#[derive(serde::Serialize)]
pub(super) struct Missing {
    id: String,
    roles: Vec<String>,
}

// With `several`, name each role that lists several suppliers and still needs
// a choice. Otherwise name a role that lists none, or just one that not every
// route settled on.
fn missing_inputs(preview: &Preview, several: bool) -> Vec<Missing> {
    let mut missing = Vec::<Missing>::new();
    for row in &preview.suppliers {
        let (Some(id), Some(role)) = (row["id"].as_str(), row["role"].as_str()) else {
            continue;
        };
        if row["from"].as_array().is_some_and(|from| from.len() > 1) != several {
            continue;
        }
        let mut sources = preview.resolved.get(id).into_iter().flatten();
        let pack = row["pack"].as_str();
        if sources.any(|source| source.role.as_str() == role && source.pack.as_deref() == pack) {
            continue;
        }
        let role = pack.map_or_else(|| role.to_owned(), |pack| format!("{pack}.{role}"));
        match missing.last_mut().filter(|entry| entry.id == id) {
            Some(entry) => entry.roles.push(role),
            None => missing.push(Missing {
                id: id.to_owned(),
                roles: vec![role],
            }),
        }
    }
    missing
}

fn explain_missing(
    missing: &[Missing],
    several: bool,
    choices: &Choices,
    offers: &Offers,
) -> CoordinatorError {
    let steps = missing
        .iter()
        .map(|entry| {
            let installed = choices
                .placements
                .iter()
                .find(|p| p.id == entry.id)
                .and_then(|p| offers.get(&p.offer));
            let roles = entry
                .roles
                .iter()
                .map(|role| {
                    let shown = installed.and_then(|offer| offer.shown_label(role));
                    let title = installed.and_then(|offer| {
                        let mut facts = offer.facts().into_iter();
                        let fact = facts.find(|&fact| offer.fact_name(fact) == *role)?;
                        offer.contract(fact).ok()?["title"].as_str()
                    });
                    format!("\"{}\"", title.or(shown.as_deref()).unwrap_or(role))
                })
                .collect::<Vec<_>>()
                .join(" and ");
            let step = named(&entry.id, choices, offers);
            if several {
                format!("{step} can take {roles} from more than one earlier activity")
            } else {
                format!("{step} needs {roles}")
            }
        })
        .collect::<Vec<_>>()
        .join(". ");
    if several {
        return CoordinatorError::new(
            "procedure.draft",
            format!("{steps}. Choose a source for every input before you try a case."),
        )
        .suggest("For each input, set sources (the earlier activity that supplies it).");
    }
    // What an office said earlier can only come from asking that office.
    let mut roles = missing.iter().flat_map(|entry| &entry.roles);
    let action = if roles.all(|role| role.starts_with('@')) {
        "This step needs an answer that is not there on every way to it. Ask that office first, or take this fact out."
    } else {
        "This step needs information that is not there on every way to it. Put the step that supplies it before this one on every way, or move this step to a way that has it."
    };
    CoordinatorError::new(
        "procedure.draft",
        format!("{steps}. Every route to an activity must supply its information from one chosen source."),
    )
    .suggest(action)
}

/// Every reason why no example can run, and the activity it is about.
pub(super) fn blockers<'a>(
    choices: &'a Choices,
    offers: &Offers,
    preview: &Preview,
) -> Vec<(Blocker, Option<&'a str>)> {
    let mut found = Vec::new();
    let points = preview.points.len();
    // Results that share a destination still need just one step for it.
    let mut steps = choices.placements.len() + points - choices.joins.len();
    // Parents precede children. A result can settle on the opening GET.
    // Only the timer branch must spend all intervals through the final GET.
    let mut times = BTreeMap::from([("start", (0_u64, 0_u64, 0_u64))]);
    for placement in &choices.placements {
        let offer = &offers[placement.selected()];
        let here = |reason| (reason, Some(placement.id.as_str()));
        if !offer.correlates() {
            found.push(here(if offer.observation().is_some() {
                Blocker::ReportWait
            } else {
                Blocker::RequestMatch
            }));
        }
        if offer.ask().is_some() {
            if placement.office.is_none() {
                found.push(here(Blocker::QuestionOffice));
            }
            if !hands_over(choices, &placement.id, PENDING_EXIT)
                || (placement.correction_wait_seconds.is_some()
                    && !hands_over(choices, &placement.id, CORRECTION_OVERDUE_EXIT))
            {
                found.push(here(Blocker::QuestionFollowUp));
            }
            let known = |(reason, _): &_| matches!(reason, Blocker::DeadlineFollowUp);
            if choices.deadline_follow_up.is_none() && !found.iter().any(known) {
                found.push((Blocker::DeadlineFollowUp, None));
            }
        }
        // The slowest incoming route must also leave time to finish the wait.
        let joined = choices.joins.iter().filter(|join| join.to == placement.id);
        let start = joined
            .map(|join| (&join.from, &join.exit))
            .chain([(&placement.from, &placement.exit)])
            .map(|(from, exit)| {
                let (opened, timed_out, uncorrected) = times[from.as_str()];
                match exit.as_str() {
                    PENDING_EXIT => timed_out,
                    CORRECTION_OVERDUE_EXIT => uncorrected,
                    _ => opened,
                }
            })
            .max()
            .unwrap_or_default();
        // A route that is already late has its problem at an earlier wait. A
        // calendar limit has no fixed length, so the longest that the waits
        // can take must be less than the shortest of the whole procedure.
        let late = |ends: u64| {
            let limit = choices.time_limit().map(TimeLimit::least_seconds);
            limit.is_some_and(|limit| start < limit.into() && ends >= limit.into())
        };
        let mut final_read = start;
        // A step that keeps waiting ends with the case. Only its notice has to
        // come before that.
        let notice = placement
            .reminder_after_seconds
            .as_ref()
            .filter(|_| placement.keeps_waiting());
        if let Some(after) = notice {
            let due = u64::from(crate::scenarios::reminder_read(after.get()));
            let ends = start + due.max(u64::from(after.get()) + 1);
            if late(ends) {
                found.push(here(Blocker::DeadlineConflict(Late {
                    member: "reminderAfterSeconds",
                    ends,
                })));
            }
        }
        if let (Some(wait), Some(_)) = (placement.wait(), offer.ask()) {
            final_read += u64::from(wait.most_seconds());
            if let Some(after) = &placement.reminder_after_seconds {
                let due = crate::scenarios::reminder_read(after.get());
                let pending = (due < wait.most_seconds()).then_some(after.get());
                final_read = final_read.max(start + crate::scenarios::next_review_read(pending));
            }
        }
        let mut uncorrected = start;
        if let Some(corr) = &placement.correction_wait_seconds {
            let ends = start + u64::from(corr.get());
            uncorrected = ends;
            if late(ends) {
                found.push(here(Blocker::DeadlineConflict(Late {
                    member: "correctionWaitSeconds",
                    ends,
                })));
            }
        }
        if let (Some(wait), Some(poll)) = (&placement.wait_seconds, offer.observation()) {
            let interval = poll.interval_seconds.get();
            let intervals = wait.get().div_ceil(interval);
            if intervals >= 128 {
                found.push(here(Blocker::ObservationLimit));
            }
            // The generated example polls on schedule, including a final
            // observation at or after the timer. The run deadline wins ties.
            final_read += u64::from(intervals) * u64::from(interval);
        }
        if final_read > start && late(final_read) {
            found.push(here(Blocker::DeadlineConflict(Late {
                member: if placement.limit.is_some() {
                    "limit"
                } else {
                    "waitSeconds"
                },
                ends: final_read,
            })));
        }
        times.insert(placement.id.as_str(), (start, final_read, uncorrected));
        steps += usize::from(offer.completion().is_some());
        steps += usize::from(placement.keeps_waiting());
        if !offer.chooses() {
            steps -= 1;
            continue;
        }
        let results = offer.exits.len()
            - usize::from(offer.completion().is_some() && !placement.keeps_waiting());
        if results < 2 {
            found.push(here(Blocker::ResultMinimum));
        }
        if results > MAXIMUM_CASES {
            found.push(here(Blocker::ResultLimit));
        }
    }
    // Each point needs a destination, including open exits. A read consumes
    // one such point and needs one more step for its result gateway.
    if steps > MAXIMUM_STEPS {
        found.push((Blocker::StepLimit, None));
    }
    if minimum_examples(choices, offers, points) > MAX_FIXTURES_PER_PROJECT {
        found.push((Blocker::ExampleLimit, None));
    }
    let missing = missing_inputs(preview, false);
    if !missing.is_empty() {
        found.push((Blocker::MissingInput(missing), None));
    }
    // The activity that uses a record is the one that checks its facts. An
    // order is itself a use of the information it sends.
    let chooses = |p: &Placement| {
        let offer = &offers[p.selected()];
        offer.chooses() || offer.service_function().is_some()
    };
    let mut sources = preview.resolved.values().flatten();
    let checked = choices.placements.iter().any(chooses) || sources.any(|s| s.from != "start");
    let mut placed = choices.placements.iter();
    let reads = placed.any(|p| offers[p.selected()].record().is_some());
    if reads && !checked {
        found.push((Blocker::RecordUse, None));
    }
    found
}

// The officer's task stays open when no answer or decision arrives in time,
// and an overdue correction needs an office to follow up the missing submission.
fn hands_over(choices: &Choices, id: &str, exit: &str) -> bool {
    let joined = choices
        .joins
        .iter()
        .find(|join| join.from == id && join.exit == exit)
        .map(|join| join.to.as_str());
    choices
        .endings
        .iter()
        .find(|end| (end.from == id && end.exit == exit) || joined == Some(&end.id))
        .is_none_or(|end| end.follow_up.is_some())
}

// Parents precede children in a checked draft. An example can exercise one
// row here and one in each later table on its path, but never two exits of
// this decision. An open exit needs at least one example, just like a finish.
// A shared destination can be covered by whichever route the owner prefers, so
// it is counted apart from the routes. Each count is a lower bound by itself.
// Several answers to a question at one destination count once, so that
// a version saved without an example of each still opens.
fn minimum_examples(choices: &Choices, offers: &Offers, points: usize) -> usize {
    let used = choices.placements.len() + choices.joins.len();
    // A shared decision can be reached on several routes. Mandatory exits
    // that go straight to an ending still need their own examples, even
    // when that decision's subtree is counted separately below.
    let decisions = choices
        .placements
        .iter()
        .filter(|p| {
            offers[p.selected()]
                .ask()
                .is_some_and(|ask| ask.purpose == super::Purpose::Approval)
        })
        .map(|p| p.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut largest = points.saturating_sub(used).max(1);
    let shared = |id: &str| choices.joins.iter().any(|join| join.to == id);
    let mut needed = choices
        .joins
        .iter()
        .map(|join| ((join.from.as_str(), join.exit.as_str()), 0))
        .collect::<BTreeMap<_, _>>();
    let endings = choices.endings.iter().filter(|end| shared(&end.id));
    for end in endings {
        let mandatory = choices
            .joins
            .iter()
            .filter(|join| join.to == end.id && decisions.contains(join.from.as_str()))
            .count()
            + usize::from(decisions.contains(end.from.as_str()));
        largest += mandatory.saturating_sub(1);
        needed.insert((end.from.as_str(), end.exit.as_str()), 0);
    }
    for placement in choices.placements.iter().rev() {
        let offer = &offers[placement.selected()];
        let rows = placement
            .rule
            .as_deref()
            .or_else(|| {
                offer
                    .work
                    .classification
                    .as_ref()
                    .map(|table| table.rows.as_slice())
            })
            .unwrap_or_default();
        // Joining several decisions at one ending still requires an
        // independent example of every status of each decision.
        let required = usize::from(decisions.contains(placement.id.as_str()));
        let mut total = 0;
        for exit in &offer.exits {
            let point_exit =
                if placement.correction_wait_seconds.is_some() && exit == CHANGES_REQUESTED_EXIT {
                    CORRECTION_OVERDUE_EXIT
                } else {
                    exit.as_str()
                };
            let cases = rows
                .iter()
                .filter(|row| row.finding.as_str() == exit)
                .count();
            let child = needed
                .get(&(placement.id.as_str(), point_exit))
                .copied()
                .unwrap_or(1);
            total += cases.max(child).max(required);
        }
        if shared(&placement.id) {
            largest = largest.max(total);
            total = 0;
        }
        needed.insert((placement.from.as_str(), placement.exit.as_str()), total);
    }
    largest.max(needed.get(&("start", "next")).copied().unwrap_or(1))
}

fn incomplete() -> CoordinatorError {
    refusal("Before you can try a case, choose a start, set the procedure and report limits and connect every input and result.")
}

/// Something that the author still has to add or change.
pub(super) struct Problem<'a> {
    reason: Value,
    step: Option<&'a str>,
    /// The results without a destination.
    results: Vec<&'a str>,
    /// The information without a source.
    roles: Vec<String>,
    /// What a step says when it refuses for this reason.
    pub error: CoordinatorError,
}

impl<'a> Problem<'a> {
    pub fn new(
        reason: impl serde::Serialize,
        step: Option<&'a str>,
        error: CoordinatorError,
    ) -> Self {
        Self {
            reason: json!(reason),
            step,
            results: Vec::new(),
            roles: Vec::new(),
            error,
        }
    }

    /// One entry of `problems` in the draft report.
    pub fn describe(&self) -> Value {
        let report = self.error.report();
        let finding = &report.diagnostics()[0];
        let mut entry = json!({"reason":self.reason,"path":finding.path,
            "message":finding.message,"suggestedAction":finding.suggested_action});
        // The report shows the choices. Any other file is on the author's disk.
        let choices = super::located::CHOICES;
        if let Some(source) = finding.source.as_ref().filter(|s| s.file != choices) {
            entry["file"] = json!(source.file);
            entry["line"] = json!(source.line);
        }
        if let Some(step) = self.step {
            entry["step"] = json!(step);
        }
        if !self.results.is_empty() {
            entry["results"] = json!(self.results);
        }
        if !self.roles.is_empty() {
            entry["roles"] = json!(self.roles);
        }
        entry
    }
}

/// What still has to be chosen before the choices describe a whole procedure.
fn unfinished<'a>(choices: &'a Choices, offers: &'a Offers, preview: &Preview) -> Vec<Problem<'a>> {
    let mut found = Vec::new();
    if choices.start.is_none() {
        found.push(Problem::new(
            "no-start",
            None,
            misplaced(
                "",
                "The procedure has no start.",
                "Choose one of the installed starts.",
            ),
        ));
        return found;
    }
    if choices.placements.is_empty() {
        found.push(Problem::new(
            "no-activity",
            Some("start"),
            misplaced(
                "",
                "No activity follows the start.",
                "Place an activity after the start.",
            ),
        ));
    }
    let routes = choices.placements.iter().map(|p| (&p.from, &p.exit));
    let routes = routes
        .chain(choices.endings.iter().map(|e| (&e.from, &e.exit)))
        .chain(choices.joins.iter().map(|j| (&j.from, &j.exit)))
        .map(|(from, exit)| (from.as_str(), exit.as_str()))
        .collect::<BTreeSet<_>>();
    for (index, placement) in choices.placements.iter().enumerate() {
        let id = placement.id.as_str();
        if placement.ask.is_some() && placement.when_late.is_none() {
            let ways = WhenLate::WORDS.map(|(id, words)| format!("{id} ({words})"));
            let error = misplaced(
                format!("/placements/{index}"),
                format!(
                    "Nobody has chosen what happens when {} is late.",
                    named(id, choices, offers)
                ),
                format!(
                    "Set whenLate (what happens when this step is late) to one of {}.",
                    listed(ways)
                ),
            );
            found.push(Problem::new("late-choice", Some(id), error));
        }
        let mut open = results(id, choices, offers);
        open.retain(|exit| !routes.contains(&(id, *exit)));
        if !open.is_empty() {
            let offer = offered(id, choices, offers);
            let missing = if only_result(offer) {
                String::new()
            } else {
                let missing = open.iter().map(|exit| worded(exit, offer));
                format!(" after {}", listed(missing))
            };
            let error = misplaced(
                format!("/placements/{index}"),
                format!("Say what happens after each result. {} has no next step or ending{missing}.", named(id, choices, offers)),
                "Give each result an activity or an ending. The result pending-at-limit (No answer in time) also needs waitSeconds (a time limit) on the activity.",
            );
            found.push(Problem {
                results: open,
                ..Problem::new("open-result", Some(id), error)
            });
        }
    }
    if choices.time_limit().is_none() {
        found.push(Problem::new(
            "no-limit",
            None,
            misplaced(
                "",
                "The procedure has no limit of its own.",
                "Set limitSeconds (the longest time for the whole procedure).",
            ),
        ));
    }
    let open = missing_inputs(preview, true);
    found.extend(unsupplied(
        json!("source-choice"),
        &open,
        true,
        choices,
        offers,
    ));
    found
}

/// One problem for each activity that lacks information or a chosen source.
fn unsupplied<'a>(
    reason: Value,
    missing: &[Missing],
    several: bool,
    choices: &'a Choices,
    offers: &Offers,
) -> Vec<Problem<'a>> {
    let problem = |entry: &Missing| {
        let index = position(choices, &entry.id);
        let step = index.map(|index| choices.placements[index].id.as_str());
        let one = std::slice::from_ref(entry);
        let mut error = explain_missing(one, several, choices, offers);
        if let Some(index) = index {
            error = error.at(super::located::CHOICES, format!("/placements/{index}"));
        }
        Problem {
            roles: entry.roles.clone(),
            ..Problem::new(&reason, step, error)
        }
    };
    missing.iter().map(problem).collect()
}

/// Two endings that a reader cannot tell apart.
pub(super) fn same_endings(choices: &Choices) -> Vec<Problem<'_>> {
    let labels = choices.endings.iter().map(|e| e.label.as_str());
    let pairs = registry_platform_yaml::duplicate_display_text_pairs(labels);
    let ending = |index: usize| choices.endings[index].id.as_str();
    let twice = |(first, second)| {
        let error = misplaced(
            format!("/endings/{second}/label"),
            format!("{} has the same name as {}.", ending(second), ending(first)),
            "Give each ending a distinct name before saving the checked procedure.",
        );
        Problem::new("duplicate-ending", Some(ending(second)), error)
    };
    pairs.into_iter().map(twice).collect()
}

pub(super) const REPEATED: &str = "same-office-again";

/// Requests that Casework would answer with an earlier one.
pub(super) fn repeated<'a>(choices: &'a Choices, preview: &Preview) -> Vec<Problem<'a>> {
    let problem = |repeated: &super::corrections::Repeated| {
        let index = repeated.placement;
        let error = misplaced(
            format!("/placements/{index}/office"),
            &repeated.message,
            &repeated.action,
        );
        Problem::new(REPEATED, Some(&choices.placements[index].id), error)
    };
    preview.repeated.iter().map(problem).collect()
}

pub(super) const UNDECIDED: &str = "decision-missing";

/// Orders that need a decision which a way to them does not have.
pub(super) fn undecided<'a>(choices: &'a Choices, preview: &Preview) -> Vec<Problem<'a>> {
    let problem = |undecided: &super::approvals::Undecided| {
        let index = undecided.placement;
        let error = misplaced(
            format!("/placements/{index}"),
            &undecided.message,
            &undecided.action,
        );
        Problem::new(UNDECIDED, Some(&choices.placements[index].id), error)
    };
    preview.undecided.iter().map(problem).collect()
}

/// Why an event cannot supply the fields of a guided example.
pub(super) fn unguided() -> CoordinatorError {
    refusal("Guided examples need an event with a usable synthetic source, named data or subject fields and named text outputs. Choose another start or review the service.")
}

/// Everything that stops the author before the procedure can be tried and
/// saved. A step that refuses names the first of these, or every activity at
/// once if information is missing.
pub(super) fn problems<'a>(
    choices: &'a Choices,
    offers: &'a Offers,
    preview: &Preview,
    guided: bool,
) -> Vec<Problem<'a>> {
    let mut found = Vec::new();
    for (reason, step) in blockers(choices, offers, preview) {
        let Blocker::MissingInput(missing) = &reason else {
            let error = explain(&reason, step, choices, offers);
            found.push(Problem::new(reason, step, error));
            continue;
        };
        found.extend(unsupplied(json!(reason), missing, false, choices, offers));
    }
    found.extend(same_endings(choices));
    found.extend(repeated(choices, preview));
    found.extend(undecided(choices, preview));
    if !guided && !choices.placements.is_empty() {
        found.push(Problem::new("event-fields", None, unguided()));
    }
    found.extend(unfinished(choices, offers, preview));
    found
}

fn position(choices: &Choices, id: &str) -> Option<usize> {
    choices.placements.iter().position(|p| p.id == id)
}

/// What a step says when it refuses for this reason.
fn explain(
    reason: &Blocker,
    step: Option<&str>,
    choices: &Choices,
    offers: &Offers,
) -> CoordinatorError {
    let index = step.and_then(|id| position(choices, id));
    let path = index.map_or(String::new(), |index| format!("/placements/{index}"));
    let who = step
        .map(|id| named(id, choices, offers))
        .unwrap_or_default();
    let (message, action) = match reason {
        Blocker::MissingInput(missing) => {
            return explain_missing(missing, false, choices, offers);
        }
        Blocker::DeadlineConflict(Late { member, ends }) if *member == "reminderAfterSeconds" => {
            let latest = lines::at_most(*ends);
            return misplaced(
                format!("{path}/{member}"),
                format!("The notice about {who} can come as late as {latest} after the start, when the procedure has already reached its deadline."),
                format!("Set limitSeconds (the longest time for the whole procedure) to at least one minute more than {latest}, or shorten reminderAfterSeconds (the time until the notice) or an earlier wait on the same route."),
            );
        }
        Blocker::DeadlineConflict(Late { member, ends })
            if index.is_some_and(|index| choices.placements[index].limit.is_some())
                || choices.limit.is_some() =>
        {
            let least = choices.time_limit().map_or(0, TimeLimit::least_seconds);
            let (latest, soonest) = (
                in_days(ends.div_ceil(86_400)),
                in_days(u64::from(least) / 86_400),
            );
            let longer = if choices.limit.is_some() {
                "limit (the time for the whole procedure)"
            } else {
                "limitSeconds (the longest time for the whole procedure)"
            };
            return misplaced(
                format!("{path}/{member}"),
                format!("The wait of {who} can end as late as {latest} after the start, and the whole procedure can already end after {soonest}. The length of a month and a change of the clock are counted in."),
                format!("Raise {longer}, or shorten this wait or an earlier one on the same route."),
            );
        }
        Blocker::DeadlineConflict(Late { member, ends }) => {
            let latest = lines::at_most(*ends);
            return misplaced(
                format!("{path}/{member}"),
                format!("The wait of {who} can end as late as {latest} after the start, when the procedure has already reached its deadline."),
                format!("Set limitSeconds (the longest time for the whole procedure) to at least one minute more than {latest}, or shorten this wait or an earlier one on the same route."),
            );
        }
        Blocker::ReportWait | Blocker::RequestMatch => (
            format!("{who} cannot show that a reply belongs to its request. A direct read can compare at most 15 request fields."),
            "Choose another activity, or ask the publisher of the service to name its result fields and return each request field in the response body.",
        ),
        Blocker::QuestionOffice => (
            format!("{who} has no office."),
            "Choose the office for each question and decision.",
        ),
        Blocker::QuestionFollowUp => (
            format!("{who} can leave its request open, and that ending names no office."),
            "Name the office that follows up the open request when no answer or decision arrives in time.",
        ),
        Blocker::DeadlineFollowUp => (
            "The procedure deadline can leave a request open, and no office takes over.".into(),
            "Set deadlineFollowUp (the office that takes over and its work).",
        ),
        Blocker::ObservationLimit => (
            format!("The final check of {who} would exceed 128 observations."),
            "Shorten waitSeconds (the time limit of this step). Allow at most 127 intervals between checks.",
        ),
        Blocker::ResultLimit => (
            format!("{who} has more than the 32 results that a case can hold."),
            "Choose another activity, or review the results that the service declares.",
        ),
        Blocker::ResultMinimum => (
            format!("{who} needs at least two possible results besides the timer."),
            "Choose another activity, or review the results that the service declares.",
        ),
        Blocker::RecordUse => (
            "Nothing uses the facts of this record yet.".into(),
            "Add an activity that needs them.",
        ),
        Blocker::StepLimit => (
            "The procedure takes more than 64 steps. Each check, question or decision uses two steps. A record read, a wait and each ending use one.".into(),
            "Remove an activity or let results share an ending.",
        ),
        Blocker::ExampleLimit => (
            "Covering every table row, decision result and ending would take more than 64 examples.".into(),
            "Simplify the procedure or reduce the number of checks.",
        ),
    };
    misplaced(path, message, action)
}

pub(super) struct Candidate {
    pub draft: Value,
    pub workflow: Value,
    pub bpmn: String,
    pub functions: String,
    pub contracts: BTreeMap<String, Vec<u8>>,
}

impl Candidate {
    /// Where this fixture ends, whatever it expects.
    pub fn ending(&self, fixture: &[u8]) -> Result<crate::scenarios::Ended> {
        crate::scenarios::ending(
            source(&self.workflow)?.as_bytes(),
            crate::authoring::CandidateInputs {
                bpmn: crate::authoring::CandidateBpmn::Draft(&self.bpmn),
                transforms: Some(&self.functions),
                contracts: &self.contracts,
            },
            fixture,
        )
    }

    pub fn try_fixture(
        &self,
        fixture: &[u8],
        diagnostics: &mut registry_platform_yaml::Report,
    ) -> Result<Value> {
        crate::scenarios::rehearse(
            source(&self.workflow)?.as_bytes(),
            &self.bpmn,
            Some(&self.functions),
            &self.contracts,
            fixture,
            diagnostics,
        )
    }
}

pub(super) fn source(candidate: &Value) -> Result<String> {
    let source = serde_norway::to_string(candidate)
        .map_err(|_| refusal("The case could not be prepared."))?;
    if source.len() > registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES {
        return Err(refusal("The expanded case exceeds 1 MiB."));
    }
    Ok(source)
}

pub(super) fn prepare(
    choices: &Choices,
    preview: Preview,
    installation: &Installation,
    starts: &Starts,
    offers: &Offers,
) -> Result<Candidate> {
    if let Some((reason, step)) = blockers(choices, offers, &preview).first() {
        return Err(explain(reason, *step, choices, offers));
    }
    let undecided = undecided(choices, &preview);
    let open = unfinished(choices, offers, &preview);
    if let Some(problem) = open.into_iter().chain(undecided).next() {
        return Err(problem.error);
    }
    let id = choices.start.as_ref().ok_or_else(incomplete)?;
    let (alias, start) = starts[id];
    // Every placement, ending and join consumes exactly one distinct point. The
    // planner already validated the corresponding edges and source choices.
    if choices.placements.len() + choices.endings.len() + choices.joins.len()
        != preview.points.len()
    {
        return Err(incomplete());
    }
    let mut workflow = preview.workflow.clone();
    workflow
        .as_object_mut()
        .ok_or_else(incomplete)?
        .remove("start");
    let AuthoredMapping::Fields { fields } = &start.input else {
        return Err(incomplete());
    };
    let mut input = json!({"type":"fields","fields":{}});
    for (key, member) in &fields.0 {
        let Member::Input { path: Some(path) } = member else {
            return Err(incomplete());
        };
        input["fields"][&key.0] = json!({"type":"input","path":path.0});
    }
    workflow["input"] = installation.services[alias].role(&start.produces)?.clone();
    workflow["eventTriggers"]["start"] = json!({
        "label":start.label,"source":start.source,"eventType":start.event_type,
        "dataSchema":start.data_schema,"event":start.event.0.as_value(),"input":input
    });

    let mut candidate = json!({
        "apiVersion":API_VERSION, "kind":KIND,
        "project":{"id":"procedure","version":"1","label":"Procedure"},
        "operations":{},"workflow":workflow,
        "authoring":super::checked::references(choices, installation, alias, offers)?
    });
    let mut functions = String::new();
    let mut contracts = BTreeMap::new();
    // One installed offer may be placed repeatedly. Distinct offers can
    // interpret the same transport operation in different ways.
    let mut names = BTreeMap::new();
    for placement in &choices.placements {
        let installed = &offers[placement.selected()];
        // A placement with a local rule has its own interpretation function.
        let op = if placement.rule.is_some() {
            placement.id.as_str()
        } else {
            *names
                .entry(placement.selected())
                .or_insert(placement.id.as_str())
        };
        if let Some(disp) = installed.disposition() {
            let (read_id, decision_id) = preview
                .disposition_links
                .get(&placement.id)
                .ok_or_else(incomplete)?;
            installed.bind_disposition(
                disp,
                &mut candidate,
                &mut contracts,
                &placement.id,
                &preview.labels[&placement.id],
                op,
                read_id,
                decision_id,
            )?;
        } else if let Some(func) = installed
            .service_function()
            .filter(|func| func.after().is_some())
        {
            let (disp_id, decision_id) = preview
                .function_links
                .get(&placement.id)
                .ok_or_else(incomplete)?;
            let disp_op = candidate["workflow"]["bindings"][disp_id]["operation"]
                .as_str()
                .ok_or_else(incomplete)?
                .to_owned();
            installed.bind_service_function(
                func,
                &mut candidate,
                &mut functions,
                &placement.id,
                &preview.labels[&placement.id],
                op,
                disp_id,
                &disp_op,
                decision_id,
            )?;
        } else {
            installed.bind(
                &mut candidate,
                &mut functions,
                &placement.id,
                &preview.labels[&placement.id],
                op,
                placement.rule.as_deref(),
            )?;
        }
        if let Some(decision_id) = preview.order_links.get(&placement.id) {
            let needed = installed.needed_decision().ok_or_else(incomplete)?;
            let on = needed.on_decision;
            let activities = &mut candidate["workflow"]["activities"];
            activities[decision_id]["outputs"][on] = json!({"onExit":on});
            activities[&placement.id]["requires"] = json!([{"activity":decision_id,"output":on}]);
        }
        if placement.reminder_after_seconds.is_some() {
            let notice = placement
                .told()
                .and_then(|id| installation.work_lists.get(id))
                .and_then(|list| list.reminder.as_ref())
                .ok_or_else(incomplete)?;
            let task = format!("notify-{}", placement.id);
            candidate["operations"][&task] = json!({
                "uses":"messaging.submit-message/v1", "connection":notice.connection
            });
            candidate["workflow"]["bindings"][&task] = json!({
                "type":"call","operation":task,"input":{"type":"literal","value":{
                    "senderProfile":notice.sender_profile,"to":notice.to,
                    "template":notice.template,"locale":notice.locale,"data":{}
                }}
            });
        }
        if placement.keeps_waiting() {
            // The engine ends each wait with a timer, so the step gets an
            // ending of its own with the duty of the limit of the case.
            let duty = choices.deadline_follow_up.as_ref().ok_or_else(incomplete)?;
            let end = super::examples::late_ending(&placement.id);
            let workflow = &mut candidate["workflow"];
            workflow["bindings"][&end] = json!({"type":"finish","outcome":end,"followUp":duty});
            workflow["outcomes"][&end] = json!({"type":"null"});
            workflow["activities"][&end] = json!({"kind":"finish","elements":[end]});
        }
        if placement.correction_wait_seconds.is_some() {
            let correction = preview
                .corrections
                .get(&placement.id)
                .ok_or_else(incomplete)?;
            let mut binding = correction.evidence.describe();
            binding["type"] = json!("wait-for-revision");
            binding["read"] = json!(correction.read);
            binding["request"] = json!(placement.id);
            candidate["workflow"]["bindings"][format!("revision-{}", placement.id)] = binding;
        }
    }
    let records = choices
        .placements
        .iter()
        .filter(|p| offers[p.selected()].record().is_some())
        .map(|p| (p.id.as_str(), &offers[p.selected()]))
        .collect::<BTreeMap<_, _>>();
    let answers = choices
        .placements
        .iter()
        .filter_map(|p| Some((p.id.as_str(), offers[p.selected()].work.own.as_ref()?)))
        .collect::<BTreeMap<_, _>>();
    let decides = |id: &str| {
        let ask = offered(id, choices, offers).and_then(|offer| offer.ask());
        ask.is_some_and(|ask| ask.purpose == Purpose::Approval)
    };
    for (id, sources) in &preview.resolved {
        // A disposition keeps a direct fields mapping so `ifUnchanged` sees
        // the reviewed record's `/data/recordId`. A post-disposition service
        // function reads only the posted disposition receipt, never the read.
        if choices.placements.iter().any(|p| {
            p.id == *id
                && (offers[p.selected()].disposition().is_some()
                    || offers[p.selected()].after().is_some())
        }) {
            continue;
        }
        let read = sources
            .iter()
            .filter_map(|source| records.get_key_value(source.from.as_str()))
            .map(|(id, offer)| (*id, *offer))
            .collect::<BTreeMap<_, _>>();
        let quotes = sources
            .iter()
            .any(|s| answers.contains_key(s.from.as_str()));
        if !read.is_empty() || quotes {
            let distinct = preview
                .distinct_record_guards
                .get(id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            super::candidate::check_facts(
                &mut candidate,
                &mut functions,
                id,
                &read,
                &answers,
                distinct,
                decides(id),
            )?;
        }
    }
    // Bind each use of an answer to the exit that supplies it, so that the
    // compiler also refuses a route that arrives without the answer. An order
    // can need a decision as well. A decision needs no answer that it shows.
    for placement in &choices.placements {
        let activity = &candidate["workflow"]["activities"][&placement.id];
        let ordered = preview.order_links.contains_key(&placement.id);
        if activity.get("subject").is_some() || (activity.get("requires").is_some() && !ordered) {
            continue;
        }
        let decided = activity["requires"].as_array();
        let mut requires = decided.cloned().unwrap_or_default();
        let installed = &offers[placement.selected()];
        let needed = installed.facts();
        for source in preview.resolved.get(&placement.id).into_iter().flatten() {
            if !needed.contains(&source.fact(installed.alias)) {
                continue;
            }
            if choices
                .placements
                .iter()
                .any(|p| p.id == source.from && offers[p.selected()].ask().is_some())
            {
                requires.push(json!({"activity":source.from,"output":source.role}));
            }
        }
        if !requires.is_empty() {
            candidate["workflow"]["activities"][&placement.id]["requires"] = json!(requires);
        }
    }
    for ending in &choices.endings {
        candidate["workflow"]["activities"][&ending.id] =
            json!({"kind":"finish","elements":[ending.id]});
    }
    Ok(Candidate {
        draft: preview.workflow,
        workflow: candidate,
        bpmn: preview.files["procedure.bpmn"].clone(),
        functions,
        contracts,
    })
}

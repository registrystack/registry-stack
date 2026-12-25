// SPDX-License-Identifier: Apache-2.0
//! Routes that the planner allows although they are easy to choose by mistake.
//! Each finding is a warning. The author may have a good reason.
use super::{
    super::lines::{self, WorkLeft},
    super::question::{Purpose, CLOSED_EXIT, COULD_NOT_DO},
    answers::shown,
    corrections::{asked, between, subject_from, Repeated},
    joins::ReadTarget,
    located::{self, named, offered, result_of},
    Choices, Ending, Offers, Placement, SourceChoice, CORRECTION_OVERDUE_EXIT, NEXT_EXIT,
    PENDING_EXIT,
};
use crate::{
    authoring::{activities::CLOSED_STATUSES, procedure::packs::Office},
    definition::{Meaning, TimeLimit},
};
use registry_platform_yaml::{Diagnostic, LocalId, Related, Source};
use std::collections::{BTreeMap, BTreeSet};

/// An order that a way reaches without an approval, while its service does not
/// say whether it needs one.
pub(super) const APPROVAL_NOT_SAID: &str = "procedure.order.approval-not-said";

/// One approval stands for the same order twice.
const APPROVAL_USED_AGAIN: &str = "procedure.order.approval-used-again";

/// A decision leaves out an answer that only some ways to it bring.
pub(super) const ANSWER_NOT_SHOWN: &str = "procedure.decision.answer-not-shown";

/// Some cases ask one office twice about one version of a record.
pub(super) const ASKED_AGAIN: &str = "procedure.decision.same-office-again";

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

/// Every result that leads to this ending, the first one where it was placed.
fn arrivals<'a>(index: usize, ending: &'a Ending, choices: &'a Choices) -> Vec<Arrival<'a>> {
    let first = Arrival {
        path: format!("/endings/{index}"),
        from: &ending.from,
        exit: &ending.exit,
    };
    let joins = choices.joins.iter().enumerate();
    let joined = joins
        .filter(|(_, join)| join.to == ending.id)
        .map(|(index, join)| Arrival {
            path: format!("/joins/{index}"),
            from: &join.from,
            exit: &join.exit,
        });
    std::iter::once(first).chain(joined).collect()
}

/// For each step that records an approval, the reading and the decision it is
/// about.
type Records = BTreeMap<String, (String, String)>;

/// One way to an ending: the last result on it that decided anything, what
/// that says, and what decisions before it say besides.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Way<'a> {
    from: &'a str,
    exit: &'a str,
    says: Option<Meaning>,
    earlier: BTreeSet<Meaning>,
}

impl Way<'_> {
    /// "Something else" also fits a way on which more than one meaning fits.
    fn fits(&self, meaning: Meaning) -> bool {
        self.says.is_none_or(|says| says == meaning)
            || self.earlier.contains(&meaning)
            || (meaning == Meaning::Other && !self.earlier.is_empty())
    }
}

/// The ways that end with this result. A step that is simply done, such as a
/// reading, decides nothing. A request that ended without a decision leaves an
/// earlier refusal or recorded approval as it was, and a refusal leaves an
/// earlier recorded approval. A recorded approval stands for the approval that
/// `records` names for it: a refusal in between was about another request, one
/// before it was overruled.
fn ways<'a>(
    from: &'a str,
    exit: &'a str,
    choices: &'a Choices,
    offers: &Offers,
    records: &'a Records,
) -> BTreeSet<Way<'a>> {
    let mut found = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut open = vec![(from, exit, None::<Way>, BTreeSet::new())];
    // The approvals that a record already stands for, until each is reached.
    while let Some((from, exit, way, mut recorded_for)) = open.pop() {
        if !seen.insert((from, exit, way.clone(), recorded_for.clone())) {
            continue;
        }
        let recorded = offered(from, choices, offers).is_some_and(|o| o.disposition().is_some());
        let said = says(from, exit, choices, offers);
        let last = recorded_for.remove(from) && recorded_for.is_empty();
        recorded_for.extend(records.get(from).map(|(_, approval)| approval.as_str()));
        let (way, more) = match way {
            None if from != "start" && exit == NEXT_EXIT && !recorded => (None, true),
            None => {
                let way = Way {
                    from,
                    exit,
                    says: said,
                    earlier: BTreeSet::new(),
                };
                let more = recorded
                    || matches!(
                        said,
                        Some(Meaning::ClosedWithoutDecision | Meaning::Refused)
                    );
                (Some(way), more)
            }
            Some(mut way) => {
                if recorded || said == Some(Meaning::Refused) {
                    way.earlier.extend(said.filter(|_| said != way.says));
                }
                (Some(way), !last)
            }
        };
        if !more || from == "start" {
            found.extend(way);
            continue;
        }
        let before = before(from, choices).into_iter();
        open.extend(before.map(|(from, exit)| (from, exit, way.clone(), recorded_for.clone())));
    }
    found
}

/// Every step and result on the ways back from these results to the start, as
/// far as `stop` lets each way go. The flag says whether a way reached the start.
fn back<'a>(
    arrivals: &[Arrival<'a>],
    choices: &'a Choices,
    stop: impl Fn(&str, &str) -> bool,
) -> (BTreeSet<(&'a str, &'a str)>, bool) {
    let mut open = arrivals
        .iter()
        .map(|a| (a.from, a.exit))
        .collect::<Vec<_>>();
    let (mut seen, mut started) = (BTreeSet::new(), false);
    while let Some((from, exit)) = open.pop() {
        if !seen.insert((from, exit)) || stop(from, exit) {
            continue;
        }
        started |= from == "start";
        open.extend(before(from, choices));
    }
    (seen, started)
}

/// The results that lead into this step.
fn before<'a>(id: &str, choices: &'a Choices) -> Vec<(&'a str, &'a str)> {
    let placed = choices.placements.iter().filter(|p| p.id == id);
    let joined = choices.joins.iter().filter(|join| join.to == id);
    placed
        .map(|p| (p.from.as_str(), p.exit.as_str()))
        .chain(joined.map(|join| (join.from.as_str(), join.exit.as_str())))
        .collect()
}

/// Every result on the ways that lead into this step.
pub(super) fn results_before<'a>(id: &str, choices: &'a Choices) -> BTreeSet<(&'a str, &'a str)> {
    let mut found: BTreeSet<_> = before(id, choices).into_iter().collect();
    for step in upstream(id, choices) {
        found.extend(before(step, choices));
    }
    found
}

/// Orders whose service does not say whether they need a decision, where a way
/// arrives whose last decision, if it has one, approved nothing. A request that
/// nobody decided leaves an earlier decision as it was.
pub(super) fn approval_not_said(choices: &Choices, offers: &Offers) -> Vec<Diagnostic> {
    let decided = |from: &str, exit: &str| {
        let ask = offered(from, choices, offers).and_then(|offer| offer.ask());
        ask.is_some_and(|ask| {
            ask.purpose == Purpose::Approval && ask.results().any(|status| status == exit)
        })
    };
    let approved = |from: &str, exit: &str| exit == "approved" && decided(from, exit);
    let mut found = Vec::new();
    for (index, placement) in choices.placements.iter().enumerate() {
        let id = placement.id.as_str();
        let order = offered(id, choices, offers).and_then(|offer| offer.service_function());
        if order.is_none_or(|order| order.request().is_none() || order.approval().is_some()) {
            continue;
        }
        let unapproved = before(id, choices).into_iter().filter(|&(from, exit)| {
            let way = Arrival {
                path: String::new(),
                from,
                exit,
            };
            let (passed, started) = back(&[way], choices, decided);
            started
                || passed
                    .iter()
                    .any(|(from, exit)| decided(from, exit) && !approved(from, exit))
        });
        let unapproved = unapproved.map(|(from, exit)| match from {
            "start" => "the start".to_owned(),
            _ => format!("the {}", result_of(exit, from, choices, offers)),
        });
        let unapproved = unapproved.collect::<Vec<_>>();
        if unapproved.is_empty() {
            continue;
        }
        found.push(warning(
            APPROVAL_NOT_SAID,
            &format!("/placements/{index}"),
            format!(
                "IT has not said whether {} needs a decision. This way reaches it without an approval: after {}.",
                named(id, choices, offers),
                located::listed(unapproved),
            ),
            "Ask IT to say in the service file which decision this step needs, or that it needs none. If it needs one, place it after the approval.",
        ));
    }
    found
}

/// Orders that a case can send twice after one approval. `approvals` holds the
/// decision that each order relies on.
fn approval_used_again(
    choices: &Choices,
    offers: &Offers,
    approvals: &BTreeMap<String, String>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (index, placement) in choices.placements.iter().enumerate() {
        let Some(approval) = approvals.get(&placement.id) else {
            continue;
        };
        let passed = results_before(&placement.id, choices);
        let earlier = choices.placements.iter().find(|earlier| {
            earlier.offer == placement.offer
                && approvals.get(&earlier.id) == Some(approval)
                && passed.contains(&(earlier.id.as_str(), NEXT_EXIT))
        });
        let Some(earlier) = earlier else {
            continue;
        };
        found.push(warning(
            APPROVAL_USED_AGAIN,
            &format!("/placements/{index}"),
            format!(
                "{} sends the same order as {}, and both rely on the approval of {}. A case that passes both sends the order twice.",
                named(&placement.id, choices, offers),
                named(&earlier.id, choices, offers),
                named(approval, choices, offers),
            ),
            "Remove one of the two orders, or ask for the decision again before the second one. Keep both if one approval is meant for both.",
        ));
    }
    found
}

/// Decisions that some ways reach with an answer that the service wants to show
/// and some without it. The office that decides would never see it.
fn answers_not_shown(
    choices: &Choices,
    offers: &Offers,
    offices: &BTreeMap<LocalId, Office>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (index, placement) in choices.placements.iter().enumerate() {
        let id = placement.id.as_str();
        // Both parts of an answer come from the same questions.
        let answers = shown(id, choices, offers).into_iter();
        let answers = answers.map(|answer| (answer.office, answer));
        let answers = answers.collect::<BTreeMap<_, _>>().into_values();
        for answer in answers.filter(|answer| !answer.left_out.is_empty()) {
            let who = named(id, choices, offers);
            let office = located::office(answer.office, offices);
            let left_out = answer.left_out.iter();
            let left_out = located::listed(left_out.map(|id| named(id, choices, offers)));
            let shows = answer.from.iter().map(|id| named(id, choices, offers));
            let shows = shows.collect::<Vec<_>>().join(" or ");
            let (message, action) = if shows.is_empty() {
                (
                    format!("{who} does not show the answer of the office {office} to {left_out}. Only some of the ways to it ask that office."),
                    "Place this decision once on each way, so that the way with the question shows the answer. Or ask that office on every way.",
                )
            } else {
                (
                    format!("{who} shows the answer of the office {office} to {shows}. The answer to {left_out} is left out, because only some of the ways to the decision ask for it."),
                    "Put both into one question on every way. Or place this decision once on each way, and choose there which answer it shows.",
                )
            };
            found.push(warning(
                ANSWER_NOT_SHOWN,
                &format!("/placements/{index}"),
                message,
                action,
            ));
        }
    }
    found
}

/// Whether the accepted result of this step means that the applicant was told.
fn tells(from: &str, exit: &str, choices: &Choices, offers: &Offers) -> bool {
    exit == NEXT_EXIT
        && offered(from, choices, offers)
            .and_then(|offer| offer.work.function.as_ref())
            .is_some_and(|function| function.tells_applicant())
}

/// Whether this result decides something, as `ways` reads it. What told the
/// applicant before it could not know it.
fn decides(from: &str, exit: &str, choices: &Choices, offers: &Offers) -> bool {
    from != "start"
        && (exit != NEXT_EXIT
            || offered(from, choices, offers).is_some_and(|o| o.disposition().is_some()))
}

/// For each ending, the activities that tell the applicant, if each way by
/// itself passes one of them with an accepted result after the last result that
/// decided the ending.
pub(super) fn told_by<'a>(
    choices: &'a Choices,
    offers: &Offers,
) -> BTreeMap<&'a str, BTreeSet<&'a str>> {
    let tells = |from: &str, exit: &str| tells(from, exit, choices, offers);
    let decides = |from: &str, exit: &str| decides(from, exit, choices, offers);
    let stop = |from: &str, exit: &str| tells(from, exit) || decides(from, exit);
    let endings = choices.endings.iter().enumerate();
    endings
        .filter_map(|(index, ending)| {
            let (passed, started) = back(&arrivals(index, ending, choices), choices, stop);
            let (telling, other): (Vec<_>, Vec<_>) = passed
                .into_iter()
                .partition(|(from, exit)| tells(from, exit));
            let untold = started || other.iter().any(|(from, exit)| decides(from, exit));
            let telling: BTreeSet<_> = telling.into_iter().map(|(from, _)| from).collect();
            (!untold && !telling.is_empty()).then_some((ending.id.as_str(), telling))
        })
        .collect()
}

/// What a result means for the person whose case it is. An answer in the words
/// of a service can mean anything, so it says nothing here.
fn says(from: &str, exit: &str, choices: &Choices, offers: &Offers) -> Option<Meaning> {
    let corrects = |p: &Placement| p.id == from && p.correction_wait_seconds.is_some();
    if exit == PENDING_EXIT
        || (exit == CORRECTION_OVERDUE_EXIT && choices.placements.iter().any(corrects))
    {
        return Some(Meaning::ClosedWithoutDecision);
    }
    let decided = |status: &str| match status {
        "approved" => Some(Meaning::Granted),
        "rejected" => Some(Meaning::Refused),
        _ => None,
    };
    let offer = offered(from, choices, offers)?;
    if let Some(recorded) = offer.disposition() {
        return decided(recorded.on_decision.as_str());
    }
    let ask = offer.ask()?;
    if ask.closed().contains(&exit) {
        return Some(Meaning::ClosedWithoutDecision);
    }
    match ask.purpose {
        Purpose::Approval => decided(exit),
        _ => None,
    }
}

/// What the results before an ending suggest.
pub(super) enum Suggestion {
    One(Meaning),
    /// Only the owner can say. The text says why, and which meanings fit.
    Open(String),
    Nothing,
}

const DECIDED_EARLIER: &str = "A decision was made earlier on the way to this ending, and the last request ended without one, so you have to say which counts for the applicant.";
const DECIDED_BOTH: &str = "One request was granted and another one refused on the way to this ending, so you have to say which counts for the applicant.";

/// A meaning has to fit every way. When none does, a decision counts more than
/// a closed request that was joined to it, so that the closed one is pointed
/// out. An unknown answer suggests nothing. Where every way had a decision, that
/// none was made at the end is no reason to suggest it.
fn suggestion(ways: &[Way]) -> Suggestion {
    if ways.iter().any(|way| way.says.is_none()) {
        return Suggestion::Nothing;
    }
    let known = Meaning::ALL.into_iter().filter(|m| *m != Meaning::Other);
    let every = known
        .clone()
        .filter(|m| ways.iter().all(|way| way.fits(*m)))
        .collect::<Vec<_>>();
    // Then an earlier decision was made on each of them.
    let other = ways.iter().all(|way| way.fits(Meaning::Other));
    match every[..] {
        [meaning] if !(other && meaning == Meaning::ClosedWithoutDecision) => {
            Suggestion::One(meaning)
        }
        _ if other => {
            let closed = |way: &Way| way.says == Some(Meaning::ClosedWithoutDecision);
            let why = if ways.iter().any(closed) {
                DECIDED_EARLIER
            } else {
                DECIDED_BOTH
            };
            let fitting = every.iter().chain([&Meaning::Other]);
            let words = fitting.map(|m| format!("\"{}\"", m.words()));
            Suggestion::Open(format!("{why} These fit: {}.", located::listed(words)))
        }
        _ => {
            let undecided =
                |way: &Way| way.earlier.is_empty() && way.fits(Meaning::ClosedWithoutDecision);
            let decided = known.filter(|m| ways.iter().all(|way| way.fits(*m) || undecided(way)));
            match decided.collect::<Vec<_>>()[..] {
                [meaning] => Suggestion::One(meaning),
                _ => Suggestion::Nothing,
            }
        }
    }
}

/// What is suggested for each ending, confirmed or not.
pub(super) fn suggestions<'a>(
    choices: &'a Choices,
    offers: &Offers,
    records: &'a Records,
) -> BTreeMap<&'a str, Suggestion> {
    let endings = choices.endings.iter().enumerate();
    endings
        .map(|(index, ending)| {
            let arrivals = arrivals(index, ending, choices).into_iter();
            let ways = arrivals.flat_map(|a| ways(a.from, a.exit, choices, offers, records));
            (ending.id.as_str(), suggestion(&ways.collect::<Vec<_>>()))
        })
        .collect()
}

fn term(meaning: Meaning) -> String {
    format!("{} ({})", meaning.as_str(), meaning.words())
}

/// Endings that a version would save as "not stated".
pub(super) fn unconfirmed(
    choices: &Choices,
    offers: &Offers,
    records: &Records,
) -> Vec<Diagnostic> {
    let suggested = suggestions(choices, offers, records);
    let endings = choices.endings.iter().enumerate();
    endings
        .filter(|(_, ending)| ending.meaning.is_none())
        .map(|(index, ending)| {
            let id = &ending.id;
            let proposal = match &suggested[id.as_str()] {
                Suggestion::One(meaning) => {
                    format!("The results that lead there suggest {}.", term(*meaning))
                }
                Suggestion::Open(why) => why.clone(),
                Suggestion::Nothing => "The results that lead there suggest none.".to_owned(),
            };
            warning(
                "procedure.ending.meaning-not-confirmed",
                &format!("/endings/{index}"),
                format!("Nobody has confirmed what {id} means for the applicant, so this version does not state it. {proposal}"),
                &format!(
                    "Set meaning (what this ending means) to one of {}.",
                    located::listed(Meaning::ALL.map(term))
                ),
            )
        })
        .collect()
}

/// A result that says something else than the ending it leads to, and an
/// ending after which nobody has the work of telling the applicant.
fn meanings(
    (index, ending): (usize, &Ending),
    arrivals: &[Arrival],
    shared: bool,
    choices: &Choices,
    offers: &Offers,
    records: &Records,
) -> Vec<Diagnostic> {
    let ways = arrivals
        .iter()
        .map(|a| ways(a.from, a.exit, choices, offers, records))
        .collect::<Vec<_>>();
    let proposed = match suggestion(&ways.iter().flatten().cloned().collect::<Vec<_>>()) {
        Suggestion::One(meaning) => Some(meaning),
        _ => None,
    };
    let Some(meaning) = ending.meaning.or(proposed) else {
        return Vec::new();
    };
    let id = &ending.id;
    let says = match ending.meaning {
        Some(_) => format!("says {}", term(meaning)),
        None => format!("would say {}", term(meaning)),
    };
    let mut found = Vec::new();
    // "Something else" can be right for results that differ among themselves.
    let comparable = meaning != Meaning::Other || proposed.is_some();
    for (arrival, ways) in arrivals.iter().zip(&ways).filter(|_| comparable) {
        // The warning about a shared ending already says what to do here.
        if shared && arrival.awaited(choices).is_some() {
            continue;
        }
        let differs = ways
            .iter()
            .filter(|way| !way.fits(meaning))
            .filter_map(|way| {
                let result = result_of(way.exit, way.from, choices, offers);
                let fits = term(way.says?);
                let earlier = located::listed(way.earlier.iter().map(|m| term(*m)));
                let after = match way.earlier.len() {
                    0 => String::new(),
                    _ => format!(" after an earlier decision that fits {earlier}"),
                };
                Some(format!(
                    "The {result} leads to {id}, which {says}. It fits {fits}{after}."
                ))
            })
            .collect::<BTreeSet<_>>();
        if !differs.is_empty() {
            found.push(warning(
                "procedure.ending.meaning-differs",
                &arrival.path,
                differs.into_iter().collect::<Vec<_>>().join(" "),
                "Give this result an ending of its own, or correct meaning (what this ending means).",
            ));
        }
    }
    // The words of the remaining work are the author's own and are not judged.
    let told = !matches!(meaning, Meaning::Refused | Meaning::ClosedWithoutDecision)
        || ending.follow_up.is_some()
        || told_by(choices, offers).contains_key(id.as_str());
    // Without an answer in time, the missing office is already pointed out.
    if !told && arrivals.iter().all(|a| a.awaited(choices).is_none()) {
        found.push(warning(
            "procedure.ending.applicant-not-told",
            &format!("/endings/{index}"),
            format!("{id} {says}, and no office has the work of telling the applicant."),
            "Add followUp (an office with the work of telling the applicant) to this ending. That work stays open until somebody closes it. If an activity already tells the applicant, ask its implementer to declare that, or keep this.",
        ));
    }
    found
}

/// A check that an office could not do decided nothing. It must not grant or
/// refuse by accident, so the owner is asked, even about a confirmed meaning.
fn not_checked(
    ending: &Ending,
    arrivals: &[Arrival],
    choices: &Choices,
    offers: &Offers,
    offices: &BTreeMap<LocalId, Office>,
    records: &Records,
) -> Vec<Diagnostic> {
    let Some(meaning @ (Meaning::Granted | Meaning::Refused)) = ending.meaning else {
        return Vec::new();
    };
    let unable = |way: &Way| {
        let asked = choices.placements.iter().find(|p| p.id == way.from)?;
        let own = asked.ask.is_some() && way.exit == COULD_NOT_DO;
        own.then_some(asked.office.as_ref()?.clone())
    };
    let mut found = Vec::new();
    for arrival in arrivals {
        let ways = ways(arrival.from, arrival.exit, choices, offers, records);
        for id in ways.iter().filter_map(unable).collect::<BTreeSet<_>>() {
            let office = offices.get(&id).map_or(id.as_str(), |o| o.label.as_str());
            let mut caution = warning(
                "procedure.ending.not-checked",
                &arrival.path,
                format!(
                    "If {office} cannot do this check, the case ends as {}. Is that intended?",
                    meaning.as_str()
                ),
                "Give this result an ending of its own, or a next step that settles the question. Keep it if it is intended.",
            );
            caution.related.push(Related {
                file: located::CHOICES.into(),
                line: None,
                column: None,
                path: String::new(),
                message: ending.id.clone(),
            });
            found.push(caution);
        }
    }
    found
}

const CHANGE_HIDDEN: &str = "procedure.ending.refused-change-hidden";
const REQUEST_HIDDEN: &str = "procedure.ending.open-request-hidden";

/// The checker says this about the finished workflow too. The owner has read it
/// about the choices, so the same ending is not named twice.
pub(super) fn said_about_choices(
    finding: &Diagnostic,
    said: &[Diagnostic],
    choices: &Choices,
) -> bool {
    finding.code == crate::definition::UNSETTLED_WORK_HIDDEN
        && choices.endings.iter().enumerate().any(|(index, ending)| {
            finding.path == format!("/workflow/bindings/{}/followUp/resolution", ending.id)
                && said.iter().any(|other| {
                    [CHANGE_HIDDEN, REQUEST_HIDDEN].contains(&other.code.as_str())
                        && other.path == format!("/endings/{index}/followUp/resolution")
                })
        })
}

/// Work that a person closes with a reference. A change that was refused on a
/// way there would be hidden by it, and so would a request that nobody
/// answered. Each such step is named.
fn closed_by_person(
    (index, ending): (usize, &Ending),
    arrivals: &[Arrival],
    choices: &Choices,
    offers: &Offers,
) -> Vec<Diagnostic> {
    if !ending
        .follow_up
        .as_ref()
        .is_some_and(super::Duty::closed_by_person)
    {
        return Vec::new();
    }
    let changes = |from: &str| {
        offered(from, choices, offers)
            .is_some_and(|offer| offer.disposition().is_some() || offer.work.function.is_some())
    };
    let (passed, _) = back(arrivals, choices, |_, _| false);
    let steps = |hidden: &dyn Fn(&str, &str) -> bool| {
        let found = passed.iter().filter(|(from, exit)| hidden(from, exit));
        found
            .map(|(from, _)| named(from, choices, offers))
            .collect::<BTreeSet<_>>()
    };
    let path = format!("/endings/{index}/followUp/resolution");
    let id = &ending.id;
    let mut found = Vec::new();
    let refused = steps(&|from, exit| ![NEXT_EXIT, PENDING_EXIT].contains(&exit) && changes(from));
    if !refused.is_empty() {
        found.push(warning(
            CHANGE_HIDDEN,
            &path,
            format!(
                "A person can close the work of {id} although the change at {} was refused or failed.",
                located::listed(refused)
            ),
            "Give this result an ending of its own, whose work a person cannot close. Keep this if the office checks the change itself.",
        ));
    }
    let unanswered = steps(&|_, exit| exit == PENDING_EXIT);
    if !unanswered.is_empty() {
        found.push(warning(
            REQUEST_HIDDEN,
            &path,
            format!(
                "A person can close the work of {id} although the request at {} got no answer in time and can still be open.",
                located::listed(unanswered)
            ),
            "Give this result an ending of its own, whose work a person cannot close. Keep this if the office looks for the open request itself.",
        ));
    }
    found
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

/// The field that holds the time for the whole procedure.
fn case_limit(limit: TimeLimit) -> &'static str {
    if limit.is_calendar() {
        "/limit"
    } else {
        "/limitSeconds"
    }
}

pub(super) const LONG_ROUTE: &str = "coordinator.wait.longer-than-case";

/// The checker says this about the waits of the finished workflow, and counts
/// them in the same way. The owner sees the steps and can change either time.
pub(super) fn long_route(choices: &Choices, offers: &Offers) -> Option<Diagnostic> {
    let case = choices.time_limit()?;
    let longest_wait = case.least_seconds().saturating_sub(1);
    let mut routes = BTreeMap::<&str, (u64, Vec<usize>)>::new();
    // Each step comes after the steps that lead to it.
    for (index, placement) in choices.placements.iter().enumerate() {
        let joined = choices.joins.iter().filter(|join| join.to == placement.id);
        let before = joined.map(|join| &join.from).chain([&placement.from]);
        let before = before.filter_map(|from| routes.get(from.as_str()));
        let longest = before.max_by_key(|(seconds, _)| *seconds);
        let (mut seconds, mut waits) = longest.cloned().unwrap_or_default();
        let wait = placement.wait().map(TimeLimit::most_seconds);
        if let Some(wait) = wait.filter(|wait| *wait < longest_wait) {
            seconds += u64::from(wait);
            waits.push(index);
        }
        routes.insert(&placement.id, (seconds, waits));
    }
    let (seconds, waits) = routes.into_values().max_by_key(|(seconds, _)| *seconds)?;
    if seconds < u64::from(case.least_seconds()) {
        return None;
    }
    let steps = || {
        waits
            .iter()
            .map(|index| (index, &choices.placements[*index]))
    };
    let whole = match case {
        TimeLimit::Seconds(seconds) => lines::at_least(seconds.into()),
        TimeLimit::Calendar(_) => lines::elapsed(case),
    };
    let names = located::listed(steps().map(|(_, step)| named(&step.id, choices, offers)));
    let mut found = warning(
        LONG_ROUTE,
        case_limit(case),
        format!("The waits on one route can together take up to {}, and the whole procedure has {whole}: {names}. The case then ends before the last wait does.", lines::at_most(seconds)),
        "Give the whole procedure more time, or shorten one of these waits.",
    );
    found.related = steps()
        .map(|(index, step)| Related {
            file: located::CHOICES.into(),
            line: None,
            column: None,
            path: format!(
                "/placements/{index}/{}",
                step.limit.map_or("waitSeconds", |_| "limit")
            ),
            message: step.id.clone(),
        })
        .collect();
    Some(found)
}

pub(super) const LONG_CASE: &str = "coordinator.case.long";

/// The checker says this about the finished workflow. The owner chooses the
/// time, so say it here before anything is saved.
pub(super) fn long_case(choices: &Choices) -> Option<Diagnostic> {
    let limit = choices.time_limit()?;
    if limit.most_seconds() <= crate::follow_check::LONG_FOLLOW_SECONDS {
        return None;
    }
    Some(warning(
        LONG_CASE,
        case_limit(limit),
        "This procedure can stay open for more than 90 days. An upgrade of Coordinator can end the cases that are still open.".into(),
        "Agree with IT how open cases are finished before an upgrade, or give the whole procedure 90 days or less.",
    ))
}

/// A wait that ran out must not look like an answer, and somebody has to look
/// into it. The words of an ending are the author's own and are not judged.
pub(super) fn check(
    choices: &Choices,
    offers: &Offers,
    offices: &BTreeMap<LocalId, Office>,
    records: &Records,
    approvals: &BTreeMap<String, String>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (index, ending) in choices.endings.iter().enumerate() {
        let id = &ending.id;
        let arrivals = arrivals(index, ending, choices);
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
                    format!("Without {awaited} in time from {activity}, the case ends with {id}. These results end there too: {answers}."),
                    "Give this result an ending of its own, so that nobody takes silence for an answer.",
                ));
            }
            if ending.follow_up.is_none() {
                found.push(warning(
                    "procedure.no-answer.no-office",
                    &silent.path,
                    format!("Without {awaited} in time from {activity}, the case ends with {id}, which names no office."),
                    "Add followUp (the office that looks into it) to this ending.",
                ));
            }
        }
        found.extend(not_checked(
            ending, &arrivals, choices, offers, offices, records,
        ));
        found.extend(closed_by_person(
            (index, ending),
            &arrivals,
            choices,
            offers,
        ));
        let shared = !answers.is_empty();
        found.extend(meanings(
            (index, ending),
            &arrivals,
            shared,
            choices,
            offers,
            records,
        ));
    }
    found.extend(late(choices, offers, offices));
    found.extend(approval_not_said(choices, offers));
    found.extend(approval_used_again(choices, offers, approvals));
    found.extend(answers_not_shown(choices, offers, offices));
    found
}

/// The ending of a case in which this step got no answer in time.
fn silent_ending<'a>(id: &str, choices: &'a Choices) -> Option<&'a Ending> {
    let leaves = |from: &str, exit: &str| from == id && exit == PENDING_EXIT;
    let joined = choices.joins.iter().find(|j| leaves(&j.from, &j.exit));
    choices
        .endings
        .iter()
        .find(|end| leaves(&end.from, &end.exit) || joined.is_some_and(|j| j.to == end.id))
}

fn work_left<'a>(ending: &'a Ending, offices: &'a BTreeMap<LocalId, Office>) -> WorkLeft<'a> {
    match &ending.follow_up {
        Some(next) => WorkLeft::With {
            office: offices
                .get(&next.office)
                .map_or(next.office.as_str(), |office| office.label.as_str()),
            work: next.work.as_str(),
        },
        None => WorkLeft::Nobody,
    }
}

/// The work after a case that closed because this activity was late. An
/// activity in more than one place can lead to more than one ending.
pub(super) fn left_when_late<'a>(
    offer: &str,
    choices: &'a Choices,
    offices: &'a BTreeMap<LocalId, Office>,
) -> WorkLeft<'a> {
    let mut placed = choices.placements.iter().filter(|p| p.offer == offer);
    let (Some(step), None) = (placed.next(), placed.next()) else {
        return WorkLeft::Unknown;
    };
    silent_ending(&step.id, choices).map_or(WorkLeft::Unknown, |end| work_left(end, offices))
}

/// Each question of the owner that can stay open while its case closes, and
/// each one that waits for an office without telling anybody. The report says
/// what a late office means for the work of a service, where the owner has no
/// choice.
fn late(
    choices: &Choices,
    offers: &Offers,
    offices: &BTreeMap<LocalId, Office>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (index, placement) in choices.placements.iter().enumerate() {
        let id = placement.id.as_str();
        let who = named(id, choices, offers);
        if placement.keeps_waiting() {
            if placement.told().is_none() {
                found.push(warning(
                    "procedure.late.nobody-told",
                    &format!("/placements/{index}/whenLate"),
                    format!("{} {who} waits until the case ends.", lines::NOBODY_TOLD),
                    "Set tell (the office that gets the notice) and reminderAfterSeconds (the time until the notice). Keep it if it is intended.",
                ));
            }
            continue;
        }
        let own = placement.ask.is_some();
        let Some(wait) = placement.wait().filter(|_| own) else {
            continue;
        };
        let member = if wait.is_calendar() {
            "limit"
        } else {
            "waitSeconds"
        };
        if let Some(ending) = silent_ending(id, choices) {
            found.push(warning(
                "procedure.late.closes-case",
                &format!("/placements/{index}/{member}"),
                format!(
                    "If {who} gets no answer within {}, the case ends with {}. {}",
                    lines::elapsed(wait),
                    ending.id,
                    lines::case_closes(work_left(ending, offices))
                ),
                "Allow more time, or choose keep-waiting (keep the case open) in whenLate (what happens when this step is late). Keep it if it is intended.",
            ));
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
/// readings can still hold the version that the office was asked about, and
/// some routes can lead through two questions about one reading.
fn asked_again(
    index: usize,
    choices: &Choices,
    offers: &Offers,
    sources: &BTreeMap<String, Vec<SourceChoice>>,
    reads: &BTreeMap<&str, ReadTarget<'_>>,
    offices: &BTreeMap<LocalId, Office>,
) -> Option<Diagnostic> {
    let placement = &choices.placements[index];
    let requested = asked(placement, offers, sources)?;
    let target = reads.get(requested.read);
    let before = upstream(&placement.id, choices);
    let (first, same_read) = choices.placements.iter().find_map(|p| {
        let earlier = asked(p, offers, sources)
            .filter(|earlier| before.contains(p.id.as_str()) && earlier.alike(&requested))?;
        let same_read = earlier.read == requested.read;
        let same_record = target.is_some() && reads.get(earlier.read) == target;
        (same_read || same_record).then_some((p, same_read))
    })?;
    let office = located::office(placement.office.as_ref()?, offices);
    if same_read {
        return Some(warning(
            ASKED_AGAIN,
            &format!("/placements/{index}/office"),
            format!(
                "{} asks the office {office} about the same version as {}, under the same policy. In a case that passes both, the request is refused and the case stops.",
                named(&placement.id, choices, offers),
                named(&first.id, choices, offers),
            ),
            "Choose another office for the later request, or keep this one if no case can pass both.",
        ));
    }
    Some(warning(
        ASKED_AGAIN,
        &format!("/placements/{index}/office"),
        format!(
            "{} asks the office {office} again under the same policy as {}. Without a newer version of the record by then, the request is refused and the case stops.",
            named(&placement.id, choices, offers),
            named(&first.id, choices, offers),
        ),
        "Choose another office for the later request, or keep this one if a newer version always comes first.",
    ))
}

/// Answers that a decision shows although their question was about other
/// information: another record, or the same one as another step supplied it.
/// Two readings of one record have a finding of their own.
fn answers_elsewhere(
    index: usize,
    choices: &Choices,
    offers: &Offers,
    sources: &BTreeMap<String, Vec<SourceChoice>>,
    reads: &BTreeMap<&str, ReadTarget<'_>>,
) -> Vec<Diagnostic> {
    let placement = &choices.placements[index];
    let Some(decided) = subject_from(placement, offers, sources) else {
        return Vec::new();
    };
    let shown = shown(&placement.id, choices, offers);
    let chosen = sources.get(&placement.id).into_iter().flatten();
    let chosen = chosen.map(|source| source.from.as_str());
    let answered = chosen.filter(|id| shown.iter().any(|answer| answer.from.contains(id)));
    let place = |id: &str| match id {
        "start" => "the start".to_owned(),
        id => named(id, choices, offers),
    };
    let mut found = Vec::new();
    for visit in answered.collect::<BTreeSet<_>>() {
        let question = choices.placements.iter().find(|p| p.id == visit);
        let about = question.and_then(|question| subject_from(question, offers, sources));
        let Some(about) = about.filter(|about| *about != decided) else {
            continue;
        };
        if reads.contains_key(about) && reads.get(about) == reads.get(decided) {
            continue;
        }
        found.push(warning(
            "procedure.decision.answer-about-other-information",
            &format!("/placements/{index}"),
            format!(
                "{} decides on the information from {}, but shows the answer to {}, which is about the information from {}.",
                named(&placement.id, choices, offers),
                place(decided),
                named(visit, choices, offers),
                place(about),
            ),
            "Let the question and the decision use the same information, or keep this if the answer also holds for what the office decides on.",
        ));
    }
    found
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
    repeated: &[Repeated],
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    let uses = |id: &str, read: &str| {
        let mut chosen = sources.get(id).into_iter().flatten();
        chosen.any(|source| source.from == read)
    };
    for (index, placement) in choices.placements.iter().enumerate() {
        // A problem of the draft already says that no case could ask here.
        if repeated.iter().all(|problem| problem.placement != index) {
            found.extend(asked_again(index, choices, offers, sources, reads, offices));
        }
        found.extend(answers_elsewhere(index, choices, offers, sources, reads));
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

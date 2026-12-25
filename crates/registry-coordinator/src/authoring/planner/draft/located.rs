// SPDX-License-Identifier: Apache-2.0
//! Say where a mistake was written and what to write instead. A message lists
//! what is accepted and names fields and activities. It never repeats a value.
use super::{
    super::question::{Ask, Purpose, CLOSED_EXIT},
    joins::name,
    Choices, InstalledOffer, Offers, Release, CHANGES_REQUESTED_EXIT, CORRECTION_OVERDUE_EXIT,
    NEXT_EXIT, PENDING_EXIT,
};
use crate::authoring::{activities::CLOSED_STATUSES, procedure::packs::Office};
use crate::{CoordinatorError, Result};
use registry_platform_yaml::{EnvelopeRule, Expect, FormatSpec, LocalId, Reader};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) const CHOICES: &str = "choices.json";

const INPUT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "ProcedureAuthoringInput",
    envelope: EnvelopeRule::Exempt {
        reason: "a command input that is never installed or packaged",
    },
    removed_keys: &[],
};

/// Read one of the JSON files an owner writes for `author`.
pub(super) fn read<T: DeserializeOwned>(file: &str, bytes: &[u8]) -> Result<T> {
    Reader::new(file)
        .with_hook(&mut registry_platform_config::AuthoredExpressions)
        .decode(bytes, &Expect::one(&INPUT_FORMAT))
        .map(|decoded| decoded.value)
        .map_err(CoordinatorError::from_report)
}

/// Refuse one entry of the choices.
pub(super) fn misplaced(
    path: impl Into<String>,
    message: impl Into<String>,
    action: impl Into<String>,
) -> CoordinatorError {
    CoordinatorError::new("procedure.draft", message)
        .at(CHOICES, path)
        .suggest(action)
}

/// The activity as the owner sees it in the list of installed work.
pub(super) fn named(id: &str, choices: &Choices, offers: &Offers) -> String {
    match name(id, choices, offers) {
        label if label == id => id.to_owned(),
        label => format!("{id} ({label})"),
    }
}

pub(super) fn listed(names: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    let mut list = String::new();
    for name in names {
        if !list.is_empty() {
            list.push_str(", ");
        }
        list.push_str(name.as_ref());
    }
    list
}

/// Results that the planner names itself, in words. A service names its own.
pub(super) const RESULTS: [(&str, &str); 7] = [
    (NEXT_EXIT, "Done"),
    (PENDING_EXIT, "No answer in time"),
    (CORRECTION_OVERDUE_EXIT, "No correction in time"),
    (CLOSED_EXIT, "Closed without an answer"),
    (CLOSED_STATUSES[0], "Cancelled"),
    (CLOSED_STATUSES[1], "Replaced by a newer request"),
    (
        super::examples::DEADLINE_RESULT,
        "Procedure deadline reached",
    ),
];

/// The words for a result, from its service or from the planner.
fn words_for<'a>(exit: &str, offer: Option<&'a InstalledOffer>) -> Option<&'a str> {
    let ask = offer.and_then(InstalledOffer::ask);
    let label = ask.as_ref().and_then(|ask| ask.label(exit));
    label.or_else(|| {
        // A provider may use one of these names for a result of its own.
        let own = offer.is_some_and(|offer| offer.exits.iter().any(|own| own == exit));
        let closed = ask.is_some_and(|ask| ask.closed().contains(&exit));
        let planned = closed || matches!(exit, NEXT_EXIT | PENDING_EXIT);
        let mut words = RESULTS.iter().filter(|_| planned || !own);
        words.find(|(id, _)| *id == exit).map(|(_, words)| *words)
    })
}

/// A result with its words. A finding of a table, or another result that the
/// service only names by its value, stays as it is.
pub(super) fn worded(exit: &str, offer: Option<&InstalledOffer>) -> String {
    match words_for(exit, offer) {
        Some(words) if words != exit => format!("{exit} ({words})"),
        _ => exit.to_owned(),
    }
}

/// The name of each result an activity can have, for a list or a drawing.
/// A value without words is written as words.
pub(super) fn exit_labels(offer: &InstalledOffer) -> BTreeMap<String, String> {
    let returns = |ask: Ask| {
        ask.purpose == Purpose::Approval && ask.results().any(|id| id == CHANGES_REQUESTED_EXIT)
    };
    let overdue = offer.ask().is_some_and(returns);
    let overdue = overdue.then_some(CORRECTION_OVERDUE_EXIT);
    let exits = offer.exits.iter().map(String::as_str).chain(overdue);
    exits
        .map(|exit| {
            let label = words_for(exit, Some(offer)).map_or_else(|| in_words(exit), str::to_owned);
            (exit.to_owned(), label)
        })
        .collect()
}

/// An identifier without a name of its own, written as words.
fn in_words(id: &str) -> String {
    let mut words = id.replace(['-', '_'], " ");
    words[..1].make_ascii_uppercase();
    words
}

/// The name of everything that the report can say an activity lacks: each
/// role it needs, and the result that has to come before it.
pub(super) fn needs(offer: &InstalledOffer, offers: &Offers) -> Result<BTreeMap<String, String>> {
    let mut needs = BTreeMap::new();
    for fact in offer.facts() {
        let title = offer.contract(fact)?["title"].as_str();
        let label = title.map_or_else(|| in_words(fact.1.as_str()), str::to_owned);
        needs.insert(offer.fact_name(fact), label);
    }
    let earlier = |id: &str| offers.get(&format!("{}.{id}", offer.alias));
    let disposition = offer
        .disposition()
        .map(|disp| (&disp.decision, disp.on_decision.as_str()));
    let order = offer.needed_decision();
    let order = order.map(|needed| (needed.decision, needed.on_decision));
    if let Some((id, result)) = disposition.or(order) {
        let decision = earlier(id.as_str());
        let label = decision.map_or(id.as_str(), |offer| offer.work.label.as_str());
        let words = words_for(result, decision).unwrap_or(result);
        needs.insert(
            format!("{id}.{result}"),
            format!("The result \"{words}\" of \"{label}\""),
        );
    }
    if let Some(after) = offer.after() {
        let label = earlier(after.as_str()).map_or(after.as_str(), |o| o.work.label.as_str());
        needs.insert(
            format!("{after}.{NEXT_EXIT}"),
            format!("\"{label}\" just before it"),
        );
    }
    Ok(needs)
}

/// Whether an activity, or the start, has one result and so needs no name for it.
pub(super) fn only_result(offer: Option<&InstalledOffer>) -> bool {
    offer.is_none_or(|offer| offer.exits.len() == 1)
}

/// A result of this activity, as part of a sentence.
pub(super) fn result_of(exit: &str, from: &str, choices: &Choices, offers: &Offers) -> String {
    let source = named(from, choices, offers);
    match offered(from, choices, offers) {
        offer if only_result(offer) => format!("result of {source}"),
        offer => format!("result {} of {source}", worded(exit, offer)),
    }
}

/// Members of the choices that a text names. The words for the owner follow in
/// parentheses, because they differ with the sentence.
pub(super) const MEMBERS: [&str; 22] = [
    "afterSeconds",
    "ask",
    "comparisonReads",
    "confirmation.receipt",
    "deadlineFollowUp",
    "followUp",
    "limit",
    "limitSeconds",
    "lostReply",
    "meaning",
    "observations",
    "observedAfterSeconds",
    "offer",
    "output",
    "pending",
    "refusalCode",
    "reminder",
    "reminderAfterSeconds",
    "sources",
    "tell",
    "waitSeconds",
    "whenLate",
];

/// A member of an example with its words, as a text names it.
pub(super) fn member(name: &str) -> String {
    let words = match name {
        "lostReply" => "the reply that gets lost",
        "observations" => "the codes that the service reports",
        "output" => "the information that this step returns",
        "pending" => "the number of reports before the final one",
        "refusalCode" => "the reason for the refusal",
        _ => return name.to_owned(),
    };
    format!("{name} ({words})")
}

/// The installed work of an activity in the choices.
pub(super) fn offered<'a>(
    id: &str,
    choices: &Choices,
    offers: &'a Offers<'a>,
) -> Option<&'a InstalledOffer<'a>> {
    let placement = choices.placements.iter().find(|p| p.id == id)?;
    offers.get(&placement.offer)
}

/// An office with its name in this installation.
pub(super) fn office(id: &LocalId, offices: &BTreeMap<LocalId, Office>) -> String {
    match offices.get(id) {
        Some(office) => format!("{id} ({})", office.label),
        None => id.to_string(),
    }
}

/// The results that a route can start from, in the order of the service.
pub(super) fn results<'a>(from: &str, choices: &Choices, offers: &'a Offers) -> Vec<&'a str> {
    if from == "start" {
        return vec![NEXT_EXIT];
    }
    let Some(placement) = choices.placements.iter().find(|p| p.id == from) else {
        return Vec::new();
    };
    let exits = offers.get(&placement.offer).map(|offer| &offer.exits);
    exits
        .into_iter()
        .flatten()
        .map(|exit| match exit.as_str() {
            CHANGES_REQUESTED_EXIT if placement.correction_wait_seconds.is_some() => {
                CORRECTION_OVERDUE_EXIT
            }
            exit => exit,
        })
        .collect()
}

/// Give each finding in the owner's file the line and column of its field.
pub(super) fn on_disk(file: &str, text: &[u8], mut error: CoordinatorError) -> CoordinatorError {
    if let Ok(Some(document)) = Reader::new(file).scan(text) {
        let mut report = error.report();
        for finding in report.diagnostics_mut() {
            let Some(source) = finding.source.as_mut().filter(|s| s.file == file) else {
                continue;
            };
            let path = super::examples::owner_pointer(&finding.path).unwrap_or(&finding.path);
            if let Some(node) = document.pointer(path) {
                source.line = Some(node.span.start.line);
                source.column = Some(node.span.start.column);
            }
        }
        error.diagnostics = report.into_diagnostics().into();
    }
    error
}

/// The planner numbers activities in route order. Point at the entry that the
/// owner wrote, or at its binding when only the saved draft is left.
pub(super) fn in_choices(
    project: &Release,
    choices: &Choices,
    mut error: CoordinatorError,
) -> CoordinatorError {
    if error
        .file
        .as_deref()
        .is_none_or(|f| f.as_os_str() != CHOICES)
    {
        return error;
    }
    let field = error.field.clone().unwrap_or_default();
    let mut parts = field.splitn(4, '/').skip(1);
    let list = parts.next().unwrap_or_default();
    let index = parts.next().and_then(|n| n.parse::<usize>().ok());
    let id = index.and_then(|index| match list {
        "placements" => choices.placements.get(index).map(|p| p.id.as_str()),
        "endings" => choices.endings.get(index).map(|end| end.id.as_str()),
        _ => None,
    });
    let Ok(Some(text)) = project.read_optional(CHOICES) else {
        return match id {
            Some(id) => error.at("draft/workflow.yaml", format!("/workflow/bindings/{id}")),
            None => error.at("draft/workflow.yaml", ""),
        };
    };
    if let (Some(id), Some(index), Ok(Some(document))) =
        (id, index, Reader::new(CHOICES).scan(&text))
    {
        let written = document.to_json_value();
        let entries = written[list].as_array().map_or(&[][..], Vec::as_slice);
        // A repeated identifier is a mistake at its second entry.
        if entries.get(index).is_none_or(|entry| entry["id"] != id) {
            if let Some(place) = entries.iter().position(|entry| entry["id"] == id) {
                let rest = parts.next().map(|rest| format!("/{rest}"));
                error.field = Some(format!("/{list}/{place}{}", rest.unwrap_or_default()).into());
            }
        }
    }
    on_disk(CHOICES, &text, error)
}

/// The first place where two versions of a document differ.
pub(super) fn difference(left: &Value, right: &Value) -> Option<String> {
    if left == right {
        return None;
    }
    let inner = match (left, right) {
        (Value::Object(left), Value::Object(right)) => left
            .keys()
            .chain(right.keys())
            .find(|key| left.get(*key) != right.get(*key))
            .map(|key| {
                let name = registry_platform_yaml::escape_pointer_segment(key);
                let both = left.get(key).zip(right.get(key));
                let inner = both.and_then(|(left, right)| difference(left, right));
                format!("/{name}{}", inner.unwrap_or_default())
            }),
        (Value::Array(left), Value::Array(right)) if left.len() == right.len() => left
            .iter()
            .zip(right)
            .enumerate()
            .find_map(|(n, (left, right))| Some(format!("/{n}{}", difference(left, right)?))),
        _ => None,
    };
    Some(inner.unwrap_or_default())
}

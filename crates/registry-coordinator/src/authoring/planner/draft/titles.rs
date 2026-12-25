// SPDX-License-Identifier: Apache-2.0
//! The planner names a step or an ending by its identifier in the choices.
//! The owner of a procedure sees only the titles in the drawing. A JSON report
//! says those, and lists the identifiers beside the text. The terminal says the
//! titles with each identifier in brackets behind its title, for someone who
//! edits the choices file. The texts themselves keep the identifiers, and one
//! place then covers every message.
use super::{
    diagram,
    joins::name,
    located::{MEMBERS, RESULTS},
    valid_id, Choices, Installation, Offers, WhenLate,
};
use crate::{definition::Meaning, CoordinatorError, Result};
use registry_platform_yaml::{Diagnostic, Related};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Where an answer of `author` puts the identifier of a title.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Identifiers {
    /// In `related`, for a program.
    Beside,
    /// In brackets behind the title, for a terminal.
    Behind,
}

#[derive(Default)]
pub(in super::super) struct Titles {
    /// Each identifier with the name of its service and its title.
    steps: BTreeMap<String, (String, String)>,
    /// Each result, meaning, office and service activity with its words. A result can be
    /// an ordinary word, so it counts only when these words follow it.
    words: BTreeSet<(String, String)>,
}

impl Titles {
    pub(super) fn of(choices: &Choices, offers: &Offers, installation: &Installation) -> Self {
        let titles = diagram::labels(choices, offers);
        let steps = choices.placements.iter().map(|p| &p.id);
        let ids = steps.chain(choices.endings.iter().map(|end| &end.id));
        // Any other identifier is refused and can be a word of the text.
        let ids = ids.filter(|id| valid_id(id, "work-") || valid_id(id, "end-"));
        let entry = |id: &String| {
            let service = name(id, choices, offers).to_owned();
            (id.clone(), (service, titles[id].clone()))
        };
        let pair = |id: &str, words: &str| (id.to_owned(), words.to_owned());
        // A text can name a decision that the procedure does not have yet.
        let asks = offers.values().filter_map(|offer| offer.ask());
        let offices = installation.work_lists.iter();
        Self {
            steps: ids.map(entry).collect(),
            words: RESULTS
                .iter()
                .map(|(id, words)| pair(id, words))
                .chain(Meaning::ALL.map(|m| pair(m.as_str(), m.words())))
                .chain(WhenLate::WORDS.map(|(id, words)| pair(id, words)))
                .chain(
                    asks.flat_map(|ask| {
                        ask.labels().map(|(id, l)| pair(id, l)).collect::<Vec<_>>()
                    }),
                )
                .chain(offices.map(|(id, office)| pair(id.as_str(), &office.label)))
                .chain(offers.iter().map(|(id, offer)| pair(id, &offer.work.label)))
                .collect(),
        }
    }

    /// What stands for this word and the rest of the text after its name.
    fn title<'a>(&self, word: &str, rest: &'a str) -> Option<(String, &'a str)> {
        if MEMBERS.contains(&word) {
            let (words, after) = rest.strip_prefix(" (")?.split_once(')')?;
            return Some((words.to_owned(), after));
        }
        let quoted = |title: &str| format!("\"{title}\"");
        if let Some((service, title)) = self.steps.get(word) {
            // A checked workflow holds the title, and no name of the service.
            let mut names = [service, title].into_iter();
            let after = names.find_map(|name| rest.strip_prefix(&format!(" ({name})")));
            return Some((quoted(title), after.unwrap_or(rest)));
        }
        let mut same = self.words.iter().filter(|(id, _)| id == word);
        same.find_map(|(_, words)| {
            let after = rest.strip_prefix(&format!(" ({words})"))?;
            Some((quoted(words), after))
        })
    }

    /// Replace each identifier, with the name that may follow it. An office,
    /// an example or a service whose own name looks like the identifier of a
    /// step is replaced too, and `related` then lists one step too many.
    fn say(&self, mut rest: &str, place: Identifiers, named: &mut Vec<Related>) -> String {
        let mut said = String::new();
        while !rest.is_empty() {
            let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
            // A point inside a word joins a service to its activity.
            let ends = |(at, c): (usize, char)| {
                let joins = c == '.' && at > 0 && rest[at + 1..].starts_with(part);
                !part(c) && !joins
            };
            let end = rest.char_indices().find(|place| ends(*place));
            let end = end.map_or(rest.len(), |(at, _)| at);
            let (word, after) = rest.split_at(end);
            rest = after;
            if let Some((title, after)) = self.title(word, rest) {
                said.push_str(&title);
                rest = after;
                if place == Identifiers::Behind {
                    said.push_str(&format!(" ({word})"));
                } else if named.iter().all(|place| place.message != word) {
                    named.push(Related {
                        file: super::located::CHOICES.into(),
                        line: None,
                        column: None,
                        path: String::new(),
                        message: word.into(),
                    });
                }
            } else {
                said.push_str(word);
            }
            let next = rest.find(part).unwrap_or(rest.len());
            said.push_str(&rest[..next]);
            rest = &rest[next..];
        }
        said
    }

    /// Say the titles in these findings.
    pub fn name(&self, findings: &mut [Diagnostic], place: Identifiers) {
        for finding in findings {
            let named = &mut finding.related;
            finding.message = self.say(&finding.message, place, named);
            finding.suggested_action = self.say(&finding.suggested_action, place, named);
        }
    }

    /// Say the titles in what `author` answers, a report or a refusal.
    pub fn apply(&self, answer: Result<Value>, place: Identifiers) -> Result<Value> {
        let mut report = answer.map_err(|mut error| {
            let mut report = error.report();
            self.name(report.diagnostics_mut(), place);
            let mut said = CoordinatorError::from_report(report).with_exit(error.exit_code);
            said.refusal_detail = error.refusal_detail.take();
            said
        })?;
        for list in ["diagnostics", "problems"] {
            let entries = report.get_mut(list).and_then(Value::as_array_mut);
            for entry in entries.into_iter().flatten() {
                // A warning from an installed service can name places of its own.
                let named = entry.get("related").cloned().unwrap_or(json!([]));
                let mut named = serde_json::from_value(named)
                    .map_err(|_| super::refusal("The report could not name its steps."))?;
                for member in ["message", "suggestedAction"] {
                    let text = entry[member].as_str().unwrap_or_default();
                    entry[member] = json!(self.say(text, place, &mut named));
                }
                if !named.is_empty() {
                    entry["related"] = json!(named);
                }
            }
        }
        Ok(report)
    }
}

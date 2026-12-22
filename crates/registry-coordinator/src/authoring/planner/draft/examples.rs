// SPDX-License-Identifier: Apache-2.0
//! Translate an owner's synthetic fields and independent predictions into
//! regular fixtures. Only the native event mapper and simulator decide a path.
mod asked;
mod called;
mod disposed;
mod recorded;
mod restore;
use super::super::super::procedure::Timeout;
use super::super::question::{Purpose, CHANGES_REQUESTED_EXIT};
use super::super::record_read::RECORD_ID;
use super::super::{AuthoredMapping, Member};
use super::{
    located::{self, listed, named, on_disk, result_of, worded},
    refusal,
    rehearsal::Candidate,
    Choices, Files, InstalledOffer, Offers, Placement, Release, Starts, CORRECTION_OVERDUE_EXIT,
    PENDING_EXIT,
};
use crate::{
    definition::{valid_field_name, RevisionStatuses},
    CoordinatorError, Result,
};
use registry_platform_yaml::{LocalId, Report};
pub(super) use restore::restore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The owner's prediction that the whole procedure ends while this decision is
/// still open. It is not a result of the decision, so it covers none.
pub(super) const DEADLINE_RESULT: &str = "procedure-deadline";

const COLLECTION: &str = "examples.json";

type Values = BTreeMap<String, String>;
pub(super) type Events = BTreeMap<String, Values>;

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Example {
    pub(in crate::authoring::planner::draft) id: LocalId,
    /// Independent raw event samples keyed by the selected installed start.
    pub(super) events: Events,
    /// The owner's prediction after the event has been mapped.
    start: Values,
    pub(super) reads: Vec<Prediction>,
    /// Samples for activities that the predicted route no longer reaches.
    /// They supply no reply and count for nothing until the owner predicts
    /// such a route again.
    #[serde(rename = "comparisonReads", skip_serializing_if = "Option::is_none")]
    pub(super) comparison_reads: Option<Vec<Prediction>>,
    /// Absent only when the whole procedure reaches its deadline first.
    #[serde(skip_serializing_if = "Option::is_none")]
    ending: Option<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    office: Option<LocalId>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Prediction {
    pub(super) id: LocalId,
    query: Values,
    pub(super) result: LocalId,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<Values>,
    #[serde(rename = "refusalCode", skip_serializing_if = "Option::is_none")]
    refusal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    echo: Option<Values>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observations: Option<Values>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<Response>,
    /// Omit when the office is expected to settle before a notice is due.
    #[serde(skip_serializing_if = "Option::is_none")]
    reminder: Option<crate::scenarios::ReminderStatus>,
    /// The first reply was lost and the same request was sent again. The rest
    /// of this entry describes the reply to the repeated request.
    #[serde(
        default,
        rename = "lostReply",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub(super) lost_reply: bool,
    /// Register observation after a changes-requested decision on this record read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) revision: Option<RevisionSample>,
}

/// The register observation after a changes-requested decision.
/// `afterSeconds` is measured from that changes-requested decision.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RevisionSample {
    /// Register lifecycle status (`submitted`, `draft`, or `withdrawn`).
    /// Omit when checking the unchanged prior revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) status: Option<RevisionStatus>,
    /// Seconds after the changes-requested decision when the revision was
    /// submitted (for `submitted`) or observed (for unchanged, `draft`, or `withdrawn`).
    pub(super) after_seconds: Timeout,
    /// Optional seconds after the changes-requested decision when the read
    /// observed the register, when later than `afterSeconds`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) observed_after_seconds: Option<Timeout>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RevisionStatus {
    Submitted,
    Draft,
    Withdrawn,
}

impl RevisionStatus {
    /// The register's code for this state, if it has one.
    pub(super) fn code(self, statuses: &RevisionStatuses) -> Option<&str> {
        match self {
            Self::Submitted => Some(&statuses.submitted),
            Self::Draft => statuses.draft.as_deref(),
            Self::Withdrawn => statuses.withdrawn.as_deref(),
        }
    }
}

/// The status an office records in an example, and how long after the request.
/// The owner predicts separately whether the procedure still waits by then.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Response {
    status: LocalId,
    after_seconds: Timeout,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collection {
    project: Identity,
    examples: Vec<Example>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    id: LocalId,
    label: registry_platform_yaml::DisplayText,
}

/// Refuse one member of an example. Its path is relative until the caller
/// adds the example, the activity and the file.
fn wrong(
    member: impl Into<String>,
    message: impl Into<String>,
    action: impl Into<String>,
) -> CoordinatorError {
    let mut error = CoordinatorError::new("procedure.draft", message).suggest(action);
    error.field = Some(member.into().into_boxed_str());
    error
}

// A field name can be shown when it reads as one. Nothing else is repeated.
fn shown_name(name: &str) -> &str {
    let readable = !name.trim().is_empty()
        && name.len() <= 256
        && !name.chars().any(crate::scenarios::unsafe_in_line);
    if readable {
        name
    } else {
        "a name that cannot be shown"
    }
}

/// Every value is one readable line.
fn lines(values: &Values, member: &str) -> Result<()> {
    let bad = values.iter().find(|(_, v)| {
        v.trim().is_empty() || v.len() > 256 || v.chars().any(crate::scenarios::unsafe_in_line)
    });
    match bad {
        None => Ok(()),
        Some((name, _)) => Err(wrong(
            format!(
                "{member}/{}",
                registry_platform_yaml::escape_pointer_segment(name)
            ),
            format!(
                "{} is not one nonblank line of at most 256 bytes.",
                shown_name(name)
            ),
            "Give this field one short line of text.",
        )),
    }
}

/// Exactly these fields, each with one readable line.
fn verify(values: &Values, names: &[&str], member: &str) -> Result<()> {
    let missing = names
        .iter()
        .copied()
        .filter(|name| !values.contains_key(*name));
    let missing = listed(missing);
    let unexpected = values
        .keys()
        .map(String::as_str)
        .filter(|name| !names.contains(name));
    let unexpected = listed(unexpected.map(shown_name));
    let title = member.rsplit('/').next().unwrap_or_default();
    let message = match (missing.is_empty(), unexpected.is_empty()) {
        (true, true) => return lines(values, member),
        (false, true) => format!("{title} is missing {missing}."),
        (true, false) => format!("{title} has the unexpected field {unexpected}."),
        (false, false) => {
            format!("{title} is missing {missing} and has the unexpected field {unexpected}.")
        }
    };
    Err(wrong(
        member,
        message,
        format!(
            "Give exactly these fields in {title}: {}.",
            listed(names.iter().copied())
        ),
    ))
}

/// The fields that differ between a prediction and the prepared request.
fn differing(predicted: &Values, prepared: &Values) -> String {
    let names = predicted.keys().chain(prepared.keys());
    let names = names.filter(|name| predicted.get(*name) != prepared.get(*name));
    listed(names.map(String::as_str).collect::<BTreeSet<_>>())
}

pub(super) fn check_reads(reads: &[Prediction]) -> Result<()> {
    check_reads_inner(reads, false)
}

fn check_reads_inner(reads: &[Prediction], allow_repeat: bool) -> Result<()> {
    if !(1..=64).contains(&reads.len()) {
        return Err(wrong(
            "",
            "This list has no activity, or more than 64.",
            "List the activities of the predicted route in order.",
        ));
    }
    let mut counts = BTreeMap::<&str, usize>::new();
    for (index, read) in reads.iter().enumerate() {
        let visits = counts.entry(read.id.as_str()).or_default();
        *visits += 1;
        read.check(*visits, allow_repeat).map_err(|error| {
            let member = error.field.clone().unwrap_or_default();
            let mut error = error;
            if super::valid_id(read.id.as_str(), "work-") {
                error.message = format!("{}: {}", read.id, error.message);
            }
            error.field = Some(format!("/{index}{member}").into());
            error
        })?;
    }
    Ok(())
}

pub(super) fn validate_collection(examples: &[Example]) -> Result<()> {
    let mut ids = BTreeSet::new();
    if !(1..=64).contains(&examples.len()) {
        return Err(CoordinatorError::new(
            "procedure.draft",
            "The collection has no example, or more than 64.",
        )
        .at(COLLECTION, "/examples")
        .suggest("Supply one to 64 examples covering all endings."));
    }
    for (index, example) in examples.iter().enumerate() {
        let entry = |error| in_collection(index, error);
        let here = |place: &str, error| entry(example.explained(place, None, error));
        if !ids.insert(example.id.as_str()) {
            return Err(entry(example.explained(
                "/id",
                None,
                wrong(
                    "",
                    "Another example has the same identifier.",
                    "Give each example an identifier of its own.",
                ),
            )));
        }
        if example
            .ending
            .as_ref()
            .is_some_and(|ending| !super::valid_id(ending.as_str(), "end-"))
        {
            return Err(here(
                "/ending",
                wrong(
                    "",
                    "This is not the identifier of an ending.",
                    "Use the identifier of an ending in the procedure.",
                ),
            ));
        }
        lines(&example.start, "").map_err(|error| here("/start", error))?;
        check_reads_inner(&example.reads, true).map_err(|error| here("/reads", error))?;
        if example.ending.is_none()
            && example
                .reads
                .last()
                .is_none_or(|read| read.result.as_str() != DEADLINE_RESULT)
        {
            return Err(here("", deadline_ending()));
        }
        if let Some(samples) = &example.comparison_reads {
            check_reads(samples).map_err(|error| here("/comparisonReads", error))?;
            if example.reads.len() + samples.len() > 64
                || samples
                    .iter()
                    .any(|sample| example.reads.iter().any(|read| read.id == sample.id))
            {
                return Err(here("/comparisonReads", refusal("Keep up to 64 samples in an example, with each activity either on the predicted route or in comparisonReads.")));
            }
        }
    }
    Ok(())
}

fn invalid() -> CoordinatorError {
    refusal("Use the selected start, named fields and results of the saved activities. Predict the requests, ending and responsible office.")
}

/// One case that some example has to try before the procedure can be saved.
pub(super) enum Case<'a> {
    /// A combination that a findings table distinguishes. Coverage is per
    /// occurrence, even when two checks use the same service.
    Observations {
        placement: &'a Placement,
        table: &'a super::super::classification::Classification,
        row: &'a super::super::classification::Row,
    },
    /// A result of a decision, also where results lead to the same place.
    Result {
        placement: &'a Placement,
        result: &'a str,
    },
    /// A decision on the version that a correction brought. The first round
    /// alone never runs the repeated activities.
    Corrected(&'a Placement),
    Ending(&'a str),
}

const SECOND_VERSION: &str = "after a correction, with a second version";

impl Case<'_> {
    /// Whether these predictions try the case. Only the inputs of a table are
    /// compared. The compiled Transform determines the finding when the native
    /// simulator runs the fixture.
    fn tried<'p>(&self, reads: impl IntoIterator<Item = &'p Prediction>) -> Result<bool> {
        let mut tried = false;
        for read in reads {
            tried |= match self {
                Self::Observations {
                    placement,
                    table,
                    row,
                } if read.id.as_str() == placement.id => match &read.observations {
                    Some(codes) => meanings(table, codes)? == row.when,
                    None => false,
                },
                Self::Result { placement, result } => {
                    read.id.as_str() == placement.id && read.result.as_str() == *result
                }
                _ => false,
            };
        }
        Ok(tried)
    }

    fn tried_by(&self, example: &Example) -> Result<bool> {
        match self {
            Self::Ending(id) => Ok(example.ending.as_ref().is_some_and(|e| e.as_str() == *id)),
            Self::Corrected(placement) => {
                let reads = example.reads.iter();
                Ok(reads
                    .filter(|read| read.id.as_str() == placement.id)
                    .count()
                    > 1)
            }
            _ => self.tried(&example.reads),
        }
    }

    /// One entry of `requiredCases` in the draft report. An example counts by
    /// its prediction. Saving also runs it.
    pub(super) fn describe(&self, examples: &[Example]) -> Value {
        let covered = examples
            .iter()
            .filter(|example| self.tried_by(example).unwrap_or(false))
            .map(|example| &example.id)
            .collect::<Vec<_>>();
        match self {
            Self::Observations { placement, row, .. } => {
                json!({"kind":"observations","step":placement.id,"observations":row.when,
                    "finding":row.finding,"coveredBy":covered})
            }
            Self::Result { placement, result } => {
                json!({"kind":"result","step":placement.id,"result":result,"coveredBy":covered})
            }
            Self::Corrected(placement) => {
                json!({"kind":"correction","step":placement.id,"label":SECOND_VERSION,"coveredBy":covered})
            }
            Self::Ending(id) => json!({"kind":"ending","step":id,"coveredBy":covered}),
        }
    }
}

fn combinations<'a>(placements: &'a [Placement], offers: &Offers<'a>) -> Result<Vec<Case<'a>>> {
    let mut found = Vec::new();
    for placement in placements {
        let offer = offers.get(placement.selected()).ok_or_else(invalid)?.work;
        if let Some(table) = &offer.classification {
            let rows = table.effective(placement.rule.as_deref())?;
            found.extend(rows.iter().map(|row| Case::Observations {
                placement,
                table,
                row,
            }));
        }
    }
    Ok(found)
}

/// Every case to try, in the order in which saving asks for them.
pub(super) fn required_cases<'a>(
    choices: &'a Choices,
    offers: &'a Offers<'a>,
) -> Result<Vec<Case<'a>>> {
    let mut found = combinations(&choices.placements, offers)?;
    // A shared destination cannot show which results were tried. A decision
    // recorded too late is an example of no decision in time.
    for placement in &choices.placements {
        let installed = offers.get(placement.selected()).ok_or_else(invalid)?;
        if installed
            .ask()
            .is_some_and(|ask| ask.purpose == Purpose::Approval)
        {
            let results = installed.exits.iter();
            found.extend(results.map(|result| Case::Result { placement, result }));
            if placement.correction_wait_seconds.is_some() {
                found.push(Case::Corrected(placement));
            }
        }
    }
    found.extend(choices.endings.iter().map(|end| Case::Ending(&end.id)));
    Ok(found)
}

/// Refuse examples that leave a case untried.
pub(super) fn require_coverage(
    choices: &Choices,
    offers: &Offers,
    examples: &[Example],
) -> Result<()> {
    let reads = examples.iter().flat_map(|example| &example.reads);
    require_rows(&choices.placements, offers, reads)
        .map_err(|error| error.at(COLLECTION, "/examples"))?;
    let mut results = Vec::<(&Placement, Vec<String>)>::new();
    let mut endings = Vec::new();
    for case in required_cases(choices, offers)? {
        let mut tried = false;
        for example in examples {
            tried |= case.tried_by(example)?;
        }
        let (placement, result) = match case {
            _ if tried => continue,
            Case::Observations { .. } => continue,
            Case::Result { placement, result } => {
                (placement, worded(result, offers.get(&placement.offer)))
            }
            Case::Corrected(placement) => (placement, SECOND_VERSION.to_owned()),
            Case::Ending(id) => {
                endings.push(id);
                continue;
            }
        };
        match results.last_mut() {
            Some((last, untried)) if last.id == placement.id => untried.push(result),
            _ => results.push((placement, vec![result])),
        }
    }
    let refused = |message: String, action: &str| {
        let error = CoordinatorError::new("procedure.draft", message);
        Err(error.at(COLLECTION, "/examples").suggest(action))
    };
    if !results.is_empty() {
        let missing = results.iter().map(|(placement, untried)| {
            let label = &offers[placement.selected()].work.label;
            format!("{} ({label}): {}", placement.id, untried.join(", "))
        });
        let missing = missing.collect::<Vec<_>>().join(". At ");
        return refused(
            format!("Try an example of every result of each decision. Still to try at {missing}."),
            "Add one passing example for each of these results, also where results lead to the same place.",
        );
    }
    if !endings.is_empty() {
        return refused(
            format!(
                "The examples do not reach each ending. Still to try: {}.",
                listed(endings)
            ),
            "Try an example that reaches each ending before saving the checked procedure.",
        );
    }
    Ok(())
}

/// The examples that saving would use: the author's file, or the ones that a
/// checked procedure was saved with.
pub(super) fn predicted(project: &Release) -> Result<Option<Vec<Example>>> {
    let Some(text) = project.read_optional(COLLECTION)? else {
        return Ok(None);
    };
    let collection: Collection = located::read(COLLECTION, &text)?;
    // An empty collection is a start, not a mistake.
    if !collection.examples.is_empty() {
        validate_collection(&collection.examples)
            .map_err(|error| on_disk(COLLECTION, &text, error))?;
    }
    Ok(Some(collection.examples))
}

fn meanings(
    table: &super::super::classification::Classification,
    codes: &Values,
) -> Result<BTreeMap<LocalId, LocalId>> {
    if codes.len() != table.observations.len() {
        return Err(invalid());
    }
    let mut meanings = BTreeMap::new();
    for (id, observation) in &table.observations {
        let code = codes.get(id.as_str()).ok_or_else(invalid)?;
        let meaning = observation.codes.get(code).ok_or_else(invalid)?;
        meanings.insert(id.clone(), meaning.clone());
    }
    Ok(meanings)
}

fn require_rows<'a>(
    placements: &[Placement],
    offers: &Offers,
    reads: impl Iterator<Item = &'a Prediction> + Clone,
) -> Result<()> {
    for case in combinations(placements, offers)? {
        let Case::Observations { placement, .. } = &case else {
            continue;
        };
        if !case.tried(reads.clone())? {
            let label = &offers[placement.selected()].work.label;
            return Err(CoordinatorError::new(
                "procedure.draft",
                format!("The examples do not try each combination of observations at {} ({label}).", placement.id),
            )
            .suggest("Try each combination of observations at every activity that uses a findings table."));
        }
    }
    Ok(())
}

// The expected route records the owner's prediction even though the provider
// reply carries only its own decision and raw observations. More than one
// finding can lead to a shared destination.
fn predicted_exits<'a>(choices: &'a Choices, step: &str, destination: &str) -> Vec<&'a str> {
    let first = choices
        .placements
        .iter()
        .map(|p| (&p.from, &p.exit, &p.id))
        .chain(choices.endings.iter().map(|e| (&e.from, &e.exit, &e.id)));
    first
        .chain(choices.joins.iter().map(|j| (&j.from, &j.exit, &j.to)))
        .filter(|(from, _, to)| *from == step && *to == destination)
        .map(|(_, exit, _)| exit.as_str())
        .collect()
}

/// Each decision that waits for a correction, the reading that it returns to
/// and the activities that run again between them.
fn corrections<'a>(
    choices: &'a Choices,
    bindings: &'a Value,
) -> Vec<(&'a str, &'a str, Vec<String>)> {
    let waiting = choices
        .placements
        .iter()
        .filter(|p| p.correction_wait_seconds.is_some());
    waiting
        .filter_map(|p| {
            // The office decides on the version named in its request.
            let version = "/input/fields/subject/fields/version/step";
            let read = bindings[&p.id].pointer(version)?.as_str()?;
            let mut steps = super::corrections::between(read, &p.id, choices);
            steps.push(p.id.clone());
            Some((p.id.as_str(), read, steps))
        })
        .collect()
}

/// The activity or ending that this result leads to.
fn destination<'a>(choices: &'a Choices, from: &str, exit: &str) -> Option<&'a str> {
    let placed = choices.placements.iter().map(|p| (&p.from, &p.exit, &p.id));
    let ended = choices.endings.iter().map(|e| (&e.from, &e.exit, &e.id));
    let joined = choices.joins.iter().map(|j| (&j.from, &j.exit, &j.to));
    placed
        .chain(ended)
        .chain(joined)
        .find(|(start, result, _)| *start == from && *result == exit)
        .map(|(_, _, to)| to.as_str())
}

// The route alone cannot distinguish two findings with one destination.
// The table in use then has to give the finding the owner predicted.
fn tabled(placement: &Placement, installed: &InstalledOffer, codes: &Values) -> Result<LocalId> {
    let table = installed.work.classification.as_ref().ok_or_else(invalid)?;
    let when = meanings(table, codes)?;
    table
        .effective(placement.rule.as_deref())?
        .iter()
        .find(|row| row.when == when)
        .map(|row| row.finding.clone())
        .ok_or_else(invalid)
}

fn fields(role: &Value) -> Option<Vec<&str>> {
    let mut fields = Vec::new();
    for name in role["required"].as_array().into_iter().flatten() {
        let name = name.as_str()?;
        if !valid_field_name(name) || role["properties"][name]["type"] != "string" {
            return None;
        }
        fields.push(name);
    }
    fields.sort_unstable();
    (fields.len() <= 64).then_some(fields)
}

pub(super) fn guide(choices: &Choices, starts: &Starts, offers: &Offers) -> Result<Option<Value>> {
    let Some(start) = choices.start.as_ref().map(|id| starts[id].1) else {
        return Ok(None);
    };
    let AuthoredMapping::Fields { fields: input } = &start.input else {
        return Ok(None);
    };
    let used = choices
        .placements
        .iter()
        .map(|p| &p.offer)
        .collect::<BTreeSet<_>>();
    if used.is_empty() {
        return Ok(None);
    }
    let mut activities = Vec::new();
    for id in used {
        let installed = &offers[id];
        let echo = installed.ask().is_none() && installed.chooses() && installed.correlates();
        let mut activity = json!({"id":id,"echo":echo});
        if let Some(output) = installed.work.supplies() {
            let role = installed.service.role(output.produces)?;
            let Some(names) = fields(role) else {
                return Ok(None);
            };
            activity["output"] = json!({"exit":output.on_exit,"fields":names});
            // A publisher's sample spares the owner a technical value.
            for name in names {
                let sample = &role["properties"][name]["examples"][0];
                if sample.is_string() {
                    activity["output"]["samples"][name] = sample.clone();
                }
            }
        }
        if let Some(read) = installed.record() {
            if let Some(rev) = &read.revision {
                activity["revision"] = rev.describe();
            }
        }
        if installed.ask().is_some()
            || installed.disposition().is_some()
            || installed.service_function().is_some()
        {
            activity["lostReply"] = json!(true);
        }
        activities.push(activity);
    }
    let names = input.0.keys().map(|k| &k.0).collect::<Vec<_>>();
    let Ok(event) = event_fields(start) else {
        return Ok(None);
    };
    if super::super::event::sample_envelope(start, &event).is_err() {
        return Ok(None);
    }
    Ok(Some(
        json!({"start":names,"event":event,"activities":activities}),
    ))
}

// Assign only into unoccupied, named object members. Never replace envelope
// metadata or a field supplied independently by another part of the example.
fn insert(mut root: &mut Value, pointer: &str, value: Value) -> Result<()> {
    for key in pointer.split('/').skip(1) {
        if !valid_field_name(key) {
            return Err(invalid());
        }
        if root.is_null() {
            *root = json!({});
        }
        root = root
            .as_object_mut()
            .ok_or_else(invalid)?
            .entry(key)
            .or_insert(Value::Null);
    }
    if !root.is_null() {
        return Err(invalid());
    }
    *root = value;
    Ok(())
}

fn event_fields(start: &super::Start) -> Result<BTreeMap<&str, &str>> {
    let AuthoredMapping::Fields { fields } = &start.input else {
        return Err(invalid());
    };
    fields
        .0
        .iter()
        .map(|(key, member)| {
            let Member::Input { path: Some(path) } = member else {
                return Err(invalid());
            };
            if !crate::scenarios::sample_pointer(&path.0) {
                return Err(invalid());
            }
            Ok((key.0.as_str(), path.0.as_str()))
        })
        .collect()
}

// One answer can still arrive at the last read. A fixture holds 128 of them.
fn most_pending(placement: &Placement, installed: &InstalledOffer) -> Result<Option<u32>> {
    let Some(observation) = installed.observation() else {
        return Ok(None);
    };
    let limit = placement.wait_seconds.as_ref().ok_or_else(invalid)?.get();
    let polls = limit.div_ceil(observation.interval_seconds.get());
    Ok(Some(polls.min(127)))
}

impl Prediction {
    // Predictions can outlive their original routes. Preserve them for repair,
    // but never accept arbitrary editor state.
    fn check(&self, visit: usize, allow_repeat: bool) -> Result<()> {
        let most = if allow_repeat {
            crate::scenarios::MAX_REPLIES_PER_STEP
        } else {
            1
        };
        if !super::valid_id(self.id.as_str(), "work-") {
            return Err(wrong(
                "/id",
                "This is not the identifier of an activity.",
                "Use the identifier of an activity in the procedure.",
            ));
        }
        if visit > most || (!allow_repeat && self.revision.is_some()) {
            return Err(repeated());
        }
        if self.revision.as_ref().is_some_and(|sample| {
            let observed = sample.observed_after_seconds.as_ref();
            observed.is_some_and(|at| at.get() < sample.after_seconds.get())
        }) {
            return Err(wrong(
                "/revision/observedAfterSeconds",
                "The read cannot observe a revision before it was submitted.",
                "Set observedAfterSeconds to afterSeconds or later, or remove it.",
            ));
        }
        for (member, values, most) in [
            ("/query", Some(&self.query), 16),
            ("/echo", self.echo.as_ref(), 16),
            ("/output", self.output.as_ref(), 64),
            ("/observations", self.observations.as_ref(), 8),
        ] {
            let Some(values) = values else { continue };
            if values.is_empty() && member != "/output" || values.len() > most {
                return Err(wrong(
                    member,
                    format!("This holds no field, or more than {most}."),
                    "Give the fields that the chosen activity declares.",
                ));
            }
            lines(values, member)?;
        }
        if self
            .refusal_code
            .as_ref()
            .is_some_and(|code| crate::protocol::DeclaredRefusal::new(code).is_none())
        {
            return Err(wrong(
                "/refusalCode",
                "This is not a refusal code.",
                "Use one of the refusal codes that the chosen activity declares.",
            ));
        }
        if self.pending.is_some_and(|n| n > 127) {
            return Err(wrong(
                "/pending",
                "An example can have at most 127 pending reports before the answer.",
                "Lower pending.",
            ));
        }
        Ok(())
    }

    /// Refuse the members that this activity does not use with this result.
    fn only(&self, allowed: &[&str]) -> Result<()> {
        let given = [
            ("refusalCode", self.refusal_code.is_some()),
            ("echo", self.echo.is_some()),
            ("pending", self.pending.is_some()),
            ("observations", self.observations.is_some()),
            ("response", self.response.is_some()),
            ("reminder", self.reminder.is_some()),
            ("revision", self.revision.is_some()),
            ("lostReply", self.lost_reply),
        ];
        match given
            .into_iter()
            .find(|(name, given)| *given && !allowed.contains(name))
        {
            None => Ok(()),
            Some((name, _)) => Err(wrong(
                format!("/{name}"),
                format!("{name} has no meaning for this activity with this result."),
                format!("Remove {name}, or predict a result that uses it."),
            )),
        }
    }

    fn one_of(&self, results: &[&str], offer: Option<&InstalledOffer>) -> Result<()> {
        if results.contains(&self.result.as_str()) {
            return Ok(());
        }
        Err(wrong(
            "/result",
            "This activity has no such result.",
            format!(
                "Choose one of its results: {}.",
                listed(results.iter().map(|exit| worded(exit, offer)))
            ),
        ))
    }

    /// The information that comes with the predicted result, if any.
    fn supplies(&self, names: Option<&[&str]>) -> Result<()> {
        match (names, &self.output) {
            (Some(names), Some(values)) => verify(values, names, "/output"),
            (None, None) => Ok(()),
            (Some(names), None) => Err(wrong(
                "",
                "The predicted result needs an output.",
                format!(
                    "Add output with these fields: {}.",
                    listed(names.iter().copied())
                ),
            )),
            (None, Some(_)) => Err(wrong(
                "/output",
                "The predicted result supplies no information.",
                "Remove output, or predict the result that supplies it.",
            )),
        }
    }

    // Apply the same service shape to a locally predicted read and a
    // publisher's example, even though only the former can become a fixture.
    fn reply(&self, placement: &Placement, installed: &InstalledOffer) -> Result<Value> {
        let reply = self.shape(installed)?;
        let Some(observation) = installed.observation() else {
            return Ok(reply);
        };
        let pending = self.result.as_str() == PENDING_EXIT;
        let limit = placement.wait_seconds.as_ref().ok_or_else(invalid)?.get();
        let polls = limit.div_ceil(observation.interval_seconds.get());
        let count = self.pending.unwrap_or(0);
        if most_pending(placement, installed)?.is_some_and(|most| count > most)
            || (pending && count != 0)
        {
            return Err(wrong(
                "/pending",
                "The pending reports do not fit the predicted result and the wait.",
                "Remove pending from a prediction of pending-at-limit (No answer in time), or lower it to fit the wait.",
            ));
        }
        if pending && polls >= 128 {
            return Err(refusal(
                "The final check would exceed the limit of 128 observations per example.",
            ));
        }
        Ok(reply)
    }

    // The service's part of a reply, which no wait or route can change.
    fn shape(&self, installed: &InstalledOffer) -> Result<Value> {
        if let Some(read) = installed.record() {
            return self.record(installed, read);
        }
        let offer = installed.work;
        let result = self.result.as_str();
        let results = installed.exits.iter().map(String::as_str);
        self.one_of(&results.collect::<Vec<_>>(), Some(installed))?;
        let mut used = vec!["echo", "observations"];
        if installed.observation().is_some() {
            used.push("pending");
        }
        self.only(&used)?;
        let finding = offer
            .classification
            .as_ref()
            .is_some_and(|table| table.findings.contains(&self.result));
        if finding != self.observations.is_some() {
            return Err(wrong(
                if finding { "" } else { "/observations" },
                "Supply the provider codes only for a finding that needs observations.",
                if finding {
                    "Add observations with one code for each observation of the chosen service."
                } else {
                    "Remove observations, or predict one of the findings."
                },
            ));
        }
        let fields_needed = offer.query.keys().map(|f| f.0.as_str()).collect::<Vec<_>>();
        verify(&self.query, &fields_needed, "/query")?;
        let echo = self.echo.as_ref().unwrap_or(&self.query);
        verify(echo, &fields_needed, "/echo")?;
        let status = &installed
            .read()
            .response_schema
            .as_ref()
            .ok_or_else(invalid)?
            .0
            .as_value()["properties"]["status"]["const"];
        let mut reply = json!({"status":status,"body":echo});
        let output = offer
            .expose
            .as_ref()
            .filter(|o| o.on_exit.as_str() == result);
        let names = output
            .map(|output| fields(installed.service.role(&output.produces)?).ok_or_else(invalid))
            .transpose()?;
        self.supplies(names.as_deref())?;
        if let Some((output, values)) = output.zip(self.output.as_ref()) {
            insert(&mut reply, &output.path.0, json!(values))?;
        }
        Ok(reply)
    }

    /// Seconds that the owner's prediction puts between the start of this
    /// activity and its result. The simulator checks the total.
    fn elapsed(&self, placement: &Placement, installed: &InstalledOffer) -> Result<u64> {
        let limit = if self.result.as_str() == PENDING_EXIT {
            Some(placement.wait_seconds.as_ref().ok_or_else(invalid)?.get())
        } else {
            None
        };
        if installed.ask().is_some() {
            let answered = self.response.as_ref().map(|r| r.after_seconds.get());
            let mut seconds = u64::from(limit.or(answered).unwrap_or(0));
            // Only the time of the next read moves, never the decision cutoff.
            if let Some(after) = &placement.reminder_after_seconds {
                if seconds > 0 {
                    let due = self.reminder.map(|_| after.get());
                    seconds = seconds.max(crate::scenarios::next_review_read(due));
                }
            }
            return Ok(seconds);
        }
        let Some(observation) = installed.observation() else {
            return Ok(0);
        };
        let interval = observation.interval_seconds.get();
        let polls = limit.map_or(self.pending.unwrap_or(0), |limit| limit.div_ceil(interval));
        Ok(u64::from(polls) * u64::from(interval))
    }

    /// A retained sample must still describe an activity of this procedure and
    /// what its service can return. Whether it fits a wait or a route is
    /// checked when the owner predicts that route.
    fn retained(&self, entry: &str, choices: &Choices, offers: &Offers) -> Result<()> {
        let stale = || {
            wrong("", "This comparison sample no longer fits the procedure.", "Keep a comparison sample only for an activity in this procedure, with one of its results and the fields and response that go with it.")
        };
        let placement = choices
            .placements
            .iter()
            .find(|p| p.id == self.id.as_str())
            .ok_or_else(stale)?;
        let installed = offers.get(placement.selected()).ok_or_else(stale)?;
        if installed.ask().is_none()
            && installed.disposition().is_none()
            && installed.service_function().is_none()
            && self.shape(installed).is_ok()
        {
            self.check_codes(entry, placement, installed)?;
        }
        let fits = match (
            installed.ask(),
            installed.disposition(),
            installed.service_function(),
        ) {
            (Some(ask), _, _) => self.fits(installed, &ask),
            (None, Some(disp), _) => self.disposed_fits(installed, disp),
            (None, None, Some(func)) => self.called_fits(func),
            (None, None, None) => self.shape(installed).and_then(|mut reply| {
                if self.result.as_str() == PENDING_EXIT {
                    return Ok(());
                }
                self.settle(&mut reply, installed)
            }),
        };
        fits.map_err(|error| {
            if error.field.is_some() {
                error
            } else {
                stale()
            }
        })
    }

    /// Name the activity and the observation to repair, but never the supplied
    /// code or name. Whether a known code gives the predicted finding is for
    /// the simulator to decide.
    fn check_codes(
        &self,
        entry: &str,
        placement: &Placement,
        installed: &InstalledOffer,
    ) -> Result<()> {
        let (Some(table), Some(codes)) = (&installed.work.classification, &self.observations)
        else {
            return Ok(());
        };
        let activity = format!("{} ({})", placement.id, installed.work.label);
        let path = format!("{entry}/observations");
        if !codes
            .keys()
            .map(String::as_str)
            .eq(table.observations.keys().map(LocalId::as_str))
        {
            return Err(CoordinatorError::new(
                "procedure.draft",
                format!("The observations of {activity} do not match the chosen service version."),
            )
            .at("example.json", path)
            .suggest("Give one code for each observation in the chosen service version and remove any others. Do the same in the draft if it keeps this example."));
        }
        for ((id, observation), code) in table.observations.iter().zip(codes.values()) {
            if !observation.codes.contains_key(code) {
                return Err(CoordinatorError::new(
                    "procedure.draft",
                    format!(
                        "{activity} has a code for {} that the chosen service version does not use.",
                        observation.label
                    ),
                )
                .at("example.json", format!("{path}/{id}"))
                .suggest("Correct the code, also in the draft if it keeps this example, or choose the service version that uses it for this activity."));
            }
        }
        Ok(())
    }

    fn pending_reply(reply: &Value, installed: &InstalledOffer) -> Result<Value> {
        let mut pending = reply.clone();
        let observation = installed.observation().ok_or_else(invalid)?;
        insert(
            &mut pending,
            installed.decision(),
            json!(observation.pending_result),
        )?;
        Ok(pending)
    }

    fn settle(&self, reply: &mut Value, installed: &InstalledOffer) -> Result<()> {
        // A record has facts and nothing to choose from.
        if !installed.chooses() {
            return Ok(());
        }
        let offer = installed.work;
        if let (Some(table), Some(codes)) = (&offer.classification, &self.observations) {
            meanings(table, codes)?;
            for (name, observation) in &table.observations {
                insert(reply, &observation.path.0, json!(codes[name.as_str()]))?;
            }
            insert(reply, installed.decision(), json!(table.on_result))
        } else {
            insert(reply, installed.decision(), json!(self.result))
        }
    }
}

mod shared;
pub(super) use shared::check_shared_samples;

/// The field of a supplied role behind a native path, or nothing when the
/// activity supplies no such field.
fn supplied_field(choices: &Choices, offers: &Offers, visit: &str, path: &str) -> Option<String> {
    let placement = choices.placements.iter().find(|p| p.id == visit)?;
    match offers.get(placement.selected())?.record() {
        Some(read) => read.field(path).map(str::to_owned),
        None => path.rsplit('/').next().map(str::to_owned),
    }
}

/// The outcome of a request whose reply never arrived.
fn lost() -> Value {
    json!({"type":"uncertain","code":"transport-uncertain"})
}

fn repeated() -> CoordinatorError {
    wrong(
        "",
        "This entry repeats an activity, or gives a revision, where no correction leads back to it.",
        "Repeat the record read only after a decision that asks for changes, with revision on that read. Repeat the activities between that read and the decision once for each such read.",
    )
}

fn only_last_decision() -> CoordinatorError {
    refusal("Predict procedure-deadline (Procedure deadline reached) only for the last activity, when it asks for a decision or waits for a correction.")
}

fn deadline_ending() -> CoordinatorError {
    refusal("An example that predicts procedure-deadline (Procedure deadline reached) has no ending. Every other example names the ending it reaches.")
}

impl Example {
    /// Name this example, the activity and the place of a refusal in it.
    fn explained(
        &self,
        place: &str,
        activity: Option<&str>,
        mut error: CoordinatorError,
    ) -> CoordinatorError {
        if error.file.is_some() {
            return error;
        }
        let member = error.field.take().unwrap_or_default();
        let activity = activity.map(|name| format!(", {name}")).unwrap_or_default();
        error.message = format!("Example {}{activity}: {}", self.id, error.message);
        error.at("example.json", format!("{place}{member}"))
    }

    // A draft can be missing a sample for the newly chosen source. An
    // existing sample must always belong to an installed event and contain
    // exactly its original named fields.
    pub(super) fn check_events(&self, starts: &Starts) -> Result<()> {
        let unknown = |source: Option<&String>| {
            let source = source.map(|id| registry_platform_yaml::escape_pointer_segment(id));
            wrong(
                source.map_or("/events".into(), |id| format!("/events/{id}")),
                "events needs a sample for at least one installed start and for no other.",
                format!(
                    "Use one of these starts: {}.",
                    listed(starts.keys().map(String::as_str))
                ),
            )
        };
        if self.events.is_empty() {
            return Err(unknown(None));
        }
        for (source, values) in &self.events {
            let start = starts.get(source).ok_or_else(|| unknown(Some(source)))?.1;
            let paths = event_fields(start)?.into_values().collect::<BTreeSet<_>>();
            let member = format!(
                "/events/{}",
                registry_platform_yaml::escape_pointer_segment(source)
            );
            verify(values, &paths.into_iter().collect::<Vec<_>>(), &member)?;
        }
        Ok(())
    }

    /// The request that the saved bindings prepare for one predicted visit.
    /// After a correction, name the activity that this entry has to continue
    /// with. The simulator would only find that a generated reply is missing.
    fn follows(
        &self,
        index: usize,
        choices: &Choices,
        offers: &Offers,
        returns: &BTreeMap<&str, &str>,
    ) -> Result<()> {
        let read = &self.reads[index];
        let (id, result) = (read.id.as_str(), read.result.as_str());
        let corrects = returns.iter().find(|(_, decision)| **decision == id);
        let expected = match (corrects, returns.get(id)) {
            (Some((read, _)), _) if result == CHANGES_REQUESTED_EXIT => Some(*read),
            (_, Some(decision)) if result == CORRECTION_OVERDUE_EXIT => {
                destination(choices, decision, result)
            }
            _ => destination(choices, id, result),
        };
        let next = self.reads.get(index + 1).map(|read| read.id.as_str());
        let next = next.or(self.ending.as_ref().map(LocalId::as_str));
        let (Some(expected), Some(next)) = (expected, next) else {
            return Ok(());
        };
        if expected == next {
            return Ok(());
        }
        let expected = named(expected, choices, offers);
        Err(CoordinatorError::new(
            "procedure.draft",
            format!(
                "The {} leads to {expected}, but this example continues with {}.",
                result_of(result, id, choices, offers),
                named(next, choices, offers)
            ),
        )
        .at("example.json", format!("/expect/reads/{index}/result"))
        .suggest(format!(
            "Add the entry for {expected} after this one, or correct the predicted result."
        )))
    }

    fn sent(
        &self,
        index: usize,
        choices: &Choices,
        offers: &Offers,
        bindings: &Value,
    ) -> Result<Value> {
        let input = &bindings[self.reads[index].id.as_str()]["input"];
        let supplied = |visit: &str, path: &str| supplied_field(choices, offers, visit, path);
        asked::request(input, &self.start, &self.reads[..index], &supplied)
    }

    fn fixture(
        &self,
        choices: &Choices,
        starts: &Starts,
        offers: &Offers,
        bindings: &Value,
    ) -> Result<String> {
        self.build(choices, starts, offers, bindings)
            .map_err(|error| self.explained("", None, error))
    }

    fn build(
        &self,
        choices: &Choices,
        starts: &Starts,
        offers: &Offers,
        bindings: &Value,
    ) -> Result<String> {
        self.check_events(starts)?;
        let selected = choices.start.as_ref().ok_or_else(invalid)?;
        let (_, start) = starts[selected];
        let mapping = event_fields(start)?;
        let names = mapping.keys().copied().collect::<Vec<_>>();
        verify(&self.start, &names, "/start")?;
        let sample = self.events.get(selected).ok_or_else(|| wrong(
            "/events",
            format!("events has no sample for the selected start {selected}."),
            "Supply a sample event for the selected start. Samples from earlier starts are for comparison only.",
        ))?;
        let at = super::super::event::SAMPLE_TIME;
        let mut event = super::super::event::sample_envelope(start, &mapping)?;
        for (path, value) in sample {
            insert(&mut event, path, json!(value))?;
        }

        if !(1..=64).contains(&self.reads.len()) {
            return Err(wrong(
                "/reads",
                "This list has no activity, or more than 64.",
                "List the activities of the predicted route in order.",
            ));
        }
        if self.ending.is_none() && self.office.is_none() {
            return Err(wrong(
                "",
                "This example reaches the deadline of the whole procedure and names no office.",
                "Name the office that takes over when the whole procedure reaches its deadline.",
            ));
        }
        let mut replies = json!({});
        let mut reminders = Vec::new();
        let mut recovery = json!({});
        let mut waits = json!({});
        let mut wait_events: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let mut reports: BTreeMap<String, Vec<Vec<Value>>> = BTreeMap::new();
        let mut visits: BTreeMap<&str, usize> = BTreeMap::new();
        let mut reads = Vec::new();
        let mut path = Vec::new();
        let mut elapsed = 0u64;
        let mut decision_elapsed = 0u64;
        let corrections = corrections(choices, bindings);
        let correction_by_read = corrections
            .iter()
            .map(|(decision, read, _)| (*read, *decision))
            .collect::<BTreeMap<_, _>>();
        let push_reply = |replies: &mut Value, key: &str, entry: Value| {
            if replies.get(key).is_none() {
                replies[key] = json!([]);
            }
            replies[key].as_array_mut().unwrap().push(entry);
        };
        for (index, sample) in self.comparison_reads.iter().flatten().enumerate() {
            let entry = format!("/comparisonReads/{index}");
            sample.retained(&entry, choices, offers).map_err(|error| {
                let activity = named(sample.id.as_str(), choices, offers);
                let activity = format!("comparison sample {activity}");
                self.explained(&entry, Some(&activity), error)
            })?;
        }
        let mut predict = |index: usize| -> Result<()> {
            let prediction = &self.reads[index];
            let id = prediction.id.as_str();
            let placement = choices
                .placements
                .iter()
                .find(|p| p.id == id)
                .ok_or_else(|| {
                    let known = choices.placements.iter().map(|p| p.id.as_str());
                    wrong(
                        "/id",
                        "The procedure has no such activity.",
                        format!("Use one of its activities: {}.", listed(known)),
                    )
                })?;
            let installed = &offers[placement.selected()];
            let op = installed.read();
            let result = prediction.result.as_str();
            let visit = {
                let count = visits.entry(id).or_default();
                *count += 1;
                *count
            };
            if visit > crate::scenarios::MAX_REPLIES_PER_STEP {
                return Err(repeated());
            }
            let returns = match correction_by_read.get(id) {
                Some(decision) if visit > 1 => index.checked_sub(1).is_some_and(|before| {
                    let before = &self.reads[before];
                    before.id.as_str() == *decision
                        && before.result.as_str() == CHANGES_REQUESTED_EXIT
                }),
                _ => {
                    visit == 1
                        || corrections.iter().any(|(_, read, steps)| {
                            steps.iter().any(|step| step == id)
                                && visits.get(read).is_some_and(|times| visit <= *times)
                        })
                }
            };
            let revised = visit > 1 && correction_by_read.contains_key(id);
            if !returns || prediction.revision.is_some() != revised {
                return Err(repeated());
            }
            let is_correction_read = visit > 1 && correction_by_read.contains_key(id);
            // Other providers may legitimately declare this exact result code.
            let expires = result == DEADLINE_RESULT
                && (installed
                    .ask()
                    .is_some_and(|ask| ask.purpose == Purpose::Approval)
                    || is_correction_read);
            let last = index + 1 == self.reads.len();
            if self.reads[..=index]
                .iter()
                .any(|read| read.revision.is_some())
            {
                self.follows(index, choices, offers, &correction_by_read)?;
            }
            if expires && !last {
                return Err(only_last_decision());
            }
            if last && expires == self.ending.is_some() {
                return Err(deadline_ending());
            }
            if let Some(disp) = installed.disposition() {
                let sent = self.sent(index, choices, offers, bindings)?;
                let prior =
                    disposed::prior_revision(choices, offers, bindings, id, &self.reads[..index])?;
                let reply = prediction.disposition(index, installed, disp, &sent, prior)?;
                path.push(id.to_owned());
                push_reply(&mut replies, id, json!({"type":"success","value":reply}));
                return Ok(());
            }
            if let Some(func) = installed.service_function() {
                let expected = if func.after().is_some() {
                    called::expected_reference(choices, offers, bindings, id, &replies)?
                } else {
                    restore::values(&self.sent(index, choices, offers, bindings)?)?
                };
                let reply = prediction.service_function(index, func, &expected)?;
                path.push(id.to_owned());
                replies[id] = reply;
                return Ok(());
            }
            if let Some(ask) = installed.ask() {
                let sent = self.sent(index, choices, offers, bindings)?;
                let (reply, answer) =
                    prediction.answer(index, visit, placement, installed, &ask, &sent, elapsed)?;
                push_reply(&mut replies, id, reply);
                let wait = format!("wait-{id}");
                if let Some(status) = prediction.reminder {
                    let after = placement.reminder_after_seconds.as_ref().ok_or_else(|| {
                        refusal("Remove the predicted reminder or set a reminder on this decision.")
                    })?;
                    push_reply(&mut replies, &wait, asked::reminder_reply(status, index));
                    reminders.push(json!({"step":wait,"visit":visit,
                        "elapsedSeconds":elapsed+u64::from(crate::scenarios::reminder_read(after.get())),"status":status}));
                }
                wait_events.entry(wait.clone()).or_default().push(answer);
                path.extend([id.to_owned(), wait]);
                if result != PENDING_EXIT && !expires {
                    path.push(format!("result-{id}"));
                }
                decision_elapsed = elapsed
                    + u64::from(
                        prediction
                            .response
                            .as_ref()
                            .map_or(0, |r| r.after_seconds.get()),
                    );
                elapsed += prediction.elapsed(placement, installed)?;
                return Ok(());
            }
            if is_correction_read {
                let read = installed.record().ok_or_else(invalid)?;
                let rev_sample = prediction.revision.as_ref().ok_or_else(invalid)?;
                prediction.facts(index, installed, read)?;
                let sent = self.sent(index, choices, offers, bindings)?;
                prediction.requests(index, &sent)?;
                let (reply, at_str) =
                    prediction.revision_reply(installed, read, rev_sample, decision_elapsed)?;
                path.push(id.to_owned());
                push_reply(
                    &mut replies,
                    id,
                    json!({"type":"success","at":at_str,"value":reply}),
                );
                let observed_after = rev_sample
                    .observed_after_seconds
                    .unwrap_or(rev_sample.after_seconds)
                    .get();
                elapsed = decision_elapsed + u64::from(observed_after);
                return Ok(());
            }
            // Name the activity and the limit, but never a supplied value.
            if let Some(most) = most_pending(placement, installed)?
                .filter(|most| result != PENDING_EXIT && prediction.pending.unwrap_or(0) > *most)
            {
                return Err(CoordinatorError::new(
                    "procedure.draft",
                    format!("Example {} predicts more pending reports for {} than its wait allows. At most {most} fits.", self.id, named(id, choices, offers)),
                )
                .at("example.json", format!("/expect/reads/{index}/pending"))
                .suggest(format!("Lower pending to {most} or less, predict pending-at-limit (No answer in time) and its route, or allow a longer wait. Do the same in the draft if it keeps this example.")));
            }
            if let Some(read) = installed.record() {
                prediction.facts(index, installed, read)?;
            }
            let mut reply = prediction.reply(placement, installed)?;
            prediction.check_codes(&format!("/expect/reads/{index}"), placement, installed)?;
            if let Some(codes) = &prediction.observations {
                let destination = self
                    .reads
                    .get(index + 1)
                    .map(|next| &next.id)
                    .or(self.ending.as_ref())
                    .ok_or_else(invalid)?;
                let exits = predicted_exits(choices, id, destination.as_str());
                if !exits.contains(&result)
                    || (exits.len() > 1
                        && tabled(placement, installed, codes)? != prediction.result)
                {
                    return Err(refusal("The predicted finding does not lead to the next activity or ending in this example."));
                }
            }
            path.push(id.to_owned());
            if installed.record().is_some() {
                let sent = self.sent(index, choices, offers, bindings)?;
                prediction.requests(index, &sent)?;
                push_reply(&mut replies, id, json!({"type":"success","value":reply}));
                return Ok(());
            }
            reads.push(json!({"step":id,"connection":op.connection,"input":{"path":op.path,"query":prediction.query}}));
            if let Some(observation) = installed.observation() {
                let wait = format!("wait-{id}");
                let interval = observation.interval_seconds.get();
                let limit = placement.wait_seconds.as_ref().ok_or_else(invalid)?.get();
                let count = prediction.pending.unwrap_or(0);
                let pending = Prediction::pending_reply(&reply, installed)?;
                let responses = if result == PENDING_EXIT {
                    let polls = limit.div_ceil(interval);
                    vec![pending; polls as usize + 1]
                } else {
                    prediction.settle(&mut reply, installed)?;
                    let mut responses = vec![pending; count as usize];
                    responses.push(reply);
                    responses
                };
                // The first observation is the opening GET, even when it settles immediately.
                reports.entry(wait.clone()).or_default().push(responses);
                path.push(wait);
            } else {
                prediction.settle(&mut reply, installed)?;
                push_reply(&mut replies, id, json!({"type":"success","value":reply}));
            }
            elapsed += prediction.elapsed(placement, installed)?;
            if result != PENDING_EXIT {
                path.push(format!("result-{id}"))
            }
            Ok(())
        };
        for (index, prediction) in self.reads.iter().enumerate() {
            predict(index).map_err(|error| {
                let activity = named(prediction.id.as_str(), choices, offers);
                let place = format!("/expect/reads/{index}");
                self.explained(&place, Some(&activity), error)
            })?;
        }
        // The lost reply stands before the reply that its visit used.
        let mut used = BTreeMap::<&str, usize>::new();
        for prediction in &self.reads {
            let id = prediction.id.as_str();
            let place = used.entry(id).or_default();
            if prediction.lost_reply {
                let sent = replies[id].as_array_mut().ok_or_else(invalid)?;
                sent.insert(*place, lost());
                recovery[id] = json!("retry-same");
                *place += 1;
            }
            *place += 1;
        }
        for (wait_id, mut visits) in reports {
            waits[&wait_id] = if visits.len() == 1 {
                json!({"type":"observations","responses":visits.pop()})
            } else {
                json!({"type":"observations","visits":visits})
            };
        }
        for (wait_id, mut entries) in wait_events {
            if entries.len() == 1 {
                waits[&wait_id] = entries.pop().unwrap();
            } else {
                let mut values = Vec::with_capacity(entries.len());
                for entry in entries {
                    if entry["type"] != "event" {
                        return Err(refusal(
                            "Give the later review a response time after its wait or procedure limit when predicting pending-at-limit (No answer in time) or procedure-deadline (Procedure deadline reached) after a correction. Predict a question that nobody answers in an example without a correction.",
                        ));
                    }
                    values.push(entry["value"].clone());
                }
                waits[&wait_id] = json!({"type": "events", "values": values});
            }
        }
        let (state, outcome) = match &self.ending {
            Some(ending) => {
                path.push(ending.to_string());
                ("completed", json!({"type":"named","value":ending}))
            }
            None => {
                // The procedure stops exactly at its own limit, whatever the
                // sample times add up to.
                let limit = choices.limit_seconds.as_ref().ok_or_else(invalid)?;
                elapsed = limit.get().into();
                ("deadline-exceeded", json!({"type":"none"}))
            }
        };
        let mut expect = json!({"input":self.start,"reads":reads,"path":path,"state":state,
            "outcome":outcome,"workflowElapsedSeconds":elapsed});
        if choices
            .placements
            .iter()
            .any(|p| p.reminder_after_seconds.is_some())
        {
            expect["reminders"] = json!(reminders);
        }
        if let Some(office) = &self.office {
            expect["followUp"] = json!(office);
        } else {
            expect["followUpAbsent"] = json!(true);
        }
        let mut fixture = json!({"apiVersion":"id.registrystack.org/formats/coordinator/fixture/v1",
            "kind":"CoordinatorFixture","id":self.id,"admittedAt":at,
            "source":{"trigger":"start","event":event},"replies":replies,"waits":waits,"expect":expect});
        if recovery.as_object().is_some_and(|steps| !steps.is_empty()) {
            fixture["recovery"] = recovery;
        }
        if self.events.len() > 1 {
            let previous = self
                .events
                .iter()
                .filter(|(key, _)| *key != selected)
                .collect::<BTreeMap<_, _>>();
            fixture["source"]["comparisonEvents"] = json!(previous);
        }
        if let Some(samples) = &self.comparison_reads {
            fixture["comparisonReads"] = json!(samples);
        }
        let source = serde_norway::to_string(&fixture).map_err(|_| invalid())?;
        if source.len() > registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES {
            return Err(invalid());
        }
        Ok(source)
    }
}

/// The field of `example.json` that a reported path is about. The report keeps
/// the paths of the generated fixture, because other tools read them.
pub(crate) fn owner_pointer(path: &str) -> Option<&str> {
    match path {
        "/expect/outcome" | "/expect/outcome/value" => Some("/ending"),
        "/expect/followUp" | "/expect/followUpAbsent" => Some("/office"),
        "/expect/input" => Some("/start"),
        _ if path.starts_with("/comparisonReads/") => Some(path),
        _ => path
            .strip_prefix("/expect")
            .filter(|rest| rest.starts_with("/reads/")),
    }
}

impl Example {
    /// The prediction that a reply of the fixture belongs to. A lost reply and
    /// the reply after it belong to one visit.
    fn replied(&self, step: &str, mut reply: usize) -> Option<usize> {
        for (index, read) in self.reads.iter().enumerate() {
            if read.id.as_str() == step {
                let replies = 1 + usize::from(read.lost_reply);
                if reply < replies {
                    return Some(index);
                }
                reply -= replies;
            }
        }
        None
    }

    // The simulator numbers only the reads. Point at the owner's own entry,
    // which also counts each request to an office. Findings in another
    // fixture, or about anything the owner did not predict, stay as they are.
    fn locate(
        &self,
        choices: &Choices,
        offers: &Offers,
        fixture: &str,
        (file, entry): (&str, Option<&str>),
        mut error: CoordinatorError,
    ) -> CoordinatorError {
        let reads = self.reads.iter().enumerate().filter(|(_, read)| {
            choices
                .placements
                .iter()
                .find(|p| p.id == read.id.as_str())
                .is_some_and(|p| {
                    let installed = &offers[p.selected()];
                    installed.ask().is_none()
                        && installed.record().is_none()
                        && installed.disposition().is_none()
                        && installed.service_function().is_none()
                })
        });
        let entries = reads.map(|(index, _)| index).collect::<Vec<_>>();
        let place = |path: &str| {
            let nth_read = |step: &str, nth: usize| {
                self.reads
                    .iter()
                    .enumerate()
                    .filter(|(_, read)| read.id.as_str() == step)
                    .nth(nth)
                    .map(|(idx, _)| idx)
            };
            // When a decision was recorded or the procedure stopped waiting for
            // it, against what its owner predicted.
            if let Some(rest) = path.strip_prefix("/waits/wait-") {
                if let Some((step, tail)) = rest.split_once("/values/") {
                    let nth = tail
                        .split('/')
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())?;
                    let read = nth_read(step, nth)?;
                    return Some(format!("/expect/reads/{read}/result"));
                }
                let step = rest.strip_suffix("/value/completedAt").unwrap_or(rest);
                if !step.contains('/') {
                    let read = nth_read(step, 0)?;
                    return Some(format!("/expect/reads/{read}/result"));
                }
            }
            // The host compares the record or receipt in the reply with the requested record.
            if let Some(step) = path.strip_prefix("/replies/") {
                let (step, reply) = match step.split_once('/') {
                    Some((step, reply)) => (step, reply),
                    None => (step, "0"),
                };
                let nth = reply
                    .split('/')
                    .next()
                    .and_then(|n| n.parse::<usize>().ok())
                    .unwrap_or(0);
                let placement = choices.placements.iter().find(|p| p.id == step)?;
                let installed = &offers[placement.selected()];
                let read = self.replied(step, nth)?;
                if let Some(record) = installed.record() {
                    let fact = record.field(RECORD_ID).filter(|_| !reply.contains('/'));
                    let field = fact.map(|name| format!("/{name}")).unwrap_or_default();
                    return Some(format!("/expect/reads/{read}/output{field}"));
                }
                if installed.disposition().is_some() || installed.service_function().is_some() {
                    return Some(format!("/expect/reads/{read}"));
                }
                return None;
            }
            let Some(number) = path.strip_prefix("/expect/reads/") else {
                return Some(path.to_owned());
            };
            let number = number.parse::<usize>().ok()?;
            let read = entries.get(number).copied().unwrap_or(self.reads.len());
            Some(format!("/expect/reads/{read}"))
        };
        // Only a collection of examples needs the entry in front.
        let place = |path: &str| {
            let path = place(path)?;
            let pointer = owner_pointer(&path)?;
            Some(entry.map_or(path.clone(), |entry| format!("{entry}{pointer}")))
        };
        let ours = error
            .file
            .as_ref()
            .is_some_and(|f| f.as_os_str() == fixture);
        if let Some(path) = error.field.as_deref().filter(|_| ours).and_then(place) {
            error.file = Some(Box::new(file.into()));
            error.field = Some(path.into());
        }
        for finding in &mut error.diagnostics {
            let Some(source) = finding.source.as_mut().filter(|s| s.file == fixture) else {
                continue;
            };
            if let Some(path) = place(&finding.path) {
                finding.path = path;
                // The generated fixture's own lines mean nothing to the owner.
                *source = registry_platform_yaml::Source {
                    file: file.to_owned(),
                    line: None,
                    column: None,
                };
            }
        }
        error
    }
}

pub(super) fn run(
    project: &Release,
    choices: &Choices,
    starts: &Starts,
    offers: &Offers,
    candidate: &Candidate,
    diagnostics: &mut Report,
) -> Result<Value> {
    let file = "example.json";
    let text = project.read_bytes(file)?;
    let example: Example = located::read(file, &text)?;
    let bindings = &candidate.draft["bindings"];
    let fixture = example
        .fixture(choices, starts, offers, bindings)
        .map_err(|error| on_disk(file, &text, error))?;
    let case = candidate
        .try_fixture(fixture.as_bytes(), diagnostics)
        .map_err(|error| {
            let error = example.locate(choices, offers, "fixture.yaml", (file, None), error);
            on_disk(file, &text, error)
        })?;
    Ok(json!({"capability":"procedure-example/v1","case":case}))
}

// A finding about one example, at its own entry in the collection.
fn in_collection(index: usize, error: CoordinatorError) -> CoordinatorError {
    if error
        .file
        .as_deref()
        .is_none_or(|file| file.as_os_str() != "example.json")
    {
        return error;
    }
    let path = error.field.as_deref().unwrap_or_default();
    let path = owner_pointer(path).unwrap_or(path);
    let entry = format!("/examples/{index}{path}");
    error.at("examples.json", entry)
}

pub(super) fn promote(
    project: &Release,
    base: Option<&super::checked::Base>,
    choices: &Choices,
    starts: &Starts,
    offers: &Offers,
    candidate: &Candidate,
    diagnostics: &mut Report,
) -> Result<Value> {
    let text = project.read_bytes(COLLECTION)?;
    let collection: Collection = located::read(COLLECTION, &text)?;
    let here = |path: &str, message: String, action: &str| {
        let error = CoordinatorError::new("procedure.draft", message);
        on_disk(
            COLLECTION,
            &text,
            error.at(COLLECTION, path).suggest(action),
        )
    };
    validate_collection(&collection.examples).map_err(|error| on_disk(COLLECTION, &text, error))?;
    // A revision restores the whole reviewed collection into one working
    // copy. Even newly tried examples must fit beside the saved bindings.
    // Both the dependency pin and the future base are SHA-256 labels.
    let pin = candidate.workflow["authoring"]["dependencies"]
        .as_str()
        .ok_or_else(invalid)?;
    let next = super::working_copy(&candidate.draft, pin, pin, &collection.examples)?;
    super::draft_document("draft/workflow.yaml", &next)?;
    if !super::valid_line(&collection.project.label) {
        return Err(here(
            "/project/label",
            "The name of the procedure is not one nonblank line of at most 512 bytes.".into(),
            "Give the procedure a short name on one line.",
        ));
    }
    let kept = choices.examples.iter();
    let lost = kept.filter(|kept| !collection.examples.contains(kept));
    let lost = listed(lost.map(|example| example.id.as_str()));
    if !lost.is_empty() {
        return Err(here(
            "/examples",
            format!("The draft keeps examples that are missing or changed here: {lost}."),
            "Include each saved prediction unchanged or review its replacement in the draft first.",
        ));
    }
    let mut workflow = candidate.workflow.clone();
    let version = match base {
        None => "1".to_owned(),
        Some(base) => base.next_version(&collection.project.id)?,
    };
    workflow["project"] =
        json!({"id":collection.project.id,"label":collection.project.label,"version":version});
    workflow["authoring"]["examples"] = json!(collection
        .examples
        .iter()
        .map(|e| &e.id)
        .collect::<Vec<_>>());
    let source = super::rehearsal::source(&workflow)?;
    let bpmn = super::exchange::executable(&candidate.bpmn, true)?;
    let mut files = Files::new();
    for (index, example) in collection.examples.iter().enumerate() {
        let fixture = example
            .fixture(choices, starts, offers, &candidate.draft["bindings"])
            .map_err(|error| on_disk("examples.json", &text, in_collection(index, error)))?;
        files.insert(format!("fixtures/{}.yaml", example.id), fixture);
    }
    let cases = crate::scenarios::check_promotion(
        source.as_bytes(),
        &bpmn,
        &candidate.functions,
        &candidate.contracts,
        &files,
        diagnostics,
    )
    .map_err(|error| {
        let examples = collection.examples.iter().enumerate();
        let error = examples.fold(error, |error, (index, example)| {
            let fixture = format!("fixtures/{}.yaml", example.id);
            let entry = format!("/examples/{index}");
            let owner = ("examples.json", Some(entry.as_str()));
            example.locate(choices, offers, &fixture, owner, error)
        });
        on_disk("examples.json", &text, error)
    })?;
    // Every prediction counted here has just been proved by the simulator.
    require_coverage(choices, offers, &collection.examples)
        .map_err(|error| on_disk(COLLECTION, &text, error))?;
    if cases.len() != collection.examples.len() {
        return Err(invalid());
    }
    for (path, bytes) in &candidate.contracts {
        files.insert(
            path.clone(),
            String::from_utf8(bytes.clone()).map_err(|_| invalid())?,
        );
    }
    files.insert("workflow.yaml".into(), source);
    files.insert("procedure.bpmn".into(), bpmn);
    files.insert("functions.rhai".into(), candidate.functions.clone());
    Ok(json!({"capability":"procedure-checked/v1","examples":cases.len(),"files":files}))
}

#[cfg(test)]
mod reply_tests {
    use super::*;

    #[test]
    fn a_lost_reply_does_not_shift_the_visit_that_a_finding_names() {
        let read =
            |id: &str, lost: bool| json!({"id":id,"query":{},"result":"next","lostReply":lost});
        let example = serde_json::from_value::<Example>(json!({
            "id":"lost","start":{},"events":{},"ending":"end-1","office":"intake",
            "reads":[read("work-1", false), read("work-2", true), read("work-1", true),
                read("work-2", false)]
        }))
        .unwrap();
        let visits = |step| (0..5).map(|n| example.replied(step, n)).collect::<Vec<_>>();
        assert_eq!(visits("work-1"), [Some(0), Some(2), Some(2), None, None]);
        assert_eq!(visits("work-2"), [Some(1), Some(1), Some(3), None, None]);
    }
}

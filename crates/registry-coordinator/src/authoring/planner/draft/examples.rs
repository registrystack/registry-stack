// SPDX-License-Identifier: Apache-2.0
//! Translate an owner's synthetic fields and independent predictions into
//! regular fixtures. Only the native event mapper and simulator decide a path.
mod asked;
mod called;
mod clock;
mod disposed;
mod recorded;
mod restore;
use super::super::super::procedure::Timeout;
use super::super::question::{
    Purpose, CHANGES_REQUESTED_EXIT, CLOSED_EXIT, COULD_NOT_DO, REASON_FIELD,
};
use super::super::record_read::{RECORD_ID, REQUESTED};
use super::super::{AuthoredMapping, Member};
use super::{
    located::{self, listed, member, named, on_disk, result_of, worded},
    refusal,
    rehearsal::Candidate,
    Choices, Files, InstalledOffer, Offers, Placement, Release, Starts, CORRECTION_OVERDUE_EXIT,
    NEXT_EXIT, PENDING_EXIT,
};
use crate::{
    contracts::{first_violation, Violation},
    definition::{compile_schema, valid_field_name, RevisionStatuses},
    CoordinatorError, Result,
};
use clock::Clock;
use registry_platform_yaml::{LocalId, Report};
use registry_review_protocol::MAXIMUM_PUBLIC_REASON_BYTES;
pub(super) use restore::restore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The owner's prediction that the whole procedure ends while this decision is
/// still open. It is not a result of the decision, so it covers none.
pub(super) const DEADLINE_RESULT: &str = "procedure-deadline";

const LATE_ENDING: &str = "late-";

/// The ending of a step that kept waiting until the limit of the case. The
/// planner adds it, and to the owner it is the deadline of the procedure.
pub(super) fn late_ending(step: &str) -> String {
    format!("{LATE_ENDING}{step}")
}

fn is_late_ending(id: &str) -> bool {
    id.strip_prefix(LATE_ENDING)
        .is_some_and(|step| super::valid_id(step, "work-"))
}

const COLLECTION: &str = "examples.json";

type Values = BTreeMap<String, String>;
pub(super) type Events = BTreeMap<String, Values>;

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Example {
    pub(in crate::authoring::planner::draft) id: LocalId,
    /// When this case starts, for a limit that ends with a calendar day.
    #[serde(rename = "startedAt", skip_serializing_if = "Option::is_none")]
    started_at: Option<String>,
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
    /// What this step sends, as a person confirmed it. Only a case that is
    /// being tried can leave it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<Values>,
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
    after_seconds: Elapsed,
}

/// A time after a request. The last day of a long calendar limit can be years away.
type Elapsed = registry_platform_yaml::BoundedU32<1, { crate::scenarios::MAXIMUM_ELAPSED_SECONDS }>;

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

/// Bytes that a sample value holds.
const MAXIMUM_VALUE: usize = 256;

fn line(value: &str) -> bool {
    line_within(value, MAXIMUM_VALUE)
}

fn line_within(value: &str, most: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= most
        && !value.chars().any(crate::scenarios::unsafe_in_line)
}

/// Every value is one readable line.
fn lines(values: &Values, member: &str) -> Result<()> {
    lines_within(values, member, |_| MAXIMUM_VALUE)
}

/// Every value is one readable line of at most as many bytes as `most` gives
/// for its name.
fn lines_within(values: &Values, member: &str, most: impl Fn(&str) -> usize) -> Result<()> {
    let mut bounded = values.iter().map(|(name, value)| (name, value, most(name)));
    let bad = bounded.find(|(_, value, most)| !line_within(value, *most));
    match bad {
        None => Ok(()),
        Some((name, _, most)) => Err(wrong(
            format!(
                "{member}/{}",
                registry_platform_yaml::escape_pointer_segment(name)
            ),
            format!(
                "{} is not one nonblank line of at most {most} bytes.",
                shown_name(name)
            ),
            "Give this field one short line of text.",
        )),
    }
}

/// Exactly these fields, each with one readable line.
fn verify(values: &Values, names: &[&str], member: &str) -> Result<()> {
    verify_within(values, names, member, |_| MAXIMUM_VALUE)
}

/// Exactly these fields, each with a line that `most` allows for its name.
fn verify_within(
    values: &Values,
    names: &[&str],
    member: &str,
    most: impl Fn(&str) -> usize,
) -> Result<()> {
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
        (true, true) => return lines_within(values, member, most),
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
                return Err(here("/comparisonReads", refusal("Keep up to 64 samples in an example, with each activity either on the predicted route or in comparisonReads (the samples for comparison).")));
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
    /// A result of a decision or an answer to a question, also where results
    /// lead to the same place.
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
    /// Whether a version that is already saved may lack this case. Releases up
    /// to 0.62 did not ask for the answers to a question.
    fn asked_only_when_saving(&self, offers: &Offers) -> bool {
        let Self::Result { placement, .. } = self else {
            return false;
        };
        let ask = offers[placement.selected()].ask();
        ask.is_some_and(|ask| ask.purpose == Purpose::Answer)
    }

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
    pub(super) fn describe(&self, examples: &[&Example]) -> Value {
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
    // recorded too late is an example of no decision in time. The exits of a
    // question that stays open have no end of its time.
    for placement in &choices.placements {
        let installed = offers.get(placement.selected()).ok_or_else(invalid)?;
        if installed.ask().is_some() {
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

/// Refuse examples that leave a case untried. `saved` is whether they belong to
/// a version that somebody saved before.
pub(super) fn require_coverage(
    choices: &Choices,
    offers: &Offers,
    examples: &[Example],
    saved: bool,
) -> Result<()> {
    let reads = examples.iter().flat_map(|example| &example.reads);
    require_rows(&choices.placements, offers, reads)
        .map_err(|error| error.at(COLLECTION, "/examples"))?;
    let mut results = Vec::<(&Placement, Vec<String>)>::new();
    let mut endings = Vec::new();
    for case in required_cases(choices, offers)? {
        let mut tried = saved && case.asked_only_when_saving(offers);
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
            format!("Try an example of every result of each decision and of each question that you ask. Still to try at {missing}."),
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

/// What an owner reads where a case says nothing about a step that it reaches.
fn unanswered(step: &str, choices: &Choices, offers: &Offers) -> (String, &'static str) {
    let step = named(step, choices, offers);
    (
        format!("This case comes to {step}, and nobody has given an example answer for it at this place yet."),
        "Whoever tries the case writes this answer. No office or service is asked for it. Add this step to reads, at the place where the case comes to it, with the result that it has there.",
    )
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

/// What a person should know of each field before giving a value: its name and
/// the limits that the service sets. The words are the publisher's.
fn about(role: &Value, names: &[&str]) -> Value {
    let mut about = json!({});
    for &name in names {
        let schema = &role["properties"][name];
        let mut field = json!({});
        for (member, keyword) in [("label", "title"), ("description", "description")] {
            if let Some(text) = schema[keyword].as_str() {
                field[member] = json!(text);
            }
        }
        for limit in [
            "minLength",
            "maxLength",
            "pattern",
            "format",
            "enum",
            "const",
        ] {
            if let Some(value) = schema.get(limit) {
                field["limits"][limit] = value.clone();
            }
        }
        about[name] = field;
    }
    about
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
        if let Some(own) = &installed.work.own {
            // The answer is the predicted result itself.
            activity["reason"] = json!({"field":REASON_FIELD,"required":[COULD_NOT_DO],
                "optional":own.answers().collect::<Vec<_>>()});
        } else if let Some(output) = installed.work.supplies().first() {
            let role = installed.service.role(output.produces)?;
            let Some(names) = fields(role) else {
                return Ok(None);
            };
            activity["output"] =
                json!({"exit":output.on_exits[0],"about":about(role, &names),"fields":names});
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
    let mut guide = json!({"start":names,"event":event,"activities":activities});
    let alias = choices.start.as_ref().map(|id| starts[id].0);
    let service = offers.values().find_map(|offer| offer.services.get(alias?));
    if let Some(service) = service {
        let names = names.iter().map(|name| name.as_str()).collect::<Vec<_>>();
        guide["about"] = about(service.role(&start.produces)?, &names);
    }
    Ok(Some(guide))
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
    /// What a person confirmed that this step sends.
    fn query(&self) -> Result<&Values> {
        self.query.as_ref().ok_or_else(|| {
            wrong(
                "/query",
                "Nobody has confirmed yet what this step sends.",
                "Try this example on its own, check each value that the step sends, and write the values in its query.",
            )
        })
    }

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
                "Set observedAfterSeconds (the time when it is read) to afterSeconds (the time when it was submitted) or later, or remove it.",
            ));
        }
        for (member, values, most) in [
            ("/query", Some(self.query()?), 63),
            ("/echo", self.echo.as_ref(), 16),
            ("/output", self.output.as_ref(), 64),
            ("/observations", self.observations.as_ref(), 8),
        ] {
            let Some(values) = values else { continue };
            // A question can need no fact, and a result can supply none.
            let allowed = matches!(member, "/query" | "/output");
            if values.is_empty() && !allowed || values.len() > most {
                return Err(wrong(
                    member,
                    format!("This holds no field, or more than {most}."),
                    "Give the fields that the chosen activity declares.",
                ));
            }
            // Only the chosen activity says which value is the public reason of
            // an office. It then holds every other one to the usual length.
            let most = if allowed {
                MAXIMUM_PUBLIC_REASON_BYTES
            } else {
                MAXIMUM_VALUE
            };
            lines_within(values, member, |_| most)?;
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
                format!(
                    "{} has no meaning for this activity with this result.",
                    member(name)
                ),
                format!("Remove {}, or predict a result that uses it.", member(name)),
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
        self.supplies_within(names, MAXIMUM_VALUE)
    }

    fn supplies_within(&self, names: Option<&[&str]>, most: usize) -> Result<()> {
        match (names, &self.output) {
            (Some(names), Some(values)) => verify_within(values, names, "/output", |_| most),
            (None, None) => Ok(()),
            (Some(names), None) => Err(wrong(
                "",
                "The predicted result needs an output.",
                format!(
                    "Add {} with these fields: {}.",
                    member("output"),
                    listed(names.iter().copied())
                ),
            )),
            (None, Some(_)) => Err(wrong(
                "/output",
                "The predicted result supplies no information.",
                format!(
                    "Remove {}, or predict the result that supplies it.",
                    member("output")
                ),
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
                "Remove pending (the number of reports before the final one) from a prediction of pending-at-limit (No answer in time), or lower it to fit the wait.",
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
                    "Add observations (the codes that the service reports), one for each observation of the chosen service."
                } else {
                    "Remove observations (the codes that the service reports), or predict one of the findings."
                },
            ));
        }
        let fields_needed = offer.query.keys().map(|f| f.0.as_str()).collect::<Vec<_>>();
        let query = self.query()?;
        verify(query, &fields_needed, "/query")?;
        let echo = self.echo.as_ref().unwrap_or(query);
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
    /// activity, `opened` seconds after the start, and its result. The
    /// simulator checks the total.
    fn elapsed(
        &self,
        placement: &Placement,
        installed: &InstalledOffer,
        clock: &Clock,
        opened: u64,
    ) -> Result<u64> {
        let limit = if self.result.as_str() == PENDING_EXIT {
            Some(clock.lasts(placement.wait().ok_or_else(invalid)?, opened)?)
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

/// The value that an earlier visit supplies at a native path, or nothing when
/// the request leaves it out. An office that `decides` reads each result of an
/// owner's question with the question.
fn supplied(
    choices: &Choices,
    offers: &Offers,
    earlier: &[Prediction],
    (visit, path): (&str, &str),
    decides: bool,
) -> Result<Option<Value>> {
    let none = || {
        wrong(
            "",
            format!("The request needs information from {visit}, which supplies none earlier in this example."),
            format!("Predict {visit} before this activity with a result that supplies it, or predict another route."),
        )
    };
    let mut visits = earlier.iter();
    let read = visits
        .rfind(|read| read.id.as_str() == visit)
        .ok_or_else(none)?;
    let mut placed = choices.placements.iter();
    let placement = placed.find(|p| p.id == visit).ok_or_else(invalid)?;
    let installed = offers.get(placement.selected()).ok_or_else(invalid)?;
    let field = path.rsplit('/').next().unwrap_or_default();
    if let Some(own) = &installed.work.own {
        let result = read.result.as_str();
        if field != REASON_FIELD {
            if decides {
                let said = own.said(result);
                return said.map(|text| Some(json!(text))).ok_or_else(none);
            }
            // The next office reads the owner's words, never the identifier.
            return own
                .words(result)
                .map(|words| Some(json!(words)))
                .ok_or_else(none);
        }
        if decides && result == CLOSED_EXIT {
            return Ok(None);
        }
        if own.words(result).is_none() && result != COULD_NOT_DO {
            return Err(none());
        }
        let reason = read.output.as_ref().and_then(|o| o.get(REASON_FIELD));
        return Ok(reason.map(|reason| json!(reason)));
    }
    let output = read.output.as_ref().ok_or_else(none)?;
    let field = match installed.record() {
        Some(read) => read.field(path),
        None => Some(field),
    };
    let value = field.and_then(|field| output.get(field));
    value.map(|value| Some(json!(value))).ok_or_else(invalid)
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
    refusal("Predict procedure-deadline (Procedure deadline reached) only for the last activity, when it asks a question of your own, asks for a decision or waits for a correction.")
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

    /// Name each value that the start could not have, before it is only the
    /// whole event that does not match. A case usually has the same value as
    /// its input and in its event, and that is one finding.
    fn check_start(
        &self,
        selected: &str,
        start: &super::Start,
        mapping: &BTreeMap<&str, &str>,
        role: &Value,
    ) -> Result<()> {
        let escaped = registry_platform_yaml::escape_pointer_segment;
        let sample = self.events.get(selected);
        let mut found = Vec::new();
        for (&name, &path) in mapping {
            let label = role["properties"][name]["title"].as_str().unwrap_or(name);
            let input = &role["properties"][name];
            let event = path
                .split('/')
                .skip(1)
                .fold(start.event.0.as_value(), |at, key| {
                    super::super::event::field(at, key)
                });
            let given = self.start.get(name);
            let sent = sample.and_then(|values| values.get(path));
            let start = format!("/start/{}", escaped(name));
            let sample = format!("/events/{}/{}", escaped(selected), escaped(path));
            let checks = if given == sent {
                vec![(start, given, vec![input, event])]
            } else {
                vec![(start, given, vec![input]), (sample, sent, vec![event])]
            };
            for (place, value, schemas) in checks {
                let Some(value) = value.filter(|value| line(value)) else {
                    continue;
                };
                for schema in schemas {
                    let checked = first_violation(&compile_schema(schema)?, &json!(value));
                    let Err(Violation { expected, .. }) = checked else {
                        continue;
                    };
                    let error = CoordinatorError::new(
                        "scenario.source-event",
                        format!("Example {}: {label}: expected {expected}.", self.id),
                    )
                    .at("example.json", place)
                    .suggest("Give this field a value that is allowed here.");
                    found.extend(error.report().into_diagnostics());
                    break;
                }
            }
        }
        if found.is_empty() {
            return Ok(());
        }
        Err(CoordinatorError::from_diagnostics(&found))
    }

    /// The first entry has to be about the first activity.
    fn begins(&self, choices: &Choices, offers: &Offers) -> Result<()> {
        let first = destination(choices, "start", NEXT_EXIT);
        let mut placed = choices.placements.iter();
        let first = first.filter(|first| placed.any(|p| p.id == *first));
        match first {
            Some(first)
                if self
                    .reads
                    .first()
                    .is_none_or(|read| read.id.as_str() != first) =>
            {
                let (message, action) = unanswered(first, choices, offers);
                Err(CoordinatorError::new("procedure.draft", message)
                    .at("example.json", "/expect/reads/0")
                    .suggest(action))
            }
            _ => Ok(()),
        }
    }

    /// The request that the saved bindings prepare for one predicted visit.
    /// Name the activity that this entry has to continue with. The simulator
    /// would only find that a generated reply is missing. With `ends_later`, an
    /// ending in its place is left to the check of where the example ends.
    fn follows(
        &self,
        index: usize,
        choices: &Choices,
        offers: &Offers,
        returns: &BTreeMap<&str, &str>,
        ends_later: bool,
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
        let ends = choices.endings.iter().any(|end| end.id == expected);
        if expected == next || (ends && ends_later) {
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
        let earlier = &self.reads[..index];
        let installed = located::offered(self.reads[index].id.as_str(), choices, offers);
        let ask = installed.and_then(|installed| installed.ask());
        let decides = ask.is_some_and(|ask| ask.purpose == Purpose::Approval);
        let supplied =
            |visit: &str, path: &str| supplied(choices, offers, earlier, (visit, path), decides);
        asked::request(input, &self.start, &supplied)
    }

    /// The values that the procedure sends at this step, named as in `query`.
    fn prepared(
        &self,
        index: usize,
        choices: &Choices,
        offers: &Offers,
        bindings: &Value,
        replies: &Value,
    ) -> Result<Values> {
        let id = self.reads[index].id.as_str();
        let installed = located::offered(id, choices, offers).ok_or_else(invalid)?;
        if installed.after().is_some() {
            return called::expected_reference(choices, offers, bindings, id, replies);
        }
        let sent = self.sent(index, choices, offers, bindings)?;
        if let Some(ask) = installed.ask() {
            asked::shown(&sent, &ask)
        } else if installed.disposition().is_some() {
            restore::values(&sent["input"])
        } else if installed.record().is_some() {
            restore::values(&json!({REQUESTED:sent[REQUESTED]}))
        } else if installed.service_function().is_some() {
            restore::values(&sent)
        } else {
            restore::values(&sent["query"])
        }
    }

    /// One step whose request nobody has confirmed: each value under the name
    /// that `query` takes, and the step or the start that it comes from.
    fn unconfirmed(
        &self,
        index: usize,
        values: &Values,
        choices: &Choices,
        offers: &Offers,
        bindings: &Value,
    ) -> Result<Value> {
        let id = self.reads[index].id.as_str();
        let installed = located::offered(id, choices, offers).ok_or_else(invalid)?;
        let place = if installed.ask().is_some() {
            "/context/fields/snapshot/fields"
        } else if installed.disposition().is_some() {
            "/input/fields"
        } else if installed.record().is_some() || installed.service_function().is_some() {
            ""
        } else {
            "/query/fields"
        };
        let input = bindings[id]["input"]["fields"].pointer(place);
        let input = input.ok_or_else(invalid)?;
        let labels = installed.sent_labels()?;
        let fields = values.iter().map(|(name, value)| {
            let mut field = json!({"name":name,"value":value});
            if let Some(label) = labels.get(name) {
                field["label"] = json!(label);
            }
            let source = &input[name];
            match source["type"].as_str() {
                Some("input") => field["from"] = json!("start"),
                Some("step") => {
                    let step = source["step"].as_str().unwrap_or_default();
                    field["from"] = json!(step.strip_prefix("wait-").unwrap_or(step));
                }
                _ => {}
            }
            field
        });
        Ok(json!({"read":index,"id":id,"fields":fields.collect::<Vec<_>>()}))
    }

    /// Refuse a case that ends elsewhere, with the ending that it reaches.
    fn ends(
        &self,
        ended: crate::scenarios::Ended,
        choices: &Choices,
        offers: &Offers,
    ) -> Result<()> {
        let predicted = self.ending.as_ref().map(LocalId::as_str);
        let reached = ended.outcome.as_deref().filter(|id| !is_late_ending(id));
        // Any other state is no end that an example can predict.
        if reached == predicted
            || !matches!(ended.state.as_str(), "completed" | "deadline-exceeded")
        {
            return Ok(());
        }
        let mut error = match ended.cause {
            // The time of one result explains the other ending.
            Some(cause) => self.locate(
                choices,
                offers,
                "fixture.yaml",
                ("example.json", None),
                cause,
            ),
            None => {
                let name = |id| named(id, choices, offers);
                let (place, expected) = match predicted {
                    Some(id) => ("/expect/outcome/value", name(id)),
                    None => (
                        "/expect/outcome",
                        "that the whole procedure reaches its deadline".into(),
                    ),
                };
                let found = reached.map_or("the deadline of the whole procedure".into(), name);
                wrong("", format!("This example predicts {expected}, but it ends with {found}."),
                    "Correct the ending or a result in this example. If the example is right, change where the result leads in the procedure.")
                .at("example.json", place)
            }
        };
        error.code = "example.ends-elsewhere".into();
        let mut case = json!({"status":"ended-elsewhere"});
        if let Some(reached) = reached {
            case["outcome"] = json!(reached);
        }
        Err(error.with_members(json!({"case":case})))
    }

    /// Build the fixture of this example. With `prepared`, each step sends what
    /// the procedure prepares, whatever the example says, and the list says what.
    fn fixture(
        &self,
        choices: &Choices,
        starts: &Starts,
        offers: &Offers,
        bindings: &Value,
        prepared: Option<&mut Vec<Values>>,
    ) -> Result<String> {
        self.build(choices, starts, offers, bindings, prepared)
            .map_err(|error| self.explained("", None, error))
    }

    fn build(
        &self,
        choices: &Choices,
        starts: &Starts,
        offers: &Offers,
        bindings: &Value,
        mut prepared: Option<&mut Vec<Values>>,
    ) -> Result<String> {
        let selected = choices.start.as_ref().ok_or_else(invalid)?;
        let (alias, start) = starts[selected];
        let mapping = event_fields(start)?;
        let service = offers.values().find_map(|offer| offer.services.get(alias));
        let role = service.ok_or_else(invalid)?.role(&start.produces)?;
        self.check_start(selected, start, &mapping, role)?;
        self.check_events(starts)?;
        let names = mapping.keys().copied().collect::<Vec<_>>();
        verify(&self.start, &names, "/start")?;
        let sample = self.events.get(selected).ok_or_else(|| wrong(
            "/events",
            format!("events has no sample for the selected start {selected}."),
            "Supply a sample event for the selected start. Samples from earlier starts are for comparison only.",
        ))?;
        let clock = Clock::new(self.started_at.as_deref(), choices)?;
        let at = self.started_at.as_deref();
        let at = at.unwrap_or(super::super::event::SAMPLE_TIME);
        let mut event = super::super::event::sample_envelope(start, &mapping)?;
        event["time"] = json!(at);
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
        // The step whose own timer ends the case, and when.
        let mut own_limit = None;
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
                && (installed.ask().is_some_and(|ask| ask.timed()) || is_correction_read);
            let last = index + 1 == self.reads.len();
            if self.reads[..=index]
                .iter()
                .any(|read| read.revision.is_some())
            {
                self.follows(index, choices, offers, &correction_by_read, false)?;
            }
            if expires && !last {
                return Err(only_last_decision());
            }
            if last && expires == self.ending.is_some() {
                return Err(deadline_ending());
            }
            let filled;
            let prediction = match prepared.as_deref_mut() {
                None => prediction,
                Some(prepared) => {
                    let query = self.prepared(index, choices, offers, bindings, &replies)?;
                    prepared.push(query.clone());
                    filled = Prediction {
                        query: Some(query),
                        ..prediction.clone()
                    };
                    &filled
                }
            };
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
                let (reply, answer) = prediction.answer(
                    index,
                    visit,
                    placement,
                    installed,
                    &ask,
                    &sent,
                    (&clock, elapsed),
                )?;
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
                if expires && placement.keeps_waiting() {
                    let limit = choices.time_limit().ok_or_else(invalid)?;
                    let timer = placement.timer(Some(limit)).ok_or_else(invalid)?;
                    let reminded = placement.reminder_after_seconds.as_ref();
                    let due = reminded.filter(|_| prediction.reminder.is_some());
                    let read = reminded.map_or(0, |_| {
                        crate::scenarios::next_review_read(due.map(|seconds| seconds.get()))
                    });
                    let ends = elapsed + u64::from(clock.lasts(timer, elapsed)?).max(read);
                    if ends < clock.lasts(limit, 0)?.into() {
                        own_limit = Some((late_ending(id), ends));
                    }
                }
                elapsed += prediction.elapsed(placement, installed, &clock, elapsed)?;
                return Ok(());
            }
            if is_correction_read {
                let read = installed.record().ok_or_else(invalid)?;
                let rev_sample = prediction.revision.as_ref().ok_or_else(invalid)?;
                prediction.facts(index, installed, read)?;
                let sent = self.sent(index, choices, offers, bindings)?;
                prediction.requests(index, &sent)?;
                let (reply, at_str) = prediction.revision_reply(
                    installed,
                    read,
                    rev_sample,
                    (&clock, decision_elapsed),
                )?;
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
                .suggest(format!("Lower pending (the number of reports before the final one) to {most} or less, predict pending-at-limit (No answer in time) and its route, or allow a longer wait. Do the same in the draft if it keeps this example.")));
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
            reads.push(json!({"step":id,"connection":op.connection,"input":{"path":op.path,"query":prediction.query()?}}));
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
            elapsed += prediction.elapsed(placement, installed, &clock, elapsed)?;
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
        if prepared.is_some() {
            self.begins(choices, offers)?;
            for index in 0..self.reads.len() {
                self.follows(index, choices, offers, &correction_by_read, true)?;
            }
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
        let (state, outcome) = match (&self.ending, own_limit) {
            (Some(ending), _) => {
                path.push(ending.to_string());
                ("completed", json!({"type":"named","value":ending}))
            }
            (None, Some((ending, ends))) => {
                elapsed = ends;
                path.push(ending.clone());
                ("completed", json!({"type":"named","value":ending}))
            }
            (None, None) => {
                // The procedure stops exactly at its own limit, whatever the
                // sample times add up to.
                let limit = choices.time_limit().ok_or_else(invalid)?;
                elapsed = clock.lasts(limit, 0)?.into();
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
        "/expect/reads" => Some("/reads"),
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

    /// The first entry whose step is still open when its notice is due, and
    /// that does not say what happens to the notice. The simulator decides
    /// whether a notice goes out, and knows only the reply that is missing.
    fn notice_without_result(&self, choices: &Choices) -> Option<usize> {
        self.reads.iter().position(|read| {
            let mut placed = choices.placements.iter();
            let step = placed.find(|p| p.id == read.id.as_str());
            let after = step.and_then(|step| step.reminder_after_seconds.as_ref());
            let open = |after: u32| match &read.response {
                Some(response) => response.after_seconds.get() > after,
                None => [PENDING_EXIT, DEADLINE_RESULT].contains(&read.result.as_str()),
            };
            read.reminder.is_none() && after.is_some_and(|after| open(after.get()))
        })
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
        let notice = self.notice_without_result(choices);
        // Only a notice that goes out without its reply has this code.
        let is_notice = |code: &str| code.ends_with("scenario.reminder-reply");
        let place = |code: &str, path: &str| {
            if let Some(read) = notice.filter(|_| is_notice(code)) {
                return Some(format!("/expect/reads/{read}/reminder"));
            }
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
            // The call has no entry at all, so only the list can be named.
            if path == "/replies" && code.ends_with("scenario.reply") {
                return Some("/expect/reads".into());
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
        let place = |code: &str, path: &str| {
            let path = place(code, path)?;
            let pointer = owner_pointer(&path)?;
            Some(entry.map_or(path.clone(), |entry| format!("{entry}{pointer}")))
        };
        // The owner knows a notice and a step, and no reply of another product.
        let words = |code: &str, message: &str| {
            let mut placed = choices.placements.iter();
            let open = placed.find(|p| crate::scenarios::unanswered(message, &p.id));
            if let Some(open) = open {
                return Some(unanswered(&open.id, choices, offers));
            }
            let read = notice.filter(|_| is_notice(code))?;
            let step = named(self.reads[read].id.as_str(), choices, offers);
            Some((
                format!("In this example the notice about {step} goes out, because the office has not answered by then."),
                "Write reminder (what happened to the notice) for this step: accepted, refused, retryable or uncertain. Or let the office answer earlier.",
            ))
        };
        let ours = error
            .file
            .as_ref()
            .is_some_and(|f| f.as_os_str() == fixture);
        if let Some((message, action)) = words(&error.code, &error.message).filter(|_| ours) {
            error.message = message;
            error.suggested_action = Some(action.into());
        }
        let field = error.field.as_deref().filter(|_| ours);
        if let Some(path) = field.and_then(|field| place(&error.code, field)) {
            error.file = Some(Box::new(file.into()));
            error.field = Some(path.into());
        }
        for finding in &mut error.diagnostics {
            let Some(source) = finding.source.as_mut().filter(|s| s.file == fixture) else {
                continue;
            };
            if let Some((message, action)) = words(&finding.code, &finding.message) {
                finding.message = message;
                finding.suggested_action = action.into();
            }
            if let Some(path) = place(&finding.code, &finding.path) {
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

/// No end can be reached with this case. The refusal keeps its own code.
fn not_playable(error: CoordinatorError) -> CoordinatorError {
    error.with_members(json!({"case":{"status":"not-playable"}}))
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
    let mut example: Example = located::read(file, &text)?;
    let bindings = &candidate.draft["bindings"];
    // Where the case ends comes first. Until that is right, nobody has to
    // look at what its steps send.
    let mut prepared = Vec::new();
    let fixture = example
        .fixture(choices, starts, offers, bindings, Some(&mut prepared))
        .map_err(|error| not_playable(on_disk(file, &text, error)))?;
    let locate = |example: &Example, error| {
        let error = example.locate(choices, offers, "fixture.yaml", (file, None), error);
        on_disk(file, &text, error)
    };
    let ended = candidate
        .ending(fixture.as_bytes())
        .map_err(|error| not_playable(locate(&example, error)))?;
    example
        .ends(ended, choices, offers)
        .map_err(|error| on_disk(file, &text, error))?;
    let mut sent = Vec::new();
    for (index, values) in prepared.into_iter().enumerate() {
        if example.reads[index].query.is_none() {
            sent.push(example.unconfirmed(index, &values, choices, offers, bindings)?);
            example.reads[index].query = Some(values);
        }
    }
    let fixture = example
        .fixture(choices, starts, offers, bindings, None)
        .map_err(|error| on_disk(file, &text, error))?;
    let mut case = candidate
        .try_fixture(fixture.as_bytes(), diagnostics)
        .map_err(|error| locate(&example, error))?;
    if case["outcome"].as_str().is_some_and(is_late_ending) {
        case["outcome"] = Value::Null;
        case["state"] = json!("deadline-exceeded");
    }
    if !sent.is_empty() {
        case["status"] = json!("not-confirmed");
        case["sent"] = json!(sent);
    }
    for member in ["lastDays", "reminders"] {
        let entries = case.get_mut(member).and_then(Value::as_array_mut);
        let entries = entries.into_iter().flatten();
        // The simulator names the wait that the draft writes for a step.
        for step in entries.filter_map(|entry| entry.get_mut("step")) {
            let wait = step.as_str().unwrap_or_default();
            *step = json!(wait.strip_prefix("wait-").unwrap_or(wait));
        }
    }
    if case.get("lastDays").is_some() {
        case["lastDaysNote"] = json!("These are the last days of this example only. Another case starts on another day. Weekends and holidays count like every other day, and the law can say something else.");
    }
    Ok(json!({"capability":"procedure-example/v1","case":case}))
}

// A finding about one example, at its own entry in the collection.
fn in_collection(index: usize, mut error: CoordinatorError) -> CoordinatorError {
    if !error.diagnostics.is_empty() {
        for finding in &mut error.diagnostics {
            let own = finding.source.as_mut().filter(|s| s.file == "example.json");
            if let Some(source) = own {
                source.file = COLLECTION.into();
                finding.path = format!("/examples/{index}{}", finding.path);
            }
        }
        return error;
    }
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
            .fixture(choices, starts, offers, &candidate.draft["bindings"], None)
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
    require_coverage(choices, offers, &collection.examples, false)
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
    let mut report = json!({"capability":"procedure-checked/v1","examples":cases.len(),
        "procedure":workflow["project"],"files":files});
    if let Some(base) = base {
        report["replaces"] =
            json!({"version":base.identity.version,"files":base.files.keys().collect::<Vec<_>>()});
    }
    Ok(report)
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

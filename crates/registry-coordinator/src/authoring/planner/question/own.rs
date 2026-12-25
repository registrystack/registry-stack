// SPDX-License-Identifier: Apache-2.0
//! A question that the owner of a procedure wrote. It becomes the same request
//! as the question of an installed service. The general policy of the office
//! has one result field, and the answers narrow it to the owner's choices.
use super::{Answer, Ask, Office, Policy, Purpose, Source, Subject, WhenLate, CLOSED_EXIT};
use crate::{
    authoring::{
        planner::{
            identity::Record,
            lines::{self, WorkLeft},
            valid_line, CoordinatorService, Fact, Offer, Read, Supply, Uses, Work, PENDING_EXIT,
        },
        procedure::packs::{
            Part, QuestionOutcome, Questions, ResultOf, INSTRUCTIONS, MAXIMUM_INSTRUCTIONS,
        },
        FieldName, Schema,
    },
    definition::TimeLimit,
    CoordinatorError, Result,
};
use registry_platform_yaml::{
    lookalike_local_id_pairs, DisplayText, ForeignValue, LocalId, UniqueList,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// The office could not answer and says why. Every question has this result.
pub(in crate::authoring::planner) const COULD_NOT_DO: &str = QuestionOutcome::CouldNotDo.id();
/// The outcome of the general answer policy for each of the owner's answers.
pub(in crate::authoring::planner) const DONE: &str = QuestionOutcome::Done.id();
/// The result field of the general answer policy.
pub(in crate::authoring::planner) const RESULT_FIELD: &str = "result";
/// Where the office's public reason stands in its answer.
pub(in crate::authoring::planner) const REASON_FIELD: &str = "publicReason";
const MAXIMUM_ANSWERS: usize = 10;

/// A question for an installed office, in the owner's own words.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring::planner) struct OwnQuestion {
    /// The question on one line, as the staff read it.
    question: DisplayText,
    /// What the staff need to know to answer, in one paragraph. Everyone in the
    /// office can read it, so it names no person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(max = 2000)))]
    instructions: Option<DisplayText>,
    /// Facts shown with the question, from the list of the chosen office.
    #[serde(default, skip_serializing_if = "none_chosen")]
    facts: UniqueList<LocalId>,
    /// The answers that the staff choose from, in the order they are shown.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 10)))]
    answers: Vec<OwnAnswer>,
}

fn none_chosen(facts: &UniqueList<LocalId>) -> bool {
    facts.is_empty()
}

/// One answer. Its identifier stays the same when the words change.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct OwnAnswer {
    /// Name of the result that a route can start from.
    id: LocalId,
    /// The answer as the staff read it, with at most 120 characters.
    #[cfg_attr(feature = "schema", schemars(length(max = 120)))]
    label: DisplayText,
}

/// The version of one record that a question is about.
pub(in crate::authoring::planner) struct About<'a> {
    /// The supplied type that holds the names of the record.
    pub fact: Fact<'a>,
    pub record: Record<'a>,
    /// Whether the start names no record, so that every case which reads this
    /// version asks the same question and gets the same answer.
    pub shared: bool,
}

/// What an owner's step adds to the contract of an ordinary question.
#[derive(Debug)]
pub(in crate::authoring::planner) struct Own {
    text: DisplayText,
    instructions: Option<DisplayText>,
    /// What the tool adds to the instructions about the owner's time.
    limit_line: Option<String>,
    when_late: Option<WhenLate>,
    /// Whether other cases can get the answer to this question.
    shared: bool,
    show: BTreeMap<FieldName, Source>,
    reference: Source,
    subject: Subject,
    /// The one office that the owner chose, with its general policy.
    offices: BTreeMap<LocalId, Office>,
    /// The owner's answers in their order.
    answers: Vec<(LocalId, Answer)>,
    could_not_do: Answer,
    /// The types of the answer and of the public reason, in this order.
    produces: [LocalId; 2],
    /// The pack that supplies each input slot.
    packs: BTreeMap<LocalId, String>,
    /// What the office calls each displayed fact.
    titles: BTreeMap<FieldName, DisplayText>,
}

/// The name under which the answers of an office supply facts. No alias of a
/// service has this form.
pub(in crate::authoring::planner) fn supplier(office: &LocalId) -> String {
    format!("@{office}")
}

/// The type in which an office supplies this part of its answer.
pub(in crate::authoring::planner) fn part(part: Part) -> LocalId {
    let name = match part {
        Part::Answer => "answer",
        Part::Reason => "reason",
    };
    LocalId::new(name).expect("a fixed local identifier")
}

/// The pack, the type and the field that hold this part of an office's answer.
pub(in crate::authoring::planner) fn supplied(
    result: &ResultOf,
) -> (String, LocalId, &'static str) {
    let field = match result.part {
        Part::Answer => RESULT_FIELD,
        Part::Reason => REASON_FIELD,
    };
    (supplier(&result.office), part(result.part), field)
}

/// Refuse one member of the question. The caller adds the place of the step.
fn refused(
    member: impl Into<String>,
    message: impl Into<String>,
    action: impl Into<String>,
) -> CoordinatorError {
    CoordinatorError::new("procedure.draft", message)
        .at("choices.json", member)
        .suggest(action)
}

impl OwnQuestion {
    /// The facts that the owner chose, in their order.
    pub(in crate::authoring::planner) fn facts(&self) -> &[LocalId] {
        &self.facts
    }

    /// Check every text and name that needs no office.
    pub(in crate::authoring::planner) fn check(&self) -> Result<()> {
        if !valid_line(&self.question) {
            return Err(refused(
                "/question",
                "The question is not one nonblank line of at most 512 bytes.",
                "Write one short question. Put what the staff need to know in instructions.",
            ));
        }
        if let Some(text) = &self.instructions {
            // The screen of the staff does not keep line breaks.
            if text.trim().is_empty() || text.chars().any(char::is_control) {
                return Err(refused(
                    "/instructions",
                    "The instructions are not one paragraph of text.",
                    "Remove the line breaks, or leave out instructions when there are none.",
                ));
            }
            let extra = text.chars().count().saturating_sub(MAXIMUM_INSTRUCTIONS);
            if extra > 0 {
                return Err(refused(
                    "/instructions",
                    format!("The instructions have {extra} characters too many."),
                    format!("Use at most {MAXIMUM_INSTRUCTIONS} characters."),
                ));
            }
        }
        if !(1..=MAXIMUM_ANSWERS).contains(&self.answers.len()) {
            return Err(refused(
                "/answers",
                "A question needs between one and ten answers.",
                format!(
                    "Write the answers that the staff choose from. The result \"{}\" is always there.",
                    lines::COULD_NOT_DO
                ),
            ));
        }
        let mut words = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for (index, answer) in self.answers.iter().enumerate() {
            let place = format!("/answers/{index}");
            if matches!(
                answer.id.as_str(),
                COULD_NOT_DO | CLOSED_EXIT | PENDING_EXIT
            ) {
                return Err(refused(
                    format!("{place}/id"),
                    "This identifier belongs to a result that every question has.",
                    "Choose another identifier for this answer.",
                ));
            }
            if !ids.insert(answer.id.as_str()) {
                return Err(refused(
                    format!("{place}/id"),
                    "Two answers have the same identifier.",
                    "Give each answer an identifier of its own.",
                ));
            }
            let most = registry_casework_client::MAXIMUM_REVIEW_CONSTRAINT_TITLE_CHARS;
            if !valid_line(&answer.label) || answer.label.chars().count() > most {
                return Err(refused(
                    format!("{place}/label"),
                    format!("This answer is not one nonblank line of at most {most} characters."),
                    "Write a short answer without line breaks.",
                ));
            }
            // The staff could not tell two equal answers apart.
            if !words.insert(registry_platform_yaml::display_text_comparison_key(
                &answer.label,
            )) {
                return Err(refused(
                    format!("{place}/label"),
                    "Two answers have the same words.",
                    "Give each answer words of its own.",
                ));
            }
        }
        let reserved = [COULD_NOT_DO, CLOSED_EXIT, PENDING_EXIT];
        if !lookalike_local_id_pairs(ids.into_iter().chain(reserved)).is_empty() {
            return Err(refused(
                "/answers",
                "Two results have identifiers that look alike.",
                "Give each answer an identifier that is clearly different from every other result.",
            ));
        }
        Ok(())
    }

    /// The first member of this question that its generated request says in
    /// other words. The request repeats the owner's words, so no change of an
    /// installation makes the two differ. A request of another shape says
    /// nothing about them.
    pub(in crate::authoring::planner) fn reworded(
        &self,
        input: &serde_json::Value,
    ) -> Option<&'static str> {
        let fields = &input["fields"];
        let other = |said: &serde_json::Value, own| !said.is_null() && *said != own;
        if other(&fields["title"]["value"], json!(self.question)) {
            return Some("question");
        }
        let shown = &fields["context"]["fields"]["snapshot"]["fields"][INSTRUCTIONS]["value"];
        if let Some((own, text)) = self.instructions.as_ref().zip(shown.as_str()) {
            // The sentence about the time can follow the owner's text, so a
            // text that was cut off after a word cannot be told from it.
            let rest = text.strip_prefix(own.as_str());
            if !rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(' ')) {
                return Some("instructions");
            }
        }
        let said = fields["resultConstraints"]["value"][RESULT_FIELD]["oneOf"].as_array()?;
        let mut pairs = said.iter().zip(&self.answers);
        let differ = said.len() != self.answers.len()
            || pairs.any(|(said, own)| {
                other(&said["const"], json!(own.id)) || other(&said["title"], json!(own.label))
            });
        differ.then_some("answers")
    }

    /// The installed work that this question stands for. `about` names the
    /// version of the record it is about. `shown` holds each chosen fact with its label.
    /// `late` holds the owner's choice and the time after which the office is
    /// late, if the owner set one.
    pub(in crate::authoring::planner) fn offer(
        &self,
        label: DisplayText,
        (office, questions): (&LocalId, &Questions),
        about: About,
        shown: Vec<(LocalId, DisplayText, (String, LocalId), FieldName)>,
        late: (Option<WhenLate>, Option<TimeLimit>),
    ) -> Result<Offer> {
        let (when_late, after) = late;
        let limit_line = after.map(lines::answer_within);
        if let (Some(text), Some(line)) = (&self.instructions, &limit_line) {
            // The owner's text is never cut, and a space stands between them.
            let needs = line.chars().count() + 1;
            let extra = (text.chars().count() + needs).saturating_sub(MAXIMUM_INSTRUCTIONS);
            if extra > 0 {
                return Err(refused(
                    "/instructions",
                    format!("The instructions have {extra} characters too many. The system adds the sentence \"{line}\", which needs room for {needs} characters."),
                    format!("Use at most {} characters.", MAXIMUM_INSTRUCTIONS - needs),
                ));
            }
        }
        let mut slots = BTreeMap::<(String, LocalId), LocalId>::new();
        let mut slot = |pack: &str, role: &LocalId| -> Result<LocalId> {
            let next = LocalId::new(format!("input-{}", slots.len() + 1))
                .map_err(|_| refused("/facts", "Too many facts.", "Choose fewer facts."))?;
            let key = (pack.to_owned(), role.clone());
            Ok(slots.entry(key).or_insert(next).clone())
        };
        let record = about.record;
        let held = slot(about.fact.0, about.fact.1)?;
        let of_record = |field: &str| Source {
            slot: held.clone(),
            field: FieldName(field.to_owned()),
        };
        let mut show = BTreeMap::new();
        let mut titles = BTreeMap::new();
        for (id, title, (pack, role), field) in shown {
            let name = FieldName(id.to_string());
            let source = Source {
                slot: slot(&pack, &role)?,
                field,
            };
            titles.insert(name.clone(), title);
            show.insert(name, source);
        }
        let policy = Policy {
            id: questions.policy.clone(),
            version: None,
            digest: None,
        };
        let own = Own {
            text: self.question.clone(),
            instructions: self.instructions.clone(),
            limit_line,
            when_late,
            shared: about.shared,
            show,
            reference: of_record(record.reference),
            subject: Subject {
                source: record.source.clone(),
                kind: record.kind.clone(),
                id_from: of_record(record.id),
                version_from: of_record(record.version),
                digest_from: None,
            },
            offices: BTreeMap::from([(office.clone(), Office { policy })]),
            answers: self
                .answers
                .iter()
                .map(|answer| {
                    let label = answer.label.clone();
                    (answer.id.clone(), Answer { label })
                })
                .collect(),
            could_not_do: Answer {
                label: DisplayText::new(lines::COULD_NOT_DO).expect("a fixed text"),
            },
            produces: [part(Part::Answer), part(Part::Reason)],
            packs: slots
                .iter()
                .map(|((pack, _), slot)| (slot.clone(), pack.clone()))
                .collect(),
            titles,
        };
        Ok(Offer {
            label,
            kind: Work::AskForAnswer,
            inputs: slots
                .into_iter()
                .map(|((_, role), slot)| (slot, role))
                .collect(),
            query: BTreeMap::new(),
            operation: operation(),
            decision: None,
            question: None,
            review: None,
            classification: None,
            expose: None,
            record: None,
            disposition: None,
            function: None,
            own: Some(own),
        })
    }
}

impl Own {
    pub(in crate::authoring::planner) fn ask(&self) -> Ask<'_> {
        let answers = self.answers.iter();
        let answers = answers.map(|(id, answer)| (id.as_str(), &answer.label));
        Ask {
            purpose: Purpose::Answer,
            text: &self.text,
            show: &self.show,
            reference: &self.reference,
            subject: &self.subject,
            results: answers
                .chain([(COULD_NOT_DO, &self.could_not_do.label)])
                .collect(),
            offices: &self.offices,
            results_of: None,
            own: Some(self),
        }
    }

    /// Every result of the step, the owner's answers first. A step that keeps
    /// waiting never ends without one of the office.
    pub(in crate::authoring::planner) fn exits(&self) -> Vec<String> {
        let waits = self.when_late.as_ref().is_some_and(WhenLate::keeps_waiting);
        self.answers()
            .chain([COULD_NOT_DO, CLOSED_EXIT])
            .chain((!waits).then_some(PENDING_EXIT))
            .map(str::to_owned)
            .collect()
    }

    /// The owner's answers, without the results that every question has.
    pub(in crate::authoring::planner) fn answers(&self) -> impl Iterator<Item = &str> + '_ {
        self.answers.iter().map(|(id, _)| id.as_str())
    }

    /// Casework keeps what the office wrote after every result but a closed
    /// request, so a later step can use it on any of these routes.
    pub(in crate::authoring::planner) fn supplies(&self) -> Vec<Supply<'_>> {
        let [answer, reason] = &self.produces;
        vec![
            Supply {
                on_exits: self.answers().collect(),
                produces: answer,
            },
            Supply {
                on_exits: self.answers().chain([COULD_NOT_DO]).collect(),
                produces: reason,
            },
        ]
    }

    /// Where the answer of the office holds a field of a supplied type.
    pub(in crate::authoring::planner) fn supplied_path(field: &str) -> String {
        match field {
            RESULT_FIELD => format!("/{RESULT_FIELD}/{RESULT_FIELD}"),
            _ => format!("/{field}"),
        }
    }

    /// The owner's words for one of the answers.
    pub(in crate::authoring::planner) fn words(&self, answer: &str) -> Option<&str> {
        let mut answers = self.answers.iter();
        let (_, answer) = answers.find(|(id, _)| id.as_str() == answer)?;
        Some(answer.label.as_str())
    }

    /// The question with this result, as another office reads it. The answer
    /// alone could mean anything to somebody who did not see the question. The
    /// marks show where the question ends, also when it is several sentences.
    pub(in crate::authoring::planner) fn said(&self, result: &str) -> Option<String> {
        let words = match result {
            COULD_NOT_DO => lines::NOT_CHECKED,
            CLOSED_EXIT => lines::CLOSED,
            answer => self.words(answer)?,
        };
        Some(format!("\"{}\" {words}", self.text.trim_end()))
    }

    /// The pack that supplies this slot.
    pub(in crate::authoring::planner) fn pack(&self, slot: &LocalId) -> &str {
        &self.packs[slot]
    }

    /// Whether this displayed fact is a public reason, which an earlier office
    /// can leave out.
    pub(in crate::authoring::planner) fn optional(&self, name: &str) -> bool {
        let mut show = self.show.iter();
        show.any(|(fact, source)| {
            fact.0 == name
                && source.field.0 == REASON_FIELD
                && self.pack(&source.slot).starts_with('@')
        })
    }

    /// What the office calls a displayed fact.
    pub(in crate::authoring::planner) fn title(&self, name: &str) -> Option<&str> {
        let mut titles = self.titles.iter();
        let (_, title) = titles.find(|(fact, _)| fact.0 == name)?;
        Some(title.as_str())
    }

    /// The display value that no fact supplies: the owner's instructions and
    /// after them the sentence about the time.
    pub(in crate::authoring::planner) fn instructions(&self) -> Option<(&'static str, String)> {
        let text = self.instructions.as_ref().map(|text| text.as_str());
        let parts = text.into_iter().chain(self.limit_line.as_deref());
        let parts = parts.collect::<Vec<_>>();
        (!parts.is_empty()).then(|| (INSTRUCTIONS, parts.join(" ")))
    }

    /// The owner's choice for a late step, with what it does. `left` is the work
    /// after a closed case.
    pub(in crate::authoring::planner) fn late(&self, left: WorkLeft) -> Option<serde_json::Value> {
        self.when_late.as_ref().map(|late| late.describe(left))
    }

    /// Add what an owner's question has beyond that of a service. A public
    /// reason is optional with an answer, and always there without one.
    pub(super) fn describe(&self, entry: &mut serde_json::Value) {
        entry["couldNotDo"] = json!({"exit":COULD_NOT_DO,"label":lines::COULD_NOT_DO});
        let supplies = self.supplies().into_iter();
        entry["supplies"] = supplies
            .map(|output| json!({"role":output.produces,"exits":output.on_exits}))
            .collect();
        if let Some(text) = &self.instructions {
            entry["instructions"] = json!(text);
        }
        if let Some(line) = &self.limit_line {
            entry["limitLine"] = json!(line);
        }
        if self.shared {
            entry["sharedAnswer"] = json!(lines::SHARED_ANSWER);
        }
        // The installation names the policy. Only the review service can
        // confirm that it holds one with these outcomes and facts.
        entry["policiesVerified"] = json!(false);
    }

    /// The owner's answers as the only choices of the policy's result field.
    pub(super) fn constraints(&self) -> serde_json::Value {
        let choices = self
            .answers
            .iter()
            .map(|(id, answer)| json!({"const":id,"title":answer.label}))
            .collect::<Vec<_>>();
        json!({(RESULT_FIELD): {"oneOf":choices}})
    }
}

impl CoordinatorService {
    /// An office as the supplier of its own answers. Its types say what a later
    /// step can take from them.
    pub(in crate::authoring::planner) fn of_office(
        office: &DisplayText,
        connection: &LocalId,
        offers: BTreeMap<LocalId, Offer>,
    ) -> Self {
        let text = |field: &str, title: &str| {
            Schema(ForeignValue(json!({"type":"object",
                "title":format!("{title} of the office {office}"),
                "additionalProperties":false,"required":[field],
                "properties":{(field):{"type":"string"}}})))
        };
        Self {
            release: None,
            entry_file: String::new(),
            members: BTreeMap::new(),
            contracts: BTreeMap::new(),
            types: BTreeMap::from([
                (part(Part::Answer), text(RESULT_FIELD, "Answer")),
                (part(Part::Reason), text(REASON_FIELD, "Public reason")),
            ]),
            starts: BTreeMap::new(),
            operations: BTreeMap::from([(
                operation(),
                Read {
                    uses: Uses::SubmitReviewRequest,
                    connection: connection.clone(),
                    action: None,
                    service_function: None,
                    path: None,
                    response_schema: None,
                    completions: BTreeMap::new(),
                },
            )]),
            offers,
        }
    }
}

/// The operation that asks the office.
pub(in crate::authoring::planner) fn operation() -> LocalId {
    LocalId::new("ask").expect("a fixed local identifier")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_words_that_are_there_and_differ_count_as_reworded() {
        let question: OwnQuestion = serde_json::from_value(json!({
            "question":"Is it free?","instructions":"Call Ana.",
            "answers":[{"id":"free","label":"Yes"}]
        }))
        .unwrap();
        let request = |title: &str, shown: &str, label: &str| {
            json!({"fields":{
                "title":{"value":title},
                "context":{"fields":{"snapshot":{"fields":{(INSTRUCTIONS):{"value":shown}}}}},
                "resultConstraints":{"value":{(RESULT_FIELD):{"oneOf":[{"const":"free","title":label}]}}}
            }})
        };
        let whole = "Call Ana. Please answer within 1 day.";
        for (input, member) in [
            (request("Is it free?", "Call Ana.", "Yes"), None),
            (request("Is it free?", whole, "Yes"), None),
            (request("Is it clean?", whole, "Yes"), Some("question")),
            (
                request("Is it free?", "Call Bo.", "Yes"),
                Some("instructions"),
            ),
            (request("Is it free?", whole, "No"), Some("answers")),
            // A later release can write the request in another shape.
            (json!({"fields":{"heading":{"value":"Is it free?"}}}), None),
        ] {
            assert_eq!(question.reworded(&input), member, "{input}");
        }
    }
}

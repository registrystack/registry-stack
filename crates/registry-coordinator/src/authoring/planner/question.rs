// SPDX-License-Identifier: Apache-2.0
//! A request to an office. The installed service fixes its wording, the
//! disclosed fields, the possible results and one reviewed policy per office.
//! An answer is information for later work. It never approves anything. A
//! decision is the status the office's approval policy records, never the name
//! of an outcome.
use super::{
    invalid, record,
    record_read::{RECORD_ID, REVISION},
    request::Source,
    valid_line, CoordinatorService, InstalledOffer, Offer, Outputs, Uses, Work, PENDING_EXIT,
};
use crate::{
    authoring::{
        activities::CLOSED_STATUSES,
        procedure::packs::{Part, ResultOf},
        FieldName,
    },
    definition::{Fields, Member, Reference},
    CoordinatorError, Result,
};
use registry_platform_yaml::{Digest, DisplayText, ExternalId, LocalId};
use registry_review_protocol::{ContentDigest, PolicyBinding, SubjectBinding};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

mod late;
mod own;
pub(super) use late::WhenLate;
pub(super) use own::{
    supplied, supplier, About, Own, OwnQuestion, COULD_NOT_DO, DONE, REASON_FIELD, RESULT_FIELD,
};

/// Casework can close a request that nobody answered.
pub(super) const CLOSED_EXIT: &str = "closed-without-answer";
pub(super) const CHANGES_REQUESTED_EXIT: &str = "changes-requested";
pub(super) const COMPLETION: &str = "result";
pub(super) const RESULT: &str = "/result";
const DIGEST: &str = "^sha256:[0-9a-f]{64}$";

/// A question answered by an officer under a reviewed answer policy.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Question {
    /// The question as the officer reads it.
    text: DisplayText,
    /// Fields shown with the question. Keys are names in the policy's display.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "super::request::query_schema")
    )]
    show: BTreeMap<FieldName, Source>,
    /// Reference that lets the requester recognize this request. The officer receives it.
    reference: Source,
    /// The exact version the question concerns. The officer receives it.
    subject: Subject,
    /// Every outcome the policies declare. Keys are the outcome identifiers.
    pub answers: BTreeMap<LocalId, Answer>,
    /// Offices that can answer. Keys are prepared offices in dependencies.yaml.
    offices: BTreeMap<LocalId, Office>,
}

/// A decision an office makes under a reviewed approval policy.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Review {
    /// The decision to make, as the officer reads it.
    text: DisplayText,
    /// Fields shown with the request. Keys are names in the policy's display.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "super::request::query_schema")
    )]
    show: BTreeMap<FieldName, Source>,
    /// What other offices answered earlier in the case, to questions of the
    /// procedure's owner. Keys are further names in the policy's display, which
    /// must not require them. An answer is shown with its question. A public
    /// reason is free text and can name a person. Omit it to show no answers.
    #[serde(default, rename = "resultsOf")]
    results_of: BTreeMap<FieldName, ResultOf>,
    /// Reference that lets the requester recognize this request. The officer receives it.
    reference: Source,
    /// The exact version to decide on. The officer receives it.
    subject: Subject,
    /// Every status the policies' outcomes settle with. An approval policy always has approved.
    #[cfg_attr(feature = "schema", schemars(schema_with = "decisions_schema"))]
    decisions: BTreeMap<Decision, Decided>,
    /// Offices that can decide. Keys are prepared offices in dependencies.yaml.
    offices: BTreeMap<LocalId, Office>,
}

// The keys are status values, spelled as the review service returns them.
#[cfg(feature = "schema")]
fn decisions_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "minProperties": 1,
        "propertyNames": {"allOf": [
            generator.subschema_for::<LocalId>(), generator.subschema_for::<Decision>()
        ]},
        "additionalProperties": generator.subschema_for::<Decided>()
    })
}

/// Status that an outcome of an approval policy settles with.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum Decision {
    Approved,
    Rejected,
    ChangesRequested,
}

impl Decision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::ChangesRequested => "changes-requested",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Decided {
    /// The decision as the owner reads it. The label never selects a route.
    label: DisplayText,
}

/// The exact version an office is asked about. When a record read supplies any
/// part, the identifier, version and digest all come from that same read.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Subject {
    /// Source of the subject, as registered with the review service.
    source: LocalId,
    /// Type of the subject in that source.
    #[serde(rename = "type")]
    kind: LocalId,
    /// Where the identifier of the subject comes from.
    id_from: Source,
    /// Where the version of the subject read before asking comes from.
    version_from: Source,
    /// Where the SHA-256 digest of that version comes from.
    // Only a question that an owner wrote has none. The engine supplies it.
    #[serde(deserialize_with = "present")]
    #[cfg_attr(feature = "schema", schemars(with = "Source"))]
    digest_from: Option<Source>,
}

/// A member that every installed service has to declare.
fn present<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Answer {
    /// The answer as the officer reads it. The label grants no authority.
    label: DisplayText,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Office {
    /// Exact reviewed policy this office works under. A question needs one with
    /// purpose answer, and a review one with purpose approval.
    policy: Policy,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Policy {
    /// Policy identifier in the review service.
    id: LocalId,
    /// Exact policy version.
    // An owner's question names the policy of its office without a version.
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "ExternalId"))]
    version: Option<ExternalId>,
    /// Digest of the compiled policy at that version.
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Digest"))]
    digest: Option<Digest>,
}

impl Office {
    /// The whole pin. Its digest covers the purpose of the policy. The general
    /// policy of an office has only a name here.
    pub(super) fn policy(&self) -> [&str; 3] {
        let Policy {
            id,
            version,
            digest,
        } = &self.policy;
        [
            id.as_str(),
            version.as_ref().map_or("", ExternalId::as_str),
            digest.as_ref().map_or("", Digest::as_str),
        ]
    }
}

impl Subject {
    /// Each part by the name it has in the review request.
    fn fields(&self) -> impl Iterator<Item = (&'static str, &Source)> {
        [("id", &self.id_from), ("version", &self.version_from)]
            .into_iter()
            .chain(self.digest_from.iter().map(|source| ("digest", source)))
    }
}

/// Purpose of the reviewed policy, as the review service names it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Purpose {
    Answer,
    Approval,
}

impl Purpose {
    /// Name of the contract in the service and of its description in a report.
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Answer => "question",
            Self::Approval => "review",
        }
    }
}

/// What both kinds of request send to an office.
#[derive(Clone)]
pub(super) struct Ask<'a> {
    pub purpose: Purpose,
    text: &'a DisplayText,
    pub show: &'a BTreeMap<FieldName, Source>,
    reference: &'a Source,
    subject: &'a Subject,
    /// Declared answers or decision statuses, with their labels.
    results: Vec<(&'a str, &'a DisplayText)>,
    pub offices: &'a BTreeMap<LocalId, Office>,
    /// Earlier answers that a decision shows too.
    results_of: Option<&'a BTreeMap<FieldName, ResultOf>>,
    /// Present for a question that the owner of the procedure wrote.
    pub own: Option<&'a Own>,
}

impl Offer {
    pub(super) fn ask(&self) -> Option<Ask<'_>> {
        if let Some(own) = &self.own {
            return Some(own.ask());
        }
        if let Some(review) = &self.review {
            return Some(Ask {
                purpose: Purpose::Approval,
                text: &review.text,
                show: &review.show,
                reference: &review.reference,
                subject: &review.subject,
                results: review
                    .decisions
                    .iter()
                    .map(|(status, decided)| (status.as_str(), &decided.label))
                    .collect(),
                offices: &review.offices,
                results_of: Some(&review.results_of),
                own: None,
            });
        }
        let question = self.question.as_ref()?;
        Some(Ask {
            purpose: Purpose::Answer,
            text: &question.text,
            show: &question.show,
            reference: &question.reference,
            subject: &question.subject,
            results: question
                .answers
                .iter()
                .map(|(id, answer)| (id.as_str(), &answer.label))
                .collect(),
            offices: &question.offices,
            results_of: None,
            own: None,
        })
    }
}

impl<'a> Ask<'a> {
    /// Identifiers of the declared answers or statuses.
    pub(super) fn results(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.results.iter().map(|(id, _)| *id)
    }

    pub(super) fn labels(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        self.results.iter().map(|(id, label)| (*id, label.as_str()))
    }

    /// The words of the service for a declared answer or status.
    pub(super) fn label(&self, exit: &str) -> Option<&'a str> {
        let declared = self.results.iter().find(|(id, _)| *id == exit);
        declared.map(|(_, label)| label.as_str())
    }

    /// The earlier answers of other offices that this request shows, by name.
    pub(super) fn results_of(&self) -> impl Iterator<Item = (&'a FieldName, &'a ResultOf)> {
        self.results_of.into_iter().flatten()
    }

    /// Whether the request can leave out this displayed name.
    pub(super) fn optional(&self, name: &str) -> bool {
        self.own.is_some_and(|own| own.optional(name))
            || self.results_of().any(|(other, _)| other.0 == name)
    }

    /// Whether an example can say when the office answers. The sample answer
    /// to the question of a service always arrives at once.
    pub(super) fn timed(&self) -> bool {
        self.purpose == Purpose::Approval || self.own.is_some()
    }

    /// Whether an office can record this status at a time of its own.
    pub(super) fn records(&self, status: &str) -> bool {
        self.timed() && (self.results().any(|id| id == status) || self.closed().contains(&status))
    }

    /// Results for a request that ended without an answer or a decision.
    pub(super) fn closed(&self) -> &'static [&'static str] {
        match self.purpose {
            Purpose::Answer => &[CLOSED_EXIT],
            Purpose::Approval => &CLOSED_STATUSES,
        }
    }

    pub(super) fn sources(&self) -> impl Iterator<Item = &'a Source> {
        self.show
            .values()
            .chain([self.reference])
            .chain(self.subject.fields().map(|(_, source)| source))
    }

    /// The role that supplies this review's subject when id, version and digest
    /// all come from the same input slot.
    pub(super) fn subject_role<'b>(&self, offer: &'b Offer) -> Option<&'b LocalId> {
        offer.inputs.get(self.subject_slot()?)
    }

    /// The one input slot behind the subject's id, version and digest.
    pub(super) fn subject_slot(&self) -> Option<&'a LocalId> {
        let slot = &self.subject.id_from.slot;
        let mut parts = self.subject.fields();
        parts
            .all(|(_, source)| source.slot == *slot)
            .then_some(slot)
    }

    /// What the review service knows the subject by, beside its values: its
    /// source, its type and the fields that hold its identifier and version.
    pub(super) fn subject_identity(&self) -> [&'a str; 4] {
        let subject = self.subject;
        [
            subject.source.as_str(),
            subject.kind.as_str(),
            subject.id_from.field.0.as_str(),
            subject.version_from.field.0.as_str(),
        ]
    }

    /// Required fields of `role` visible to the approving office (shown in
    /// `show` or bound in `subject`).
    pub(super) fn visible_facts(&self, offer: &Offer, role: &LocalId) -> BTreeSet<&str> {
        self.show
            .values()
            .chain(self.subject.fields().map(|(_, source)| source))
            .filter(|source| offer.inputs.get(&source.slot) == Some(role))
            .map(|source| source.field.0.as_str())
            .collect()
    }

    fn check(&self, service: &CoordinatorService, offer: &Offer) -> Result<()> {
        if !valid_line(self.text) || self.results.iter().any(|(_, label)| !valid_line(label)) {
            return Err(invalid(
                "Write the request and each answer or decision on one line of at most 512 bytes.",
            ));
        }
        service.check_fields(offer, self.show)?;
        for source in self.sources() {
            service.check_field(offer, source)?;
        }
        let mut parts = BTreeSet::new();
        for (name, result) in self.results_of() {
            if self.show.contains_key(name) || !parts.insert((&result.office, result.part)) {
                return Err(invalid(
                    "Give each entry of resultsOf a name that show does not use, and list each part of an office's answer once.",
                ));
            }
        }
        if self.show.len() + parts.len() > 16 {
            return Err(invalid("Show at most 16 names with a decision."));
        }
        let digest = self.subject.digest_from.as_ref();
        let digest = digest.ok_or_else(|| invalid("Name the source of the subject's digest."))?;
        if service.check_field(offer, digest)?["pattern"] != DIGEST {
            return Err(invalid(
                "The subject digest must come from a field limited to a lowercase SHA-256 digest.",
            ));
        }
        let digest = || ContentDigest::for_bytes(b"contract check");
        SubjectBinding {
            source: self.subject.source.to_string(),
            subject_type: self.subject.kind.to_string(),
            id: "id".into(),
            version: "version".into(),
            digest: digest(),
        }
        .check()
        .map_err(|_| invalid("Shorten the source or type of the request's subject."))?;
        for office in self.offices.values() {
            PolicyBinding {
                id: office.policy.id.to_string(),
                version: office.policy()[1].to_owned(),
                digest: digest(),
            }
            .check()
            .map_err(|_| invalid("Name the exact version of each reviewed policy."))?;
        }
        // The policy selects who answers. Two offices with one policy would
        // send the same request whichever office the owner chose.
        let mut pins = BTreeMap::new();
        for (id, office) in self.offices {
            let pin = office.policy();
            if let Some(other) = pins.insert(pin, id) {
                return Err(CoordinatorError::new(
                    "pack.contract",
                    format!("Offices {other} and {id} work under the same policy, so choosing between them has no effect."),
                )
                .suggest("Pin the reviewed policy of each office, or keep one of them."));
            }
        }
        if self.offices.is_empty() || self.offices.len() > 64 {
            return Err(invalid("Name between one and 64 offices for this request."));
        }
        match self.purpose {
            Purpose::Answer
                if self.results.is_empty()
                    || self.results.len() > 31
                    || self
                        .results()
                        .any(|id| matches!(id, PENDING_EXIT | CLOSED_EXIT)) =>
            {
                Err(invalid(
                    "Declare one to 31 answers. Keep pending-at-limit and closed-without-answer for a question nobody answered.",
                ))
            }
            Purpose::Approval if !self.results().any(|id| id == Decision::Approved.as_str()) => {
                Err(invalid(
                    "Declare approved among the decisions. Every approval policy has an outcome that approves.",
                ))
            }
            _ => Ok(()),
        }
    }
}

/// The words for an earlier answer that a decision shows.
pub(super) fn result_label(result: &ResultOf) -> String {
    let part = match result.part {
        Part::Answer => "Answer",
        Part::Reason => "Public reason",
    };
    format!("{part} of the office {}", result.office)
}

impl CoordinatorService {
    /// The possible results of a request to an office.
    pub(super) fn office_exits(&self, offer: &Offer) -> Result<Vec<String>> {
        let contract = match offer.kind {
            Work::AskForDecision => offer.question.is_none(),
            _ => offer.review.is_none(),
        };
        let (Some(ask), Some(op), true) =
            (offer.ask(), self.operations.get(&offer.operation), contract)
        else {
            return Err(invalid(
                "Give ask-for-answer a question and ask-for-decision a review, with a declared operation.",
            ));
        };
        if op.uses != Uses::SubmitReviewRequest
            || op.path.is_some()
            || op.response_schema.is_some()
            || !op.completions.is_empty()
            || !offer.query.is_empty()
            || offer.decision.is_some()
            || offer.classification.is_some()
        {
            return Err(invalid(
                "Ask an office through a review request. Its contract fixes the request and the reply.",
            ));
        }
        ask.check(self, offer)?;
        if let Some(expose) = &offer.expose {
            if ask.purpose == Purpose::Approval {
                return Err(invalid(
                    "Remove expose from the decision. A review request returns no information with an approval.",
                ));
            }
            let role = self.role(&expose.produces)?;
            record(role, false)?;
            if expose.path.0 != RESULT
                || !ask.results().any(|id| id == expose.on_exit.as_str())
                || role["additionalProperties"] != false
            {
                return Err(invalid(
                    "Expose the policy's whole closed result at /result, on one declared answer.",
                ));
            }
        }
        Ok(ask
            .results()
            .chain(ask.closed().iter().copied())
            .chain([PENDING_EXIT])
            .map(str::to_owned)
            .collect())
    }
}

impl<'a> InstalledOffer<'a> {
    /// The request this activity sends to an office, or nothing for a read.
    pub(super) fn ask(&self) -> Option<Ask<'a>> {
        self.work.ask()
    }

    /// The words for an earlier answer that this decision shows, by the name of
    /// its fact.
    pub(super) fn shown_label(&self, fact: &str) -> Option<String> {
        let ask = self.ask()?;
        let mut answers = ask.results_of().map(|(_, result)| result);
        let result = answers.find(|result| {
            let (pack, role, _) = supplied(result);
            self.fact_name((pack.as_str(), &role)) == fact
        })?;
        Some(result_label(result))
    }

    fn describe_field(&self, source: &Source) -> Value {
        let fact = self.inputs[&source.slot];
        self.in_pack(fact, json!({"role":fact.1,"field":source.field.0}))
    }

    fn row(&self, name: &str, source: &Source) -> Result<Value> {
        let mut row = self.describe_field(source);
        row["name"] = json!(name);
        let schema = self.contract(self.inputs[&source.slot])?;
        let own = self.work.own.as_ref().and_then(|own| own.title(name));
        if let Some(title) = own.or(schema["properties"][&source.field.0]["title"].as_str()) {
            row["label"] = json!(title);
        }
        Ok(row)
    }

    // Everything that leaves for the office is listed. The displayed fields
    // are separate from the reference and subject the officer also receives.
    pub(super) fn describe_ask(&self, ask: &Ask) -> Result<Value> {
        let mut show = ask
            .show
            .iter()
            .map(|(name, source)| self.row(&name.0, source))
            .collect::<Result<Vec<_>>>()?;
        show.extend(ask.results_of().map(|(name, result)| {
            let (pack, role, field) = supplied(result);
            json!({"name":name.0,"label":result_label(result),"pack":pack,"role":role,"field":field})
        }));
        let mut also = vec![self.row("requesterReference", ask.reference)?];
        also.push(json!({"name":"subject.source","value":ask.subject.source}));
        also.push(json!({"name":"subject.type","value":ask.subject.kind}));
        for (name, source) in ask.subject.fields() {
            also.push(self.row(&format!("subject.{name}"), source)?);
        }
        let mut results = Vec::new();
        let answers = ask.results.iter();
        for (exit, label) in answers.filter(|(exit, _)| ask.own.is_none() || *exit != COULD_NOT_DO)
        {
            let mut row = json!({"exit":exit,"label":label});
            let expose = self.work.expose.as_ref();
            if let Some(expose) = expose.filter(|e| e.on_exit.as_str() == *exit) {
                let role = self.service.role(&expose.produces)?;
                let mut fields = Vec::new();
                for name in role["required"].as_array().into_iter().flatten() {
                    let schema = &role["properties"][name.as_str().unwrap_or_default()];
                    let mut field = json!({"name":name});
                    if let Some(title) = schema["title"].as_str() {
                        field["label"] = json!(title);
                    }
                    if schema["enum"].is_array() {
                        field["values"] = schema["enum"].clone();
                    }
                    fields.push(field);
                }
                row["supplies"] = json!({"role":expose.produces,"fields":fields});
                if let Some(title) = role["title"].as_str() {
                    row["supplies"]["label"] = json!(title);
                }
            }
            results.push(row);
        }
        let offices = ask
            .offices
            .iter()
            .map(|(id, office)| json!({"office":id,"policy":office.policy}))
            .collect::<Vec<_>>();
        let mut entry = json!({"text":ask.text,"show":show,"alsoSent":also,"offices":offices});
        let open = json!({"taskStaysOpen":true,"followUpRequired":true});
        match ask.purpose {
            Purpose::Answer => {
                entry["purpose"] = json!("answer");
                entry["answers"] = json!(results);
                entry["closedExit"] = json!(CLOSED_EXIT);
                entry["noAnswer"] = open;
                if let Some(own) = ask.own {
                    own.describe(&mut entry);
                }
            }
            Purpose::Approval => {
                entry["purpose"] = json!("approval");
                entry["decisions"] = json!(results);
                entry["closedExits"] = json!(ask.closed());
                entry["noDecision"] = open;
                // The service supplies each pin. Only the review service can
                // confirm that it holds that policy.
                entry["policiesVerified"] = json!(false);
            }
        }
        Ok(entry)
    }

    // A read proves one revision of one record. Nothing shows that an
    // identifier, version or digest from elsewhere belongs to that revision.
    pub(super) fn check_subject(
        &self,
        ask: &Ask,
        inputs: &BTreeMap<&str, &str>,
        outputs: &Outputs<'_>,
    ) -> Result<()> {
        let parts = ask.subject.fields().map(|(part, source)| {
            let visit = inputs[source.slot.as_str()];
            let producer = outputs.get(visit).map(|(_, producer)| *producer);
            let path = producer
                .filter(|producer| producer.record.is_some())
                .map(|producer| producer.supplied_path(&source.field.0));
            (part, visit, path)
        });
        let parts = parts.collect::<Vec<_>>();
        let Some((_, read, _)) = parts.iter().find(|(_, _, path)| path.is_some()) else {
            return Ok(());
        };
        let wrong = parts.iter().find(|(part, visit, path)| {
            visit != read
                || match *part {
                    "id" => path.as_deref() != Some(RECORD_ID),
                    "version" => path.as_deref() != Some(REVISION),
                    _ => false,
                }
        });
        let Some((part, ..)) = wrong else {
            return Ok(());
        };
        let key = ask.purpose.key();
        Err(CoordinatorError::new(
            "pack.contract",
            "The office needs the subject's identifier, version and digest from the same record read.",
        )
        .at(
            format!("packs/{}/{}", self.alias, self.service.entry_file),
            format!("/offers/{}/{key}/subject/{part}From", self.id),
        )
        .suggest("Take idFrom from the fact at /data/recordId, versionFrom from the fact at /data/revisionId and digestFrom from a fact of that record. Other information can still be shown or used as the reference."))
    }

    /// Values an officer request carries, by the name in its disclosure.
    /// `answers` holds those that an earlier question of the owner supplies.
    pub(super) fn ask_mapping(
        &self,
        ask: &Ask,
        office: &LocalId,
        inputs: &BTreeMap<&str, &str>,
        outputs: &Outputs<'_>,
        answers: Vec<(&FieldName, Reference)>,
    ) -> Result<Fields> {
        self.check_subject(ask, inputs, outputs)?;
        let literal = |value| Member::Reference(Reference::Literal { value });
        let fields = |fields: BTreeMap<String, Member>| Fields {
            kind: Default::default(),
            fields,
        };
        let read = |source: &Source| {
            self.reference(source, inputs, outputs)
                .map(Member::Reference)
        };
        let mut subject = BTreeMap::from([
            ("source".into(), literal(json!(ask.subject.source))),
            ("type".into(), literal(json!(ask.subject.kind))),
        ]);
        for (name, source) in ask.subject.fields() {
            subject.insert(name.into(), read(source)?);
        }
        let mut snapshot = BTreeMap::new();
        for (name, source) in ask.show {
            snapshot.insert(name.0.clone(), read(source)?);
        }
        for (name, answer) in answers {
            snapshot.insert(name.0.clone(), Member::Reference(answer));
        }
        if let Some((name, text)) = ask.own.and_then(Own::instructions) {
            snapshot.insert(name.to_owned(), literal(json!(text)));
        }
        let policy = &ask
            .offices
            .get(office)
            .ok_or_else(|| invalid("Choose an office that this request can go to."))?
            .policy;
        let mut request = BTreeMap::from([
            ("policy".into(), literal(json!(policy))),
            ("subject".into(), Member::Fields(fields(subject))),
            ("requesterReference".into(), read(ask.reference)?),
            ("title".into(), literal(json!(ask.text))),
            (
                "context".into(),
                Member::Fields(fields(BTreeMap::from([
                    ("mode".into(), literal(json!("submitted"))),
                    ("snapshot".into(), Member::Fields(fields(snapshot))),
                ]))),
            ),
        ]);
        if let Some(own) = ask.own {
            request.insert("resultConstraints".into(), literal(own.constraints()));
        }
        Ok(fields(request))
    }
}

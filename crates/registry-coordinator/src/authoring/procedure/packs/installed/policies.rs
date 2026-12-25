// SPDX-License-Identifier: Apache-2.0
//! What the general policy of an office must say in Casework. The facts and
//! outcomes in dependencies.yaml are copies of what the policy declares. This
//! writes the display schema for it and compares both with a Casework project.
//! It also compares what a service says about the approval policy of a
//! decision, with the digest that Casework computes for that policy. It
//! connects to no service.
use super::{
    offices::{QuestionOutcome, Questions, INSTRUCTIONS, MAXIMUM_INSTRUCTIONS},
    Document, Installation, LocalId, Office, Part, Path, Release, Report, Result, Severity,
};
use crate::CoordinatorError;
use registry_casework_client::ReviewPolicy;
use registry_platform_yaml::{escape_pointer_segment, Diagnostic};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::{collections::BTreeSet, path::Component};

const CASEWORK_FILE: &str = "casework.yaml";
const CASEWORK_KIND: &str = "CaseworkProject";
const CASEWORK_VERSION: &str = "id.registrystack.org/formats/casework/project/v1";

const DIFFERS: &str = "coordinator.casework.office-policy";

/// The field of the policy's result that holds the ID of the chosen answer.
const RESULT_FIELD: &str = "result";

/// The keywords of a result schema that cannot refuse an answer, or whose
/// effect `holds_every_answer` tries out. Any other one is refused, because
/// two samples do not show what it does to the answers in between.
const RESULT_KEYWORDS: [&str; 7] = [
    "$schema",
    "type",
    "title",
    "description",
    "additionalProperties",
    "properties",
    "required",
];
const FIELD_KEYWORDS: [&str; 5] = ["type", "title", "description", "minLength", "maxLength"];

/// The pattern of a local identifier. An answer has one, so this pattern is
/// the only one that surely accepts it.
const LOCAL_ID_PATTERN: &str = "^[a-z][a-z0-9_-]{0,63}$";

/// What a service asks of an office under an approval policy, as the policy in
/// Casework has to accept it.
pub(in crate::authoring) struct DecisionRequest<'a> {
    /// The activity, as `alias.id`.
    pub activity: String,
    pub office: &'a LocalId,
    pub policy: &'a str,
    pub version: &'a str,
    pub digest: &'a str,
    /// Every status that the service has a route for.
    pub statuses: BTreeSet<&'a str>,
    /// The displayed names that every request sends.
    pub shown: BTreeSet<&'a str>,
    /// The displayed names of earlier answers. A request always sends the text
    /// of an answer, and leaves out a reason that the office did not give.
    pub answers: Vec<(&'a str, Part)>,
}

/// The characters that an earlier answer can have. A question has at most 512
/// bytes and an answer 120 characters, with marks and a space between them.
fn longest(part: Part) -> u64 {
    match part {
        Part::Answer => 640,
        Part::Reason => 2000,
    }
}

/// Every fact that this office may see, with the words staff read. A question
/// sends only some of them, so none is required.
fn display_schema(office: &Office) -> Value {
    let mut properties = Map::new();
    properties.insert(
        INSTRUCTIONS.into(),
        json!({"type":"string","title":"Instructions","maxLength":MAXIMUM_INSTRUCTIONS}),
    );
    for fact in &office.facts {
        properties.insert(
            fact.id.to_string(),
            json!({"type":"string","title":fact.label}),
        );
    }
    json!({"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",
        "additionalProperties":false,"properties":properties})
}

/// Each keyword of the result that could refuse an answer, with the pointer of
/// the schema that has it.
fn unclear_keywords(schema: &Value) -> Vec<(String, &str)> {
    let field = format!("/properties/{RESULT_FIELD}");
    let mut unclear = Vec::new();
    for (at, accepted) in [("", &RESULT_KEYWORDS[..]), (&field, &FIELD_KEYWORDS[..])] {
        let keywords = schema.pointer(at).and_then(Value::as_object);
        for (keyword, value) in keywords.into_iter().flatten() {
            let identifier = at == field && keyword == "pattern" && value == LOCAL_ID_PATTERN;
            if !identifier && !accepted.contains(&keyword.as_str()) {
                unclear.push((at.to_owned(), keyword.as_str()));
            }
        }
    }
    unclear
}

/// Whether an office can record any answer of an owner under this schema, which
/// has no unclear keyword. An owner chooses the IDs of the answers later, so
/// the shortest and the longest one that a project accepts stand in for them.
fn holds_every_answer(schema: &Value) -> bool {
    if schema["type"] != "object"
        || schema["required"] != json!([RESULT_FIELD])
        || schema["properties"][RESULT_FIELD]["type"] != "string"
    {
        return false;
    }
    let Ok(validator) = crate::definition::compile_schema(schema) else {
        return false;
    };
    let longest = format!("a-b_{}", "0".repeat(60));
    [String::from("a"), longest]
        .iter()
        .all(|id| validator.is_valid(&json!({(RESULT_FIELD):id})))
}

/// Describe the general policy of each office that answers questions, and
/// compare it and the policy of each decision with a Casework project.
pub(in crate::authoring) fn describe(
    installation: &Installation,
    decisions: &[DecisionRequest],
    casework: Option<&Path>,
    mut diagnostics: Report,
    deny_warnings: bool,
) -> Result<Value> {
    let project = casework.map(Casework::read).transpose()?;
    let mut files = Map::new();
    let mut policies = Vec::new();
    for (id, office) in &installation.work_lists {
        let Some(questions) = &office.questions else {
            continue;
        };
        let schema = display_schema(office);
        let state = project
            .as_ref()
            .map(|project| project.compare(id, questions, &schema, &mut diagnostics));
        let text = serde_json::to_string_pretty(&schema).map_err(|_| {
            CoordinatorError::new("output-unavailable", "cannot encode the display schema")
        })?;
        let file = format!("{id}.schema.json");
        let compared = matches!(state, Some(State::Fits | State::Differs));
        let mut policy = json!({"office":id,"connection":office.connection,
            "policy":questions.policy,"file":file,"compared":compared});
        if let Some(state) = state {
            policy["state"] = json!(state);
        }
        policies.push(policy);
        files.insert(file, format!("{text}\n").into());
    }
    let mut members = json!({"policies":policies});
    if let Some(project) = &project {
        let compared = decisions.iter().map(|decision| {
            let state = project.compare_decision(decision, &mut diagnostics);
            json!({"activity":decision.activity,"office":decision.office,
                "policy":decision.policy,"version":decision.version,"state":state})
        });
        members["decisions"] = compared.collect();
    }
    if diagnostics.has_errors()
        || (deny_warnings
            && registry_platform_config::has_denied_warnings(diagnostics.diagnostics()))
    {
        // One difference must not hide what holds for the other offices.
        return Err(CoordinatorError::from_report(diagnostics).with_members(members));
    }
    members["capability"] = json!("office-policies/v1");
    members["files"] = files.into();
    members["diagnostics"] = diagnostics.to_json_value();
    Ok(members)
}

/// What a comparison found for one policy.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
enum State {
    Fits,
    Differs,
    /// Everything else fits, and the digest could not be computed.
    DigestNotCompared,
    /// The project has no policy with this ID.
    Missing,
}

struct Casework {
    directory: Release,
    document: Document,
    /// The whole project as it is written. Casework checks its format, and
    /// only the parts that a question depends on are read here.
    project: Value,
}

impl Casework {
    fn read(root: &Path) -> Result<Self> {
        let unreadable = |_| {
            CoordinatorError::new(
                "coordinator.casework.project",
                "The Casework project could not be read.",
            )
            .at(root.join(CASEWORK_FILE), "")
            .suggest("Name the directory that holds casework.yaml.")
            .with_exit(3)
        };
        let directory = Release::project(root).map_err(unreadable)?;
        let bytes = directory.read_bytes(CASEWORK_FILE).map_err(unreadable)?;
        let decoded =
            directory.document::<Value>(CASEWORK_FILE, &bytes, CASEWORK_KIND, CASEWORK_VERSION)?;
        Ok(Self {
            directory,
            document: decoded.document,
            project: decoded.value,
        })
    }

    fn finding(&self, severity: Severity, path: &str, reason: &str, action: &str) -> Diagnostic {
        self.document
            .diagnostic_at_value(severity, DIFFERS, path, reason, action)
    }

    /// Compare the general policy of an office. What differs is reported in the
    /// project, because Casework decides what the policy accepts.
    fn compare(
        &self,
        office: &LocalId,
        questions: &Questions,
        expected: &Value,
        diagnostics: &mut Report,
    ) -> State {
        let before = diagnostics.diagnostics().len();
        let id = &questions.policy;
        let at = format!("/reviewPolicies/{id}");
        let mut report = |severity, path: &str, reason: String, action: &str| {
            diagnostics.push(self.finding(severity, path, &reason, action));
        };
        let Some(policy) = self.project["reviewPolicies"].get(id.as_str()) else {
            report(
                Severity::Warning,
                "/reviewPolicies",
                format!("This Casework project has no policy {id}, so office {office} was not compared."),
                "Name the Casework project of this office, or add the policy.",
            );
            return State::Missing;
        };
        if policy["purpose"] != "answer" {
            report(
                Severity::Error,
                &format!("{at}/purpose"),
                format!("Office {office} answers questions under {id}, but the policy does not have the purpose answer."),
                "Name a policy with purpose answer in dependencies.yaml.",
            );
        }
        let declared = questions.outcomes.iter().map(|outcome| outcome.id());
        let outcomes = policy["outcomes"].as_object().into_iter().flatten();
        let outcomes = outcomes.map(|(outcome, _)| outcome.as_str());
        if outcomes.collect::<BTreeSet<_>>() != declared.collect::<BTreeSet<_>>() {
            report(
                Severity::Error,
                &format!("{at}/outcomes"),
                format!("The outcomes of {id} differ from those of office {office}, so an answer would stop the case."),
                "Give the policy exactly the two outcomes that dependencies.yaml lists for this office. For other outcomes write another policy with an id of its own.",
            );
        }
        let unclear = unclear_keywords(&policy["resultSchema"]);
        for (schema, keyword) in &unclear {
            let action = if schema.is_empty() {
                format!("Leave out {keyword}. The result takes type, title, description, additionalProperties, required and properties, written in this file.")
            } else if *keyword == "pattern" {
                format!("Leave out pattern, or write exactly {LOCAL_ID_PATTERN}.")
            } else {
                format!("Leave out {keyword}. The field takes type, title, description, minLength 1 and maxLength 64 or more. Each question brings its own answers to choose from.")
            };
            report(
                Severity::Error,
                &format!("{at}/resultSchema{schema}/{}", escape_pointer_segment(keyword)),
                format!("The result of {id} uses {keyword}, which could refuse an answer that an owner writes later."),
                &action,
            );
        }
        if unclear.is_empty() && !holds_every_answer(&policy["resultSchema"]) {
            report(
                Severity::Error,
                &format!("{at}/resultSchema"),
                format!("The result of {id} has no text field {RESULT_FIELD} that can hold every answer of an owner, so Casework would refuse a question or an answer."),
                "Write resultSchema with one required property result of type string, minLength 1 and maxLength 64 or more. Require no other property.",
            );
        }
        // An outcome that the policy does not have is reported above.
        let done = &policy["outcomes"][QuestionOutcome::Done.id()];
        if done.is_object() && done["resultRequired"] != true {
            report(
                Severity::Error,
                &format!("{at}/outcomes/{}/resultRequired", QuestionOutcome::Done.id()),
                format!("The outcome {} of {id} does not require a result, so an office could finish without an answer and stop the case.", QuestionOutcome::Done.id()),
                "Write resultRequired: true for this outcome.",
            );
        }
        let unable = &policy["outcomes"][QuestionOutcome::CouldNotDo.id()];
        if unable.is_object() && unable["publicReason"] != "required" {
            report(
                Severity::Error,
                &format!("{at}/outcomes/{}/publicReason", QuestionOutcome::CouldNotDo.id()),
                format!("The outcome {} of {id} does not require a public reason, so nobody would learn why the office could not answer.", QuestionOutcome::CouldNotDo.id()),
                "Write publicReason: required for this outcome.",
            );
        }
        match self.display_schema(policy, &at) {
            Ok(schema) if schema.as_ref() == Some(expected) => {}
            Ok(_) => report(
                Severity::Error,
                &format!("{at}/displaySchema"),
                format!("The display schema of {id} differs from the facts of office {office}."),
                "Write it again with coordinatorctl author PROJECT --office-policies --output DIR, refer to the file with $ref and raise the version of the policy.",
            ),
            Err(error) => diagnostics.extend(error.report()),
        }
        if diagnostics.diagnostics().len() == before {
            State::Fits
        } else {
            State::Differs
        }
    }

    /// The digest that Casework computes for this policy, or nothing when it
    /// refuses the project. It covers the policy and what the policy uses, but
    /// not their labels.
    fn digest(&self, id: &str) -> Option<Value> {
        let mut project = self.project.clone();
        for (name, policy) in project["reviewPolicies"].as_object_mut()? {
            let schema = self.display_schema(policy, name).ok()??;
            let policy = policy.as_object_mut()?;
            policy.insert("displaySchema".into(), schema);
        }
        let mut policy = project["reviewPolicies"].get(id)?.clone();
        policy.as_object_mut()?.insert("id".into(), json!(id));
        let policy: ReviewPolicy = serde_json::from_value(policy).ok()?;
        let project = serde_json::from_value(project).ok()?;
        let closure = policy.compile(&project).ok()?;
        Some(json!(closure.identity.digest))
    }

    /// Compare the approval policy of a decision with what the service says
    /// about it.
    fn compare_decision(&self, decision: &DecisionRequest, diagnostics: &mut Report) -> State {
        let before = diagnostics.diagnostics().len();
        let (id, activity) = (decision.policy, &decision.activity);
        let at = format!("/reviewPolicies/{id}");
        let mut report = |severity, path: &str, reason: String, action: &str| {
            diagnostics.push(self.finding(severity, path, &reason, action));
        };
        let Some(policy) = self.project["reviewPolicies"].get(id) else {
            report(
                Severity::Warning,
                "/reviewPolicies",
                format!("This Casework project has no policy {id}, so the decision {activity} was not compared."),
                "Name the Casework project of this office, or add the policy.",
            );
            return State::Missing;
        };
        if policy["purpose"] != "approval" {
            report(
                Severity::Error,
                &format!("{at}/purpose"),
                format!("The decision {activity} needs an approval under {id}, but the policy does not have the purpose approval."),
                "Name a policy with purpose approval in the service file.",
            );
        }
        if policy["version"] != decision.version {
            report(
                Severity::Error,
                &format!("{at}/version"),
                format!("The decision {activity} names another version of {id}, so Casework would refuse the request."),
                "Write the version and the digest that caseworkctl check reports in the service file.",
            );
        }
        let outcomes = policy["outcomes"].as_object().into_iter().flatten();
        let settled = outcomes.filter_map(|(_, outcome)| outcome["settlement"].as_str());
        if settled.collect::<BTreeSet<_>>() != decision.statuses {
            report(
                Severity::Error,
                &format!("{at}/outcomes"),
                format!("The outcomes of {id} do not settle with exactly the decisions of {activity}, so a decision could have no route."),
                "List under review.decisions in the service file each settlement that the policy has, and no other.",
            );
        }
        match self.display_schema(policy, &at) {
            Ok(Some(schema)) => {
                let required = schema["required"].as_array().into_iter().flatten();
                let required = required.filter_map(Value::as_str).collect::<BTreeSet<_>>();
                let answers = decision.answers.iter();
                let given = answers.filter(|(_, part)| matches!(part, Part::Answer));
                let given = given.map(|(name, _)| *name).collect::<BTreeSet<_>>();
                for name in required.difference(&(&decision.shown | &given)) {
                    report(
                        Severity::Error,
                        &format!("{at}/displaySchema"),
                        format!("The display schema of {id} requires {name}, which a request of {activity} can leave out."),
                        "Take the name out of required, or add it to review.show in the service file.",
                    );
                }
                let known = &schema["properties"];
                let answers = decision.answers.iter().map(|(name, _)| name);
                for name in decision.shown.iter().chain(answers) {
                    if known.get(name).is_none() {
                        report(
                            Severity::Error,
                            &format!("{at}/displaySchema"),
                            format!("The display schema of {id} has no {name}, so Casework would refuse a request of {activity} that shows it."),
                            "Add the name to properties and raise the version of the policy.",
                        );
                    }
                }
                for (name, part) in &decision.answers {
                    let room = known[name]["maxLength"].as_u64();
                    if room.is_some_and(|room| room < longest(*part)) {
                        report(
                            Severity::Error,
                            &format!("{at}/displaySchema"),
                            format!("The display schema of {id} has too little room for {name}, so Casework would refuse a long answer of another office."),
                            &format!("Write maxLength: {} or more, or leave it out.", longest(*part)),
                        );
                    }
                }
            }
            Ok(None) => report(
                Severity::Error,
                &format!("{at}/displaySchema/$ref"),
                format!("The display schema of {id} lies outside the Casework project."),
                "Refer to a file in the project.",
            ),
            Err(error) => diagnostics.extend(error.report()),
        }
        // Any other difference changes the digest too, and says more.
        if diagnostics.diagnostics().len() != before {
            return State::Differs;
        }
        match self.digest(id) {
            Some(digest) if digest == decision.digest => State::Fits,
            Some(_) => {
                diagnostics.push(self.finding(
                    Severity::Error,
                    &at,
                    &format!("The decision {activity} names another digest of {id} than this project gives, so Casework would refuse the request."),
                    "Raise the version of the policy if it is in use. Then write the version and the digest that caseworkctl check reports in the service file.",
                ));
                State::Differs
            }
            None => {
                diagnostics.push(self.finding(
                    Severity::Warning,
                    &at,
                    &format!("The digest of {id} was not compared, because Casework cannot use this project as it is."),
                    "Run caseworkctl check on the project, repair what it reports and compare again.",
                ));
                State::DigestNotCompared
            }
        }
    }

    /// The schema of a policy, which may stand in a file of the project.
    /// Nothing means that Casework cannot use the reference either.
    fn display_schema(&self, policy: &Value, at: &str) -> Result<Option<Value>> {
        let schema = &policy["displaySchema"];
        let Some(reference) = schema["$ref"].as_str() else {
            return Ok(Some(schema.clone()));
        };
        let mut parts = Vec::new();
        for part in Path::new(reference).components() {
            match part {
                Component::Normal(part) => parts.extend(part.to_str()),
                Component::CurDir => {}
                _ => return Ok(None),
            }
        }
        let Some((file, folders)) = parts.split_last() else {
            return Ok(None);
        };
        let unreadable = || {
            CoordinatorError::from_diagnostics(&[self.finding(
                Severity::Error,
                &format!("{at}/displaySchema/$ref"),
                "The display schema could not be read.",
                "Write it with coordinatorctl author PROJECT --office-policies --output DIR and refer to its file.",
            )])
        };
        let mut inner: Option<Release> = None;
        for folder in folders {
            let directory = inner.as_ref().unwrap_or(&self.directory);
            inner = Some(directory.child(folder).map_err(|_| unreadable())?);
        }
        let directory = inner.as_ref().unwrap_or(&self.directory);
        let bytes = directory.read_bytes(file).map_err(|_| unreadable())?;
        let schema = serde_json::from_slice(&bytes).map_err(|_| unreadable())?;
        Ok(Some(schema))
    }
}

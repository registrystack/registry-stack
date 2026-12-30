// SPDX-License-Identifier: Apache-2.0
//! What a rendered document (a letter, a permit, a report), a stored document,
//! an access to it and a message are, in one place. The reader fills in what the author left out, the check and
//! the export explain what cannot run, and the host applies the same rules to
//! the package it received.
use crate::{
    Activity, Basis, Field, FlowProvider, Index, Kind, Mapping, Method, Operation, Plan, Process,
    Protection, Recovery, Settlement, Step, Type,
};
use registry_platform_yaml::BoundedU32;
use std::collections::BTreeSet;

/// These values belong to provider format v1alpha2. An operator approves the
/// bytes of a contract, so other defaults need another format version.
const ATTEMPTS: u32 = 10;
const DELAY_SECONDS: u32 = 120;
const WINDOW_SECONDS: u32 = 3_600;
const RECEIPT_SECONDS: u32 = 86_400;
const MAXIMUM_VALUES: usize = 64;

/// The name on the canvas, or the identifier of a step without one.
pub fn called(step: &Step) -> &str {
    if step.label.is_empty() {
        &step.id
    } else {
        &step.label
    }
}

/// Why a step cannot run, for the person who writes the flow. `at` is a
/// pointer inside the operation.
#[derive(Debug)]
pub struct Issue {
    pub at: String,
    pub message: String,
    pub fix: String,
}

fn issue(at: &str, message: String, fix: impl Into<String>) -> Option<Issue> {
    Some(Issue {
        at: at.into(),
        message,
        fix: fix.into(),
    })
}

impl Recovery {
    /// What stands for a block that the contract does not have. Only the
    /// delivery steps may leave it out. `left_out` keeps the fact for the check
    /// and the review.
    pub(crate) fn left_out() -> Self {
        Self {
            settlement: None,
            reconciliation_interval_seconds: None,
            method: Method::Lookup,
            protection: Protection::BusinessKey,
            maximum_attempts: BoundedU32::new(ATTEMPTS).expect("a bounded default"),
            retry_delay_seconds: BoundedU32::new(DELAY_SECONDS).expect("a bounded default"),
            window_seconds: BoundedU32::new(WINDOW_SECONDS).expect("a bounded default"),
            evidence_seconds: BoundedU32::new(RECEIPT_SECONDS).expect("a bounded default"),
            left_out: true,
        }
    }
}

fn result(kind: Type, publish: bool) -> Field {
    Field {
        kind,
        publish,
        basis: Basis::Confirmed,
        ..Field::default()
    }
}

fn codes(names: &[&str]) -> Field {
    Field {
        codes: serde_json::from_value(serde_json::json!(names)).expect("distinct local codes"),
        ..result(Type::Code, false)
    }
}

/// The result of a document notice that nobody got, because the access had ended.
const ACCESS_ENDED: &str = "access-ended";

/// Whether this message tells a person that they can open a document. Its
/// report must arrive, so that the access can be checked again.
fn announces_document(op: &Operation) -> bool {
    op.activity == Activity::SendMessage
        && op
            .settings
            .get("evidence")
            .is_some_and(|e| e == "delivered")
        && op.inputs.contains_key("document")
}

fn has_outcome(op: &Operation, code: &str) -> bool {
    op.outputs
        .get("status")
        .is_some_and(|status| status.codes.iter().any(|c| c.as_str() == code))
}

/// The complete results of a delivery step with these settings. A contract of
/// format v1alpha1 has no result for an access that ended.
fn results(op: &Operation) -> Option<(Index<Field>, &'static [&'static str])> {
    let (statuses, fields): (&[&str], Vec<(&str, Field)>) = match op.activity {
        Activity::RenderDocument => (
            &["rendered"],
            vec![
                // A reference into Flow's own table, never a public value.
                ("content", result(Type::Reference, false)),
                (
                    "digest",
                    Field {
                        maximum_length: BoundedU32::new(71).ok(),
                        ..result(Type::String, true)
                    },
                ),
                (
                    "length",
                    Field {
                        minimum: Some(1),
                        maximum: Some(16_777_216),
                        ..result(Type::Integer, false)
                    },
                ),
                ("mediaType", codes(&["pdf"])),
            ],
        ),
        Activity::SendMessage
            if announces_document(op)
                && (op.outputs.is_empty() || has_outcome(op, ACCESS_ENDED)) =>
        {
            let told = ["delivered", "failed", "delivery-expired", "cancelled"];
            let message = Field {
                on: serde_json::from_value(serde_json::json!(told)).expect("distinct local codes"),
                ..result(Type::Reference, true)
            };
            (
                &[
                    "delivered",
                    "failed",
                    "delivery-expired",
                    "cancelled",
                    ACCESS_ENDED,
                ],
                vec![("message", message)],
            )
        }
        Activity::SendMessage => (
            match op.settings.get("evidence").map(String::as_str) {
                None | Some("accepted") => &["accepted"],
                Some("delivered") => &["delivered", "failed", "delivery-expired", "cancelled"],
                Some(_) => return None,
            },
            vec![("message", result(Type::Reference, true))],
        ),
        Activity::StoreDocument => {
            let ready = || Field {
                on: serde_json::from_value(serde_json::json!(["ready"])).expect("a local code"),
                ..result(Type::Reference, true)
            };
            (
                &["ready", "rejected"],
                vec![("document", ready()), ("version", ready())],
            )
        }
        Activity::GrantDocumentAccess => (
            &["active"],
            vec![
                ("grant", result(Type::Reference, true)),
                ("expiry", result(Type::Instant, true)),
            ],
        ),
        _ => return None,
    };
    let mut all: Index<Field> = fields.into_iter().map(|(k, v)| (k.into(), v)).collect();
    all.insert("status".into(), codes(statuses));
    Some((all, statuses))
}

/// The steps that make, keep or open a document, or send a message. Only they
/// may leave out how they recover.
pub fn has_defaults(op: &Operation) -> bool {
    matches!(
        op.activity,
        Activity::RenderDocument
            | Activity::StoreDocument
            | Activity::GrantDocumentAccess
            | Activity::SendMessage
    )
}

/// Fill in what a v1alpha2 delivery step leaves out. Everything else is
/// kept as written, so a formal return without `recovery` stays refused.
pub(crate) fn fill(op: &mut Operation) {
    if !has_defaults(op) {
        return;
    }
    if op.activity == Activity::SendMessage {
        op.settings
            .entry("evidence".into())
            .or_insert_with(|| "accepted".into());
    }
    // Only a render needs no closing. A repeat leaves nothing at its owner.
    if op.recovery.left_out && op.activity != Activity::RenderDocument && !formal_return(op) {
        op.recovery.settlement = Some(Settlement::ByKey);
    }
    if op.outputs.is_empty() {
        if let Some((outputs, _)) = results(op) {
            op.outputs = outputs;
        }
    }
}

/// Repeat the default for `evidence` on a step, so that the step and the
/// contract it selects name the same settings.
pub(crate) fn fill_step(step: &mut Step, contracts: &Index<FlowProvider>) {
    if step.kind != Kind::Service || step.settings.contains_key("evidence") {
        return;
    }
    let Some((alias, name)) = step.reference.split_once('.') else {
        return;
    };
    let Some(variants) = contracts.get(alias).and_then(|c| c.operations.get(name)) else {
        return;
    };
    let mut settings = step.settings.clone();
    settings.insert("evidence".into(), "accepted".into());
    if variants
        .iter()
        .any(|op| op.activity == Activity::SendMessage && op.settings == settings)
    {
        step.settings = settings;
    }
}

/// The words of a returned decision go to the applicant under the one-attempt
/// SMS profile only. No default may stand for it.
fn formal_return(op: &Operation) -> bool {
    op.purpose.as_str() == "correction" || op.origins.values().any(|o| o.field == "publicReason")
}

/// The rules of format v1alpha2 for how a delivery step may be recovered.
pub(crate) fn settlement_issue(op: &Operation, name: &str) -> Option<Issue> {
    let recovery = &op.recovery;
    match op.activity {
        Activity::RenderDocument => {
            if op.settings.contains_key("template") {
                return issue(
                    "/settings/template",
                    format!("\"{name}\" still has the setting template."),
                    "Remove template here and in the process. documentType already names it.",
                );
            }
            (recovery.settlement.is_some() || recovery.method != Method::Lookup).then_some(())?;
            issue(
                "/recovery",
                format!("\"{name}\" says how the document service recovers a document. Flow recovers it from its own table."),
                "Leave out recovery.",
            )
        }
        Activity::SendMessage if announces_document(op) && !has_outcome(op, ACCESS_ENDED) => issue(
            "/outputs/status/codes",
            format!("\"{name}\" announces a document and has no path for an access that ended before the message was sent."),
            "Leave out outputs. The product fills them in. Then draw a path for access-ended.",
        ),
        Activity::SendMessage if recovery.left_out && recovery.settlement.is_none() => issue(
            "/recovery",
            format!("\"{name}\" sends the words of a returned decision, and it does not say how."),
            "Send them by SMS with delivery reports and write recovery as one attempt.",
        ),
        Activity::StoreDocument | Activity::GrantDocumentAccess | Activity::SendMessage => {
            (recovery.settlement != Some(Settlement::ByKey) || recovery.method != Method::Lookup)
                .then_some(())?;
            issue(
                "/recovery",
                format!("\"{name}\" cannot be found again after a lost answer."),
                "Leave out recovery. The product fills in one hour of careful retries.",
            )
        }
        Activity::NotifyASystem => issue(
            "/activity",
            format!(
                "\"{name}\" notifies another system. A flow of format v1alpha2 cannot do that yet."
            ),
            "Use a request to the other system instead.",
        ),
        _ => None,
    }
}

/// The complete closed shape of a delivery step: its settings, its
/// results and the values it takes. The host refuses every other shape.
pub fn delivery_issue(op: &Operation, name: &str) -> Option<Issue> {
    has_defaults(op).then_some(())?;
    let Some((_, statuses)) = results(op) else {
        return issue(
            "/settings/evidence",
            format!("\"{name}\" waits for something that Notifications does not report."),
            "Write accepted, or delivered for an SMS with delivery reports.",
        );
    };
    setting_issue(op, name)
        .or_else(|| result_issue(op, name, statuses))
        .or_else(|| value_issue(op, name))
}

fn setting_issue(op: &Operation, name: &str) -> Option<Issue> {
    let letter = op.activity == Activity::RenderDocument;
    let needed: &[&str] = match op.activity {
        Activity::RenderDocument => &["documentType", "version", "locale"],
        Activity::StoreDocument => &["policy", "custodian"],
        Activity::GrantDocumentAccess => &["policy", "selector", "expiryHours", "granteeKind"],
        _ => &[
            "sender", "template", "version", "locale", "selector", "evidence",
        ],
    };
    if let Some(key) = needed
        .iter()
        .find(|key| op.settings.get(**key).is_none_or(String::is_empty))
    {
        return issue(
            "/settings",
            format!("\"{name}\" has no setting {key}."),
            format!("Add {key} here and in the process."),
        );
    }
    if let Some(key) = op
        .settings
        .keys()
        .find(|key| !needed.contains(&key.as_str()) && !(letter && key.as_str() == "template"))
    {
        return issue(
            &format!("/settings/{key}"),
            format!("\"{name}\" has the setting {key}, which nothing uses."),
            format!("Remove {key} here and in the process."),
        );
    }
    if letter
        && op
            .settings
            .get("template")
            .is_some_and(|t| *t != op.settings["documentType"])
    {
        return issue(
            "/settings/template",
            format!("\"{name}\" names two different documents."),
            "Remove template here and in the process. documentType names the document.",
        );
    }
    let whole = |s: &str| s.parse::<u32>().is_ok_and(|n| n > 0 && n.to_string() == s);
    if letter && !whole(&op.settings["version"]) {
        return issue(
            "/settings/version",
            format!("\"{name}\" has a version that is not a whole number."),
            "Write the version of the document type, for example 1.",
        );
    }
    if op.activity == Activity::GrantDocumentAccess {
        if op.settings["granteeKind"] != "human" {
            return issue(
                "/settings/granteeKind",
                format!("\"{name}\" gives access to something that is not a person."),
                "Write human here and in the process.",
            );
        }
        if access_hours(&op.settings["expiryHours"]).is_none() {
            return issue(
                "/settings/expiryHours",
                format!("\"{name}\" does not say for how many hours the person may open the document."),
                format!("Write a whole number from 1 to {MAXIMUM_ACCESS_HOURS} in expiryHours, here and in the process."),
            );
        }
    }
    None
}

/// Document Store caps every policy at one year.
const MAXIMUM_ACCESS_HOURS: u32 = 8_760;

/// The duration of an access, written as a plain whole number.
pub fn access_hours(text: &str) -> Option<u32> {
    let hours = text.parse::<u32>().ok()?;
    ((1..=MAXIMUM_ACCESS_HOURS).contains(&hours) && hours.to_string() == text).then_some(hours)
}

fn result_issue(op: &Operation, name: &str, statuses: &[&str]) -> Option<Issue> {
    let thing = match op.activity {
        Activity::RenderDocument => "document",
        Activity::StoreDocument => "stored document",
        Activity::GrantDocumentAccess => "given access",
        _ => "message",
    };
    let status = op.outputs.get("status");
    if let Some(code) = status
        .iter()
        .flat_map(|f| f.codes.iter())
        .find(|code| !statuses.contains(&code.as_str()))
    {
        let (what, remedy) = match (thing, code.as_str()) {
            ("document", "failed") => (
                "a path for a failed document. A document is made, or the run waits for the operator".into(),
                "Remove that path.",
            ),
            ("message", "failed" | "rejected") => (
                "a path for a refused message. Notifications takes the message, or the run waits for the operator".into(),
                "Remove that path.",
            ),
            _ => (
                format!("the outcome {code}, which a {thing} never has"),
                "Remove that outcome and its path.",
            ),
        };
        return issue(
            "/outputs/status/codes",
            format!("\"{name}\" has {what}."),
            format!("{remedy} Then leave out outputs."),
        );
    }
    let (expected, _) = results(op)?;
    let same = expected.len() == op.outputs.len()
        && expected.iter().all(|(key, wanted)| {
            op.outputs.get(key).is_some_and(|f| {
                f.kind == wanted.kind
                    && f.basis == Basis::Confirmed
                    && !f.optional
                    && !f.constant
                    && f.on == wanted.on
                    && f.codes.len() == wanted.codes.len()
                    && wanted.codes.iter().all(|code| f.codes.contains(code))
            })
        });
    if !same {
        return issue(
            "/outputs",
            format!("\"{name}\" lists other results than a {thing} has."),
            "Leave out outputs. The product fills them in.",
        );
    }
    None
}

fn fixed_text(op: &Operation) -> &'static str {
    if matches!(
        op.activity,
        Activity::RenderDocument | Activity::SendMessage
    ) {
        "Write fixed words into the template, or take the value from a step or the start."
    } else {
        "Take the value from a step or the start."
    }
}

/// The values that a step always takes, in plain words.
fn required_values(activity: Activity) -> &'static [(&'static str, Type, &'static str)] {
    const CASE: (&str, Type, &str) = ("application", Type::Reference, "the reference of the case");
    match activity {
        Activity::RenderDocument => &[("issuedAt", Type::Instant, "the time of issue")],
        Activity::StoreDocument => &[CASE, ("content", Type::Reference, "the document to keep")],
        Activity::GrantDocumentAccess => &[
            CASE,
            ("document", Type::Reference, "the document"),
            ("version", Type::Reference, "the version of the document"),
        ],
        _ => &[CASE],
    }
}

fn value_issue(op: &Operation, name: &str) -> Option<Issue> {
    let required = required_values(op.activity);
    if let Some((key, _, what)) = required
        .iter()
        .find(|(key, kind, _)| op.inputs.get(*key).is_none_or(|f| f.kind != *kind))
    {
        return issue(
            "/inputs",
            format!("\"{name}\" does not get {what}."),
            format!("Add the value {key} and take it from the start or from a step."),
        );
    }
    let optional: Option<&[&str]> = match op.activity {
        Activity::StoreDocument => Some(&["label"]),
        Activity::GrantDocumentAccess => Some(&[]),
        _ => None,
    };
    if let Some(optional) = optional {
        if let Some((key, _)) = op.inputs.iter().find(|(key, field)| {
            !required.iter().any(|(name, ..)| name == key)
                && !(optional.contains(&key.as_str()) && field.kind == Type::String)
        }) {
            return issue(
                &format!("/inputs/{key}"),
                format!("\"{name}\" has the value {key}, which nothing uses."),
                format!("Remove {key} here and in the process."),
            );
        }
    } else {
        let values = op.inputs.len() - required.len();
        if !(1..=MAXIMUM_VALUES).contains(&values) {
            return issue(
                "/inputs",
                format!("\"{name}\" gives the template {values} values."),
                format!(
                    "Give it between 1 and {MAXIMUM_VALUES} values beside {}.",
                    required[0].0
                ),
            );
        }
    }
    for (key, field) in &op.inputs {
        let at = format!("/inputs/{key}");
        if field.constant {
            return issue(
                &at,
                format!("\"{name}\" has a fixed text for {key}."),
                fixed_text(op),
            );
        }
        if field.optional {
            return issue(
                &at,
                format!("\"{name}\" can be reached without {key}."),
                format!("Take {key} from a step that always gives it."),
            );
        }
        if field.basis == Basis::Proposed {
            return issue(
                &at,
                format!("\"{name}\" uses {key}, which nobody has confirmed."),
                format!("Let an office or a register confirm {key} first."),
            );
        }
        if !op.origins.contains_key(key) {
            return issue(
                &at,
                format!("\"{name}\" does not say where {key} comes from."),
                format!("Add the origin of {key}."),
            );
        }
        if field.kind == Type::Collection && op.activity == Activity::SendMessage {
            return issue(
                &at,
                format!("\"{name}\" sends the list {key}."),
                "Put a list into a document. A message takes single values.",
            );
        }
    }
    None
}

/// The one-attempt SMS profile for the public words of a returned decision.
/// The host also proves that the recipient is the applicant.
fn is_correction(op: &Operation) -> bool {
    op.purpose.as_str() == "correction"
        && op.recovery.settlement == Some(Settlement::ByKey)
        && op.recovery.method == Method::Lookup
        && op.recovery.protection == Protection::None
        && op.recovery.maximum_attempts.get() == 1
        && op
            .settings
            .get("evidence")
            .is_some_and(|s| s == "delivered")
}

fn can_return(plan: &Plan, step: &Step) -> bool {
    plan.operation(step).is_some_and(|op| {
        op.activity == Activity::RequestDecision
            && op
                .outputs
                .get("status")
                .is_some_and(|f| f.codes.iter().any(|c| c.as_str() == "changes-requested"))
    })
}

/// Whether the words of a returned decision can reach this step, directly or
/// through any table, filter or aggregate. An owner's own answer ends the
/// search, because that owner released it. An unclear source counts as one.
pub fn carries_returned_decision(plan: &Plan, process: &Process, step: &Step) -> bool {
    let mut pending = vec![step];
    let mut seen = BTreeSet::new();
    let mut hidden = false;
    while let Some(consumer) = pending.pop() {
        // A repeated step takes its rows from another one.
        hidden |= consumer.control.is_some();
        for source in consumer.inputs.values().filter_map(Mapping::source) {
            let Some(producer) = source
                .split_once('.')
                .and_then(|(name, _)| process.source_step(name))
            else {
                return true;
            };
            if can_return(plan, producer) {
                return true;
            }
            // A called procedure hides its sources behind its start and its result.
            hidden |= matches!(producer.kind, Kind::Callable | Kind::Call);
            if !matches!(producer.kind, Kind::Service | Kind::User) && seen.insert(&producer.id) {
                pending.push(producer);
            }
        }
    }
    hidden
        && plan
            .processes
            .values()
            .flat_map(|p| p.steps.values())
            .any(|step| can_return(plan, step))
}

/// A fixed text in the process. The contract alone cannot show it, and the
/// analysis of the flow would only report a missing source.
pub(crate) fn fixed_value_issue(plan: &Plan, step: &Step) -> Option<Issue> {
    let op = plan.operation(step).filter(|op| has_defaults(op))?;
    let (key, _) = step
        .inputs
        .iter()
        .find(|(_, mapping)| matches!(mapping, Mapping::Value(_)))?;
    issue(
        "",
        format!("\"{}\" has a fixed text for {key}.", called(step)),
        fixed_text(op),
    )
}

/// The rules that need the whole flow. The check and the host both ask them
/// for every delivery step.
pub fn step_issue(plan: &Plan, process: &Process, step: &Step) -> Option<Issue> {
    let op = plan.operation(step).filter(|op| has_defaults(op))?;
    plan.composition.as_ref()?;
    let name = called(step);
    if let Some((key, _)) = step.inputs.iter().find(|(_, mapping)| {
        !matches!(mapping, Mapping::From(path) if process.direct_source(path).is_some())
    }) {
        return issue(
            "",
            format!("\"{name}\" does not take {key} from a step or from the start."),
            format!("Take {key} from the step that gives it."),
        );
    }
    if process.timers.contains_key(&step.id) {
        return issue(
            "",
            format!("\"{name}\" has a timer. What it has done cannot be taken back after a while."),
            "Remove the timer. A deadline for the whole run stays possible.",
        );
    }
    let by_the_clock = |id: &String| {
        plan.schedule(id).is_some() && plan.reachable(id).contains(process.id.as_str())
    };
    if plan.processes.keys().any(by_the_clock) {
        let what = match op.activity {
            Activity::RenderDocument => "makes a document",
            Activity::StoreDocument => "stores a document",
            Activity::GrantDocumentAccess => "gives access to a document",
            _ => "sends a message",
        };
        return issue(
            "",
            format!("\"{name}\" {what} in a flow that the clock starts. That works only for a caller or an event."),
            "Start the flow by a request or an event.",
        );
    }
    if opens_for_applicant(op)
        && plan
            .processes
            .keys()
            .any(|id| plan.starts_by_event(id) && plan.reachable(id).contains(process.id.as_str()))
    {
        return issue(
            "",
            format!("\"{name}\" gives access to the person who applied, in a flow that an event starts. An event names no person."),
            "Start the flow by a request, or name another selector and let the operator list the person.",
        );
    }
    if op.activity == Activity::GrantDocumentAccess && stored_by(plan, process, step).is_none() {
        return issue(
            "",
            format!("\"{name}\" gives access to a document that no step of this flow stored."),
            "Take document and version from the same step that stores the document.",
        );
    }
    if op.activity == Activity::SendMessage
        && !is_correction(op)
        && carries_returned_decision(plan, process, step)
    {
        return issue(
            "",
            format!("\"{name}\" can carry the words of a returned decision to someone who is not the applicant."),
            "Send them only by the SMS step for corrections, directly after the decision.",
        );
    }
    None
}

/// The selector of the person who applied: the one whose verified sign-in
/// started the run. Every other selector is a row of the operator's directory.
pub const APPLICANT: &str = "initiator";

/// Whether this step gives access to the person who applied.
pub fn opens_for_applicant(op: &Operation) -> bool {
    op.activity == Activity::GrantDocumentAccess
        && op.settings.get("selector").is_some_and(|s| s == APPLICANT)
}

impl Plan {
    /// Whether a run of this flow gives access to the person who applied, here
    /// or in a flow that it calls. Such a run starts only for a verified person.
    /// A flow that is only called starts no run, so its caller needs the person.
    pub fn needs_person(&self, process: &str) -> bool {
        self.composition.is_some()
            && self
                .processes
                .get(process)
                .is_some_and(|p| p.steps[&p.start].kind != Kind::Callable)
            && self
                .reachable(process)
                .iter()
                .flat_map(|id| self.processes[*id].steps.values())
                .filter_map(|step| self.operation(step))
                .any(opens_for_applicant)
    }

    fn starts_by_event(&self, process: &str) -> bool {
        let process = &self.processes[process];
        process.steps[&process.start].kind == Kind::Event
    }
}

/// The one step whose stored document this access opens. A value from the start
/// could name any document that the office keeps.
fn stored_by<'a>(plan: &Plan, process: &'a Process, step: &Step) -> Option<&'a Step> {
    let source = |key: &str| {
        let Mapping::From(path) = step.inputs.get(key)? else {
            return None;
        };
        let (name, field) = process.direct_source(path)?.split_once('.')?;
        (field == key).then(|| process.steps.get(name))?
    };
    let store = source("document")?;
    (source("version")?.id == store.id
        && plan
            .operation(store)
            .is_some_and(|op| op.activity == Activity::StoreDocument))
    .then_some(store)
}

/// The contracts under one operation name share one set of retries.
pub fn same_recovery(a: &Operation, b: &Operation) -> bool {
    a.activity == b.activity
        && a.exclusive_key == b.exclusive_key
        && a.enforces_expiry == b.enforces_expiry
        && a.recovery.method == b.recovery.method
        && a.recovery.protection == b.recovery.protection
        && a.recovery.maximum_attempts == b.recovery.maximum_attempts
        && a.recovery.retry_delay_seconds == b.recovery.retry_delay_seconds
        && a.recovery.window_seconds == b.recovery.window_seconds
        && a.recovery.evidence_seconds == b.recovery.evidence_seconds
}

/// The template fields of a step whose operator left out `data`: the step and
/// the template use the same names.
pub fn same_names(op: &Operation) -> impl Iterator<Item = &String> {
    let reserved = if op.activity == Activity::RenderDocument {
        "issuedAt"
    } else {
        "application"
    };
    op.inputs.keys().filter(move |key| *key != reserved)
}

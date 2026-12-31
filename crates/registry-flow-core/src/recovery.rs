// SPDX-License-Identifier: Apache-2.0
//! What a rendered document (a letter, a permit, a report), a stored document,
//! an access to it and a message are, in one place. The reader fills in what
//! the author left out, the check and the export explain what cannot run, and
//! the host applies the same rules to the package it received.
use crate::{
    Activity, Basis, Field, FlowProvider, Index, Kind, Mapping, Method, Operation, Plan, Process,
    Protection, Recovery, Settlement, Step, Type,
};
use registry_platform_yaml::BoundedU32;

/// These values belong to provider format v1alpha2. An operator approves the
/// bytes of a contract, so other defaults need another format version.
const ATTEMPTS: u32 = 10;
const DELAY_SECONDS: u32 = 120;
const WINDOW_SECONDS: u32 = 3_600;
const RECEIPT_SECONDS: u32 = 86_400;
/// A person waits behind an office or a register action. Their owner answers at
/// once that it never got the request, so the repeat follows soon.
const PROMPT_ATTEMPTS: u32 = 3;
const PROMPT_DELAY_SECONDS: u32 = 5;
/// How often Flow asks an office whether a person has answered.
const OFFICE_CHECK_SECONDS: u32 = 30;
/// A form gives at most 128 values too.
pub const MAXIMUM_VALUES: usize = 128;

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
    /// What stands for a block that the contract does not have, before `fill`
    /// knows the activity. `left_out` keeps the fact for the check and the
    /// review.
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
            keeps_every_key: false,
            left_out: true,
        }
    }
}

/// The address was missing, or it was not one for this channel. The result
/// `reason` says which.
pub const NO_RECIPIENT: &str = "no-recipient";
pub const NO_ADDRESS: &str = "no-address";
pub const INVALID_ADDRESS: &str = "invalid-address";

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

/// The operator's list names the recipient by a selector. In v1alpha2 only a
/// message that `tells_of_a_case` works like that. Every other message takes
/// the address from its input `to`.
pub fn from_the_list(op: &Operation) -> bool {
    op.activity == Activity::SendMessage && op.settings.contains_key("selector")
}

/// The SMS about a formal return or an applied change. It keeps the selector,
/// because the host compares the entry of the list with the person of the case.
/// The host also checks the template field and the steps before the message.
pub fn tells_of_a_case(op: &Operation) -> bool {
    let from = |name: &str| {
        op.origins
            .get(name)
            .filter(|o| o.provider.is_some() && o.operation.is_some())
    };
    let confirmed = |name: &str, kind: Type| {
        op.inputs.get(name).is_some_and(|f| {
            f.kind == kind && f.basis == Basis::Confirmed && !f.optional && !f.constant
        })
    };
    let set = |name: &str, value: &str| op.settings.get(name).is_some_and(|s| s == value);
    let Some(case) = from("application") else {
        return false;
    };
    let says_what_happened = if op.purpose.as_str() == "correction" {
        op.recipient.as_str() == "initiator"
            && confirmed("reason", Type::String)
            && from("reason")
                .is_some_and(|reason| reason.field == "publicReason" && reason.group != case.group)
    } else {
        case.field == "proposalId"
            && confirmed("revision", Type::Integer)
            && from("revision").is_some_and(|revision| {
                revision.field == "revision"
                    && revision.group == case.group
                    && revision.provider == case.provider
                    && revision.operation == case.operation
                    && revision.settings == case.settings
            })
    };
    says_what_happened
        && op.activity == Activity::SendMessage
        && set("selector", op.recipient.as_str())
        && set("evidence", "delivered")
        && op.requires.is_empty()
        && op.origins.len() == 2
        && op.inputs.len() == 2
        && confirmed("application", Type::Reference)
}

/// Neither an email address nor a number with its country. A flow writes the
/// name of an office like that, and the operator's list has its address.
pub fn names_an_office(to: &str) -> bool {
    !to.contains('@') && !to.starts_with('+')
}

/// One email address, or one number with its country, as Notifications takes
/// it. The host asks Notifications' own rule, also about the transport. This one
/// finds a typing mistake before there is an installation.
pub fn is_an_address(to: &str) -> bool {
    if let Some(number) = to.strip_prefix('+') {
        return (2..=15).contains(&number.len())
            && number.bytes().all(|b| b.is_ascii_digit())
            && !number.starts_with('0');
    }
    to.len() <= 254
        && to.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !domain.contains('@')
        })
        && to
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>,;\"\\".contains(&b))
}

/// The outcome that a contract can add, so that the process gets a path for a
/// request that its owner refused. Without it the run stops there.
pub fn refusal(op: &Operation) -> Option<&'static str> {
    let code = match op.activity {
        Activity::RenderDocument => "failed",
        Activity::SendMessage if !from_the_list(op) => "refused",
        _ => return None,
    };
    let status = op.outputs.get("status")?;
    status
        .codes
        .iter()
        .any(|c| c.as_str() == code)
        .then_some(code)
}

/// The complete results of a delivery step with these settings, and all its
/// outcomes.
fn results(op: &Operation) -> Option<(Index<Field>, Vec<&'static str>)> {
    let (made, fields): (&[&str], Vec<(&str, Field)>) = match op.activity {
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
    let mut statuses = made.to_vec();
    if op.activity == Activity::SendMessage && !from_the_list(op) {
        statuses.push(NO_RECIPIENT);
    }
    statuses.extend(refusal(op));
    let nothing = statuses.len() > made.len();
    let mut all: Index<Field> = fields
        .into_iter()
        .map(|(name, field)| {
            // An outcome without a document or a message has no such value.
            let on = if nothing { codes(made).codes } else { field.on };
            (name.into(), Field { on, ..field })
        })
        .collect();
    if statuses.contains(&NO_RECIPIENT) {
        let reason = Field {
            on: codes(&[NO_RECIPIENT]).codes,
            ..codes(&[NO_ADDRESS, INVALID_ADDRESS])
        };
        all.insert("reason".into(), reason);
    }
    all.insert("status".into(), codes(&statuses));
    Some((all, statuses))
}

/// The steps that make, keep or open a document, or send a message.
pub fn delivers(op: &Operation) -> bool {
    matches!(
        op.activity,
        Activity::RenderDocument
            | Activity::StoreDocument
            | Activity::GrantDocumentAccess
            | Activity::SendMessage
    )
}

/// Only a step whose owner keeps the key of a request may leave out how it
/// recovers. The two activities of an office share one owner.
pub(crate) fn has_defaults(op: &Operation) -> bool {
    delivers(op) || prompt(op)
}

fn asks_an_office(op: &Operation) -> bool {
    matches!(
        op.activity,
        Activity::AskAnOffice | Activity::RequestDecision
    )
}

fn prompt(op: &Operation) -> bool {
    asks_an_office(op) || op.activity == Activity::RunRegistryAction
}

/// Fill in what a v1alpha2 operation leaves out. Everything else is kept as
/// written.
pub(crate) fn fill(op: &mut Operation) {
    if !has_defaults(op) {
        return;
    }
    if op.recovery.left_out {
        // Flow keeps a rendered document itself, so there is no key to close.
        if op.activity != Activity::RenderDocument {
            op.recovery.settlement = Some(Settlement::ByKey);
        }
        if prompt(op) {
            op.recovery.maximum_attempts =
                BoundedU32::new(PROMPT_ATTEMPTS).expect("a bounded default");
            op.recovery.retry_delay_seconds =
                BoundedU32::new(PROMPT_DELAY_SECONDS).expect("a bounded default");
        }
        if asks_an_office(op) {
            op.recovery.reconciliation_interval_seconds =
                Some(BoundedU32::new(OFFICE_CHECK_SECONDS).expect("a bounded default"));
        }
    }
    if op.activity == Activity::SendMessage {
        op.settings
            .entry("evidence".into())
            .or_insert_with(|| "accepted".into());
    }
    // A contract that only adds the outcome of a refusal gets the rest filled in.
    if op.outputs.is_empty() || op.outputs.len() == 1 && refusal(op).is_some() {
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

/// The rules of format v1alpha2 for how a delivery step may be recovered.
pub(crate) fn settlement_issue(op: &Operation, name: &str) -> Option<Issue> {
    let recovery = &op.recovery;
    match op.activity {
        Activity::RenderDocument => {
            (recovery.settlement.is_some() || recovery.method != Method::Lookup).then_some(())?;
            issue(
                "/recovery",
                format!("\"{name}\" says how the document service recovers a document. Flow recovers it from its own table."),
                "Leave out recovery.",
            )
        }
        Activity::SendMessage if from_the_list(op) && !tells_of_a_case(op) => issue(
            "/settings/selector",
            format!("\"{name}\" still has the setting selector."),
            "Remove selector here and in the process. Add the value to, the address of the recipient. Only the SMS about a formal return or an applied change keeps selector.",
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
    delivers(op).then_some(())?;
    let Some((_, statuses)) = results(op) else {
        return issue(
            "/settings/evidence",
            format!("\"{name}\" waits for something that Notifications does not report."),
            "Write accepted, or delivered for an SMS with delivery reports.",
        );
    };
    setting_issue(op, name)
        .or_else(|| result_issue(op, name, &statuses))
        .or_else(|| value_issue(op, name))
}

fn setting_issue(op: &Operation, name: &str) -> Option<Issue> {
    let letter = op.activity == Activity::RenderDocument;
    let needed: &[&str] = match op.activity {
        Activity::RenderDocument => &["documentType", "version", "locale"],
        Activity::StoreDocument => &["policy", "custodian"],
        Activity::GrantDocumentAccess => &["policy", "selector", "expiryHours", "granteeKind"],
        _ => &["sender", "template", "version", "locale", "evidence"],
    };
    let optional = match op.activity {
        // Earlier exports repeated the document type as the template name.
        Activity::RenderDocument
            if op.settings.get("template") == op.settings.get("documentType") =>
        {
            Some("template")
        }
        Activity::SendMessage => Some("selector"),
        _ => None,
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
        .find(|key| !needed.contains(&key.as_str()) && optional != Some(key.as_str()))
    {
        return issue(
            &format!("/settings/{key}"),
            format!("\"{name}\" has the setting {key}, which nothing uses."),
            format!("Remove {key} here and in the process."),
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
        return issue(
            "/outputs/status/codes",
            format!("\"{name}\" has the outcome {code}, which a {thing} never has."),
            format!(
                "Remove that outcome and its path. A {thing} can have {}.",
                match op.activity {
                    Activity::RenderDocument => "rendered and failed",
                    Activity::StoreDocument => "ready and rejected",
                    Activity::GrantDocumentAccess => "active",
                    _ => "accepted, or with reports delivered, failed, delivery-expired and cancelled, and also no-recipient and refused",
                }
            ),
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
                    && f.on.len() == wanted.on.len()
                    && wanted.on.iter().all(|code| f.on.contains(code))
                    && f.codes.len() == wanted.codes.len()
                    && wanted.codes.iter().all(|code| f.codes.contains(code))
            })
        });
    if !same {
        return issue(
            "/outputs",
            format!("\"{name}\" lists other results than a {thing} has."),
            if fills_a_template(op) {
                "Leave out outputs. The product fills them in. Write only the status to add the outcome of a refusal."
            } else {
                "Leave out outputs. The product fills them in."
            },
        );
    }
    None
}

/// Whether the step gives its values to a template. Such a value can be fixed,
/// perhaps missing or not yet confirmed. A stored document and an access to it
/// take only confirmed references.
fn fills_a_template(op: &Operation) -> bool {
    matches!(
        op.activity,
        Activity::RenderDocument | Activity::SendMessage
    )
}

const FIXED_TEXT: &str = "Take the value from a step or the start.";

/// The values that a step always takes, in plain words.
fn required_values(op: &Operation) -> &'static [(&'static str, Type, &'static str)] {
    const CASE: (&str, Type, &str) = ("application", Type::Reference, "the reference of the case");
    match op.activity {
        Activity::RenderDocument => &[("issuedAt", Type::Instant, "the time of issue")],
        Activity::StoreDocument => &[CASE, ("content", Type::Reference, "the document to keep")],
        Activity::GrantDocumentAccess => &[
            CASE,
            ("document", Type::Reference, "the document"),
            ("version", Type::Reference, "the version of the document"),
        ],
        _ if from_the_list(op) => &[CASE],
        _ => &[("to", Type::String, "the address of the recipient")],
    }
}

fn value_issue(op: &Operation, name: &str) -> Option<Issue> {
    let required = required_values(op);
    let template = fills_a_template(op);
    if let Some((key, _, what)) = required
        .iter()
        .find(|(key, kind, _)| op.inputs.get(*key).is_none_or(|f| f.kind != *kind))
    {
        return issue(
            "/inputs",
            format!("\"{name}\" does not get {what}."),
            if template {
                format!("Add the value {key} and take it from the start, from a step, or write a fixed one.")
            } else {
                format!("Add the value {key} and take it from the start or from a step.")
            },
        );
    }
    if template {
        let (reserved, _, what) = required[0];
        if reserved != "to" && op.inputs[reserved].optional {
            return issue(
                &format!("/inputs/{reserved}"),
                format!("\"{name}\" cannot work without {what}."),
                format!("Take {reserved} from something that always gives it."),
            );
        }
        let values = op.inputs.len() - 1;
        if values > MAXIMUM_VALUES {
            return issue(
                "/inputs",
                format!("\"{name}\" gives the template {values} values."),
                format!("Give it at most {MAXIMUM_VALUES} values beside {reserved}."),
            );
        }
        return None;
    }
    if let Some((key, _)) = op.inputs.iter().find(|(key, field)| {
        let label = op.activity == Activity::StoreDocument
            && key.as_str() == "label"
            && field.kind == Type::String;
        !label && !required.iter().any(|(name, ..)| name == key)
    }) {
        return issue(
            &format!("/inputs/{key}"),
            format!("\"{name}\" has the value {key}, which nothing uses."),
            format!("Remove {key} here and in the process."),
        );
    }
    for (key, field) in &op.inputs {
        let at = format!("/inputs/{key}");
        if field.constant {
            return issue(
                &at,
                format!("\"{name}\" has a fixed text for {key}."),
                FIXED_TEXT,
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
    }
    None
}

/// A fixed text in a step that keeps or opens a document. The contract alone
/// cannot show it, and the analysis of the flow would only report a missing
/// source.
pub(crate) fn fixed_value_issue(plan: &Plan, step: &Step) -> Option<Issue> {
    plan.operation(step)
        .filter(|op| delivers(op) && !fills_a_template(op))?;
    let (key, _) = step
        .inputs
        .iter()
        .find(|(_, mapping)| matches!(mapping, Mapping::Value(_)))?;
    issue(
        "",
        format!("\"{}\" has a fixed text for {key}.", called(step)),
        FIXED_TEXT,
    )
}

/// A step that may leave only once, although its owner would recognise the
/// request by its key. A lost answer then needs a person without any reason.
pub(crate) fn sent_once(op: &Operation, name: &str) -> Option<Issue> {
    let fix = match op.activity {
        Activity::RenderDocument
        | Activity::StoreDocument
        | Activity::GrantDocumentAccess
        | Activity::SendMessage => {
            "Leave out recovery in the contract. The product fills in one hour of careful retries."
        }
        Activity::AskAnOffice | Activity::RequestDecision => {
            "In the mapping of this office, leave out recovery, or set protection to business-key and maximumAttempts to 3. Export the contract again and approve its new bytes."
        }
        _ => return None,
    };
    (op.recovery.protection == Protection::None).then_some(())?;
    issue(
        "/recovery",
        format!("\"{name}\" is sent only once. If its answer is lost, the run waits for a person, although a repeated request would be recognised."),
        fix,
    )
}

/// A mapped refusal that nothing in the answer proves.
pub(crate) fn unproven(op: &Operation) -> Option<Issue> {
    let codes = op.unproven_refusals();
    (!codes.is_empty()).then_some(())?;
    issue(
        "/http/responses",
        format!(
            "Nothing in the mapped answer {} has to come from the partner. {}",
            codes.join(" and "),
            crate::external::UNPROVEN_REFUSAL
        ),
        "If the partner names the missing thing in its answer, compare it. For example, add \"when\": {\"pointer\": \"/code\", \"equals\": \"title-unknown\"} to the mapped answer.",
    )
}

/// The rules that need the whole flow. The check and the host both ask them
/// for every delivery step.
pub fn step_issue(plan: &Plan, process: &Process, step: &Step) -> Option<Issue> {
    let op = plan.operation(step).filter(|op| delivers(op))?;
    plan.composition.as_ref()?;
    let name = called(step);
    if process.timers.contains_key(&step.id) {
        return issue(
            "",
            format!("\"{name}\" has a timer. What it has done cannot be taken back after a while."),
            "Remove the timer. A deadline for the whole run stays possible.",
        );
    }
    if op.activity == Activity::SendMessage && !from_the_list(op) {
        if let Some(Mapping::Value(to)) = step.inputs.get("to") {
            if !names_an_office(to) && !is_an_address(to) {
                return issue(
                    "",
                    format!("\"{name}\" writes an address that is no email address and no telephone number, so it would never send anything."),
                    "Write one address like office@example.test, or a number with its country like +15555550100.",
                );
            }
        }
    }
    if fills_a_template(op) {
        return None;
    }
    if let Some((key, _)) = step.inputs.iter().find(|(_, mapping)| {
        !matches!(mapping, Mapping::From(path) if process.direct_source(path).is_some())
    }) {
        return issue(
            "",
            format!("\"{name}\" does not take {key} from a step or from the start."),
            format!("Take {key} from the step that gives it."),
        );
    }
    let by_the_clock = |id: &String| {
        plan.schedule(id).is_some() && plan.reachable(id).contains(process.id.as_str())
    };
    let keeps_render = op.activity == Activity::StoreDocument
        && document_source(process, step, "content")
            .and_then(|source| plan.operation(source))
            .is_some_and(|source| source.activity == Activity::RenderDocument);
    if !keeps_render && plan.processes.keys().any(by_the_clock) {
        let what = if op.activity == Activity::StoreDocument {
            "stores a file other than a PDF rendered by this flow"
        } else {
            "gives access to a document"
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

fn document_source<'a>(process: &'a Process, step: &Step, key: &str) -> Option<&'a Step> {
    let Mapping::From(path) = step.inputs.get(key)? else {
        return None;
    };
    let (name, field) = process.direct_source(path)?.split_once('.')?;
    (field == key).then(|| process.steps.get(name))?
}

/// The one step whose stored document this access opens. A value from the start
/// could name any document that the office keeps.
fn stored_by<'a>(plan: &Plan, process: &'a Process, step: &Step) -> Option<&'a Step> {
    let store = document_source(process, step, "document")?;
    (document_source(process, step, "version")?.id == store.id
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
        && a.recovery.keeps_every_key == b.recovery.keeps_every_key
}

/// The value of a document or message step that never reaches its template: the
/// time of issue, the case of a listed recipient, or the address.
pub fn beside_the_template(op: &Operation) -> &'static str {
    match op.activity {
        Activity::RenderDocument => "issuedAt",
        _ if from_the_list(op) => "application",
        _ => "to",
    }
}

/// The template fields of a step whose operator left out `data`: the step and
/// the template use the same names.
pub fn same_names(op: &Operation) -> impl Iterator<Item = &String> {
    let beside = beside_the_template(op);
    op.inputs.keys().filter(move |key| *key != beside)
}

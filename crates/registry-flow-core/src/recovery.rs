// SPDX-License-Identifier: Apache-2.0
//! What a rendered document (a letter, a permit, a report) and a message are,
//! in one place. The reader fills in what the author left out, the check and
//! the export explain what cannot run, and the host applies the same rules to
//! the package it received.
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

/// The complete results of a document or a message with these settings, and
/// the outcomes in which it exists.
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
        _ => return None,
    };
    let mut statuses = made.to_vec();
    if op.activity == Activity::SendMessage && !from_the_list(op) {
        statuses.push(NO_RECIPIENT);
    }
    statuses.extend(refusal(op));
    let on = if statuses.len() == made.len() {
        Default::default()
    } else {
        codes(made).codes
    };
    let mut all: Index<Field> = fields
        .into_iter()
        .map(|(name, field)| {
            let field = Field {
                on: on.clone(),
                ..field
            };
            (name.into(), field)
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

/// Only a step whose owner keeps the key of a request may leave out how it
/// recovers. The two activities of an office share one owner.
pub(crate) fn has_defaults(op: &Operation) -> bool {
    matches!(
        op.activity,
        Activity::RenderDocument | Activity::SendMessage
    ) || prompt(op)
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
                format!("\"{name}\" says how the document service recovers a document. Flow keeps the document itself."),
                "Leave out recovery.",
            )
        }
        Activity::SendMessage if from_the_list(op) && !tells_of_a_case(op) => issue(
            "/settings/selector",
            format!("\"{name}\" still has the setting selector."),
            "Remove selector here and in the process. Add the value to, the address of the recipient. Only the SMS about a formal return or an applied change keeps selector.",
        ),
        Activity::SendMessage => {
            (recovery.settlement != Some(Settlement::ByKey) || recovery.method != Method::Lookup)
                .then_some(())?;
            issue(
                "/recovery",
                format!("\"{name}\" cannot be found again after a lost answer."),
                "Leave out recovery. The product fills in one hour of careful retries.",
            )
        }
        Activity::StoreDocument => issue(
            "/activity",
            format!("\"{name}\" stores a document. A flow of format v1alpha2 cannot do that yet."),
            "Remove the step.",
        ),
        Activity::GrantDocumentAccess => issue(
            "/activity",
            format!("\"{name}\" gives access to a document. A flow of format v1alpha2 cannot do that yet."),
            "Remove the step.",
        ),
        Activity::NotifyASystem => issue(
            "/activity",
            format!("\"{name}\" notifies another system. A flow of format v1alpha2 cannot do that yet."),
            "Use a request to the other system instead.",
        ),
        _ => None,
    }
}

/// The complete closed shape of a document or a message: its settings, its
/// results and the values it takes. The host refuses every other shape.
pub fn delivery_issue(op: &Operation, name: &str) -> Option<Issue> {
    let (_, statuses) = match op.activity {
        Activity::RenderDocument | Activity::SendMessage => match results(op) {
            Some(expected) => expected,
            None => {
                return issue(
                    "/settings/evidence",
                    format!("\"{name}\" waits for something that Notifications does not report."),
                    "Write accepted, or delivered for an SMS with delivery reports.",
                )
            }
        },
        _ => return None,
    };
    setting_issue(op, name)
        .or_else(|| result_issue(op, name, &statuses))
        .or_else(|| value_issue(op, name))
}

fn setting_issue(op: &Operation, name: &str) -> Option<Issue> {
    let letter = op.activity == Activity::RenderDocument;
    let needed: &[&str] = if letter {
        &["documentType", "version", "locale"]
    } else {
        &["sender", "template", "version", "locale", "evidence"]
    };
    let optional = if letter { "template" } else { "selector" };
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
        .find(|key| !needed.contains(&key.as_str()) && key.as_str() != optional)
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
    None
}

fn result_issue(op: &Operation, name: &str, statuses: &[&str]) -> Option<Issue> {
    let thing = if op.activity == Activity::RenderDocument {
        "document"
    } else {
        "message"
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
                if thing == "document" {
                    "rendered and failed"
                } else {
                    "accepted, or with reports delivered, failed, delivery-expired and cancelled, and also no-recipient and refused"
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
            "Leave out outputs. The product fills them in. Write only the status to add the outcome of a refusal.",
        );
    }
    None
}

fn value_issue(op: &Operation, name: &str) -> Option<Issue> {
    let (reserved, kind, what) = if op.activity == Activity::RenderDocument {
        ("issuedAt", Type::Instant, "the time of issue")
    } else if from_the_list(op) {
        ("application", Type::Reference, "the reference of the case")
    } else {
        ("to", Type::String, "the address of the recipient")
    };
    if op.inputs.get(reserved).is_none_or(|f| f.kind != kind) {
        return issue(
            "/inputs",
            format!("\"{name}\" does not get {what}."),
            format!("Add the value {reserved} and take it from the start, from a step, or write a fixed one."),
        );
    }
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
    None
}

/// A step that may leave only once, although its owner would recognise the
/// request by its key. A lost answer then needs a person without any reason.
pub(crate) fn sent_once(op: &Operation, name: &str) -> Option<Issue> {
    let fix = match op.activity {
        Activity::RenderDocument | Activity::SendMessage => {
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

/// The rules that need the whole flow. The check and the host both ask them
/// for every step that makes a document or sends a message.
pub fn step_issue(plan: &Plan, process: &Process, step: &Step) -> Option<Issue> {
    let op = plan.operation(step)?;
    if plan.composition.is_none()
        || !matches!(
            op.activity,
            Activity::RenderDocument | Activity::SendMessage
        )
    {
        return None;
    }
    let name = called(step);
    if process.timers.contains_key(&step.id) {
        return issue(
            "",
            format!(
                "\"{name}\" has a timer. A document or a message cannot be taken back after a while."
            ),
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
    None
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
    let reserved = match op.activity {
        Activity::RenderDocument => "issuedAt",
        _ if from_the_list(op) => "application",
        _ => "to",
    };
    op.inputs.keys().filter(move |key| *key != reserved)
}

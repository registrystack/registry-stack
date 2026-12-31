// SPDX-License-Identifier: Apache-2.0
//! Closed v2 Proposal selections. An authored selection names an operation,
//! never a caller, a permission, an owner receipt, a URL or a review outcome.
use crate::{
    fields, problem, Activity, Basis, Diagnostic, Field, Fields, Method, Operation, Protection,
    Settlement, Type,
};
use registry_platform_yaml::{BoundedU32, ExternalId, LocalId};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "ProposalVerb")
)]
#[serde(rename_all = "kebab-case")]
pub enum Verb {
    Start,
    Edit,
    Submit,
    Add,
    Answer,
    Message,
    Revise,
    Rebase,
    Retry,
    Cancel,
    Apply,
}

impl Verb {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Edit => "edit",
            Self::Submit => "submit",
            Self::Add => "add",
            Self::Answer => "answer",
            Self::Message => "message",
            Self::Revise => "revise",
            Self::Rebase => "rebase",
            Self::Retry => "retry",
            Self::Cancel => "cancel",
            Self::Apply => "apply",
        }
    }
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "ProposalCommand")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Command {
    pub command: Verb,
    /// Public Action input names to typed Flow inputs. Omit for no input.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inputs: BTreeMap<ExternalId, ExternalId>,
    /// Required only when adding supporting material to a submission.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub slot: Option<LocalId>,
    /// Exact media type of the UTF-8 bytes in the content input. Add only.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub content_type: Option<ExternalId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "ProposalUntil")
)]
#[serde(rename_all = "kebab-case")]
pub enum Until {
    Resolution,
    Settlement,
    AskOrResolution,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "ProposalApplicationMode")
)]
#[serde(rename_all = "kebab-case")]
pub enum ApplicationMode {
    Manual,
    Automatic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "ProposalWait")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Wait {
    pub until: Until,
    pub application_mode: ApplicationMode,
    /// No longer than maximumProposalWaitSeconds. A wake always requires a fresh read.
    pub reconciliation_interval_seconds: BoundedU32<1, 31536000>,
    /// Elapsed budget. Its end never implies an owner outcome.
    #[serde(rename = "maximumProposalWaitSeconds")]
    pub maximum_wait_seconds: BoundedU32<1, 31536000>,
}

impl Wait {
    pub fn allows_ready(&self) -> bool {
        self.application_mode == ApplicationMode::Manual && self.until != Until::Settlement
    }

    pub fn statuses(&self) -> impl Iterator<Item = &'static str> {
        [
            "applied",
            "rejected",
            "cancelled",
            "changes-requested",
            "needs-resubmission",
            "superseded",
        ]
        .into_iter()
        .chain((self.until == Until::AskOrResolution).then_some("ask-open"))
        .chain(self.allows_ready().then_some("ready-to-apply"))
    }
}

pub const HANDLE: [&str; 3] = ["proposalId", "revision", "submissionVersion"];

/// The results of a command. The handle comes with the first one only.
pub const RESULTS: [&str; 3] = ["committed", "refused", "conflict"];

/// The reviewer's public reason. A wait passes it on if its contract lists it.
pub const PUBLIC_REASON: &str = "publicReason";
/// The longest reason that an owner releases, in UTF-8 bytes.
pub const PUBLIC_REASON_BYTES: u32 = 2000;

/// The register promises no reason, so the output is optional. It must hold
/// the longest one, because a shorter limit would stop a decided run.
fn public_reason(f: &Field) -> bool {
    f.kind == Type::String
        && f.basis == Basis::Confirmed
        && f.optional
        && !f.constant
        && f.minimum_chars() <= 1
        && f.string_limits()
            .is_some_and(|(chars, bytes)| chars.min(bytes) >= PUBLIC_REASON_BYTES)
        && f.on.iter().map(LocalId::as_str).collect::<BTreeSet<_>>()
            == BTreeSet::from(["changes-requested", "rejected"])
}

/// The handle in the one shape that `validate` accepts.
pub(crate) fn handle_fields(provider: &str, action: &str, on: &[&str]) -> Option<Fields> {
    let mut fields = json!({
        "proposalId":{"type":"reference","resource":{"source":provider,"kind":"proposal","name":action}},
        "revision":{"type":"integer","minimum":1,"maximum":fields::EXACT},
        "submissionVersion":{"type":"integer","minimum":1,"maximum":u32::MAX},
    });
    for name in HANDLE {
        fields[name]["basis"] = json!("confirmed");
        fields[name]["on"] = json!(on);
    }
    serde_json::from_value(fields).ok()
}

/// The register's action definition that an export pinned. A document written
/// by hand carries no pin.
fn pinned(op: &Operation) -> bool {
    let Some(pin) = &op.native else { return true };
    let selected = op.proposal.iter().flat_map(|c| &c.inputs);
    pin.action_revision.is_some()
        && pin.record_type.is_none()
        && pin.outputs.is_empty()
        && pin.effects.is_empty()
        && pin.answer_roles.is_none()
        && pin.inputs.len() == selected.clone().count()
        && selected.clone().all(|(api, flow)| {
            pin.inputs.get(flow.as_str()).map(String::as_str) == Some(api.as_str())
        })
}

fn invalid(at: &str, fix: &str) -> Diagnostic {
    problem(
        "proposal.invalid",
        at,
        "This selection does not match the Proposal operation.",
        fix,
    )
}

fn confirmed(f: &Field, kind: Type, on: &[&str]) -> bool {
    !f.optional
        && !f.constant
        && f.basis == Basis::Confirmed
        && f.kind == kind
        && f.on.iter().map(LocalId::as_str).eq(on.iter().copied())
}

fn handle(fields: &Fields, provider: &str, action: &str, on: &[&str]) -> bool {
    let number = |name, upper| {
        fields.get(name).is_some_and(|f| {
            confirmed(f, Type::Integer, on)
                && f.step.unwrap_or(1) == 1
                && f.bounds() == Some((1, upper))
        })
    };
    fields.get("proposalId").is_some_and(|f| {
        confirmed(f, Type::Reference, on)
            && f.resource
                .as_ref()
                .is_some_and(|r| r.source == provider && r.kind == "proposal" && r.name == action)
    }) && number("revision", 9_007_199_254_740_991)
        && number("submissionVersion", i64::from(u32::MAX))
}

fn one_producer(op: &Operation, provider: &str, answer: bool) -> bool {
    let Some(first) = op.origins.get("proposalId") else {
        return false;
    };
    let named_read = first.settings.len() == 1
        && first
            .settings
            .get("projection")
            .is_some_and(|s| fields::selection(s));
    if first.settings != op.settings && (!named_read || answer) {
        return false;
    }
    let mut selected = BTreeSet::new();
    HANDLE
        .into_iter()
        .chain(answer.then_some("askId"))
        .all(|key| {
            op.origins.get(key).is_some_and(|origin| {
                origin.provider.as_deref() == Some(provider)
                    && origin.operation.is_some()
                    && origin.operation == first.operation
                    && origin.group == first.group
                    && origin.settings == first.settings
                    && origin.alternative_settings.is_none()
                    && origin.basis.is_none()
                    && origin.decision.is_none()
                    && !origin.start
                    && origin.trigger.is_none()
                    && selected.insert(&origin.field)
            })
        })
}

fn command_inputs(command: &Command, inputs: &Fields) -> bool {
    let verb = command.command;
    let mut used = BTreeSet::new();
    if verb != Verb::Start {
        used.extend(HANDLE);
    }
    if verb == Verb::Add {
        if command.slot.is_none()
            || !command.content_type.as_ref().is_some_and(|s| {
                s.as_str().split_once('/').is_some_and(|(a, b)| {
                    [a, b].iter().all(|v| {
                        !v.is_empty()
                            && v.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_+.-".contains(&b))
                    })
                })
            })
        {
            return false;
        }
    } else if command.slot.is_some() || command.content_type.is_some() {
        return false;
    }
    match verb {
        Verb::Start | Verb::Edit | Verb::Revise | Verb::Rebase => {
            return command.inputs.iter().all(|(api, value)| {
                let key = value.as_str();
                fields::field_name(api.as_str())
                    && !HANDLE.contains(&key)
                    && used.insert(key)
                    && inputs.contains_key(key)
            }) && used.len() == inputs.len();
        }
        _ if !command.inputs.is_empty() => return false,
        Verb::Answer | Verb::Message | Verb::Add => {
            let name = if verb == Verb::Add { "content" } else { "text" };
            used.insert(name);
            if !inputs.get(name).is_some_and(|f| {
                !f.optional
                    && !f.allow_empty
                    && f.kind == Type::String
                    && (verb == Verb::Add
                        || f.maximum_utf8_bytes.is_some_and(|n| n.get() <= 2000)
                        || f.maximum_length.is_some_and(|n| n.get() <= 500))
            }) {
                return false;
            }
            if verb == Verb::Answer {
                used.insert("askId");
                if !inputs
                    .get("askId")
                    .is_some_and(|f| confirmed(f, Type::Reference, &[]) && f.resource.is_none())
                {
                    return false;
                }
            }
        }
        _ => {}
    }
    used.len() == inputs.len()
}

/// Validate one v2 export and its exact projection. Call from both the
/// provider checker and the installer after checking the version envelope.
pub fn validate(op: &Operation, provider: &str) -> Result<(), Diagnostic> {
    let action = op
        .settings
        .get("action")
        .map(String::as_str)
        .unwrap_or_default();
    if op.settings.len() != 2
        || !fields::local(action)
        || !op
            .settings
            .get("version")
            .is_some_and(|s| fields::selection(s))
        || !fields::qualified(provider)
        || op.http.is_some()
        || !pinned(op)
        || op.initiator.is_some()
        || op.exclusive_key.is_some()
        || op.enforces_expiry
        || op.deadline_required
        || op.permitted_deadline_seconds.is_some()
        || op.inputs.len() > 128
        || op.inputs.values().any(|f| !f.on.is_empty())
        || op.inputs.iter().chain(&op.outputs).any(|(name, f)| {
            !fields::field_name(name) || !f.well_formed() || f.kind == Type::Collection
        })
    {
        return Err(invalid(
            "settings",
            "Select the exact action and version and only the reviewed scalar fields.",
        ));
    }
    let recovery = &op.recovery;
    let (needs_handle, answer, ask, on, statuses) = match (op.activity, &op.proposal, &op.wait) {
        (Activity::ProposalOperation, Some(c), None)
            if recovery.method == Method::Lookup
                && recovery.settlement == Some(Settlement::ByKey)
                && recovery.protection == Protection::None
                && recovery.maximum_attempts.get() == 1
                && recovery.reconciliation_interval_seconds.is_none()
                && command_inputs(c, &op.inputs)
                && op.correlates.is_empty() =>
        {
            (
                c.command != Verb::Start,
                c.command == Verb::Answer,
                false,
                &RESULTS[..1],
                BTreeSet::from(RESULTS),
            )
        }
        (Activity::AwaitProposal, None, Some(w))
            if recovery.method == Method::Read
                && recovery.settlement.is_none()
                && recovery.protection == Protection::None
                && recovery.reconciliation_interval_seconds.is_none()
                && w.reconciliation_interval_seconds <= w.maximum_wait_seconds
                && w.maximum_wait_seconds <= recovery.window_seconds
                && op.inputs.len() == HANDLE.len()
                && op.correlates.len() == 2
                && ["proposalId", "submissionVersion"]
                    .iter()
                    .all(|k| op.correlates.get(*k).is_some_and(|v| v == k)) =>
        {
            (
                true,
                false,
                w.until == Until::AskOrResolution,
                &[][..],
                w.statuses().collect(),
            )
        }
        _ => {
            return Err(invalid(
                "proposal",
                "Use one by-key command or one read-only wait within its recovery budget.",
            ))
        }
    };
    if needs_handle
        && !(handle(&op.inputs, provider, action, &[]) && one_producer(op, provider, answer))
    {
        return Err(invalid(
            "origins",
            "Bind the complete handle and any ask to one confirmed producer for this Action.",
        ));
    }
    let reason = op
        .wait
        .is_some()
        .then(|| op.outputs.get(PUBLIC_REASON))
        .flatten();
    if op.outputs.len() != HANDLE.len() + 1 + usize::from(ask) + usize::from(reason.is_some())
        || !reason.is_none_or(public_reason)
        || !handle(&op.outputs, provider, action, on)
        || !op.outputs.get("status").is_some_and(|f| {
            confirmed(f, Type::Code, &[])
                && f.codes.iter().map(LocalId::as_str).collect::<BTreeSet<_>>() == statuses
        })
        || ask
            && !op.outputs.get("askId").is_some_and(|f| {
                confirmed(f, Type::Reference, &["ask-open"]) && f.resource.is_none()
            })
    {
        return Err(invalid(
            "outputs",
            "Project only the confirmed status, handle and conditional ask identifier. A wait can add publicReason, an optional confirmed string of 2000 characters and bytes on rejected and changes-requested.",
        ));
    }
    Ok(())
}

// SPDX-License-Identifier: Apache-2.0
//! A non-interrupting timer has one isolated conditional Messaging effect. The
//! notice of a correction is the other message that belongs to a wait.
use super::*;
use crate::definition::{Call, CorrectionNotice, Reminder, ResolvedOperation};
use crate::protocol::Operation;

pub(in crate::authoring) struct PendingReminder {
    pub(super) task: String,
    pub(super) metadata: Value,
    after_seconds: u32,
    operation: LocalId,
    input: AuthoredMapping,
}

/// A calendar limit is in the binding. The definition check compares it.
fn offset(iso: &str, timer: StopTimer) -> Option<Timeout> {
    seconds(iso).filter(|offset| match timer {
        StopTimer::Length(timeout) => offset.get() < timeout.get(),
        StopTimer::Limit => true,
    })
}

/// The gateway tests the authoritative observation of this wait. Neither
/// the notice nor suppression may transfer control back to the main path.
pub(super) fn read<'a>(
    boundary: Node<'a, '_>,
    scope: &Scope<'a, '_>,
    timer_of_wait: StopTimer,
    bindings: &mut BTreeMap<LocalId, Binding>,
    isolated: &mut BTreeSet<&'a str>,
) -> Result<PendingReminder> {
    attributes(boundary, &["name", "attachedToRef", "cancelActivity"], &[])?;
    children(boundary, &["outgoing", "timerEventDefinition"])?;
    let after = offset(timer(boundary, "timeDuration")?, timer_of_wait).ok_or_else(|| {
        bad(
            boundary,
            "Choose a positive reminder duration shorter than the review wait.",
        )
    })?;
    let check_id = scope.next(boundary)?;
    let check = scope.nodes[check_id];
    if !check.has_tag_name((MODEL, "exclusiveGateway")) || scope.incoming[check_id].len() != 1 {
        return Err(bad(
            boundary,
            "Route the reminder timer to its own pending check gateway.",
        ));
    }
    attributes(check, &["name"], &[])?;
    children(check, &["incoming", "outgoing"])?;
    let mut cases = BTreeMap::new();
    for &flow in &scope.outgoing[check_id] {
        attributes(flow, &["name", "sourceRef", "targetRef"], &[])?;
        let condition = text(one(flow, "conditionExpression")?)?;
        if !matches!(condition, "pending" | "settled")
            || flow.attribute("name").is_some_and(|name| name != condition)
            || cases
                .insert(condition, required(flow, "targetRef")?)
                .is_some()
        {
            return Err(bad(
                flow,
                "Use exactly one pending route and one settled route.",
            ));
        }
    }
    // Scope::read requires at least two flows from an exclusive gateway.
    let task_id = cases["pending"];
    let task = scope.nodes[task_id];
    let end_id = cases["settled"];
    let end = scope.nodes[end_id];
    if !task.has_tag_name((MODEL, "serviceTask"))
        || scope.incoming[task_id].len() != 1
        || scope.next(task)? != end_id
        || !end.has_tag_name((MODEL, "endEvent"))
        || scope.incoming[end_id].len() != 2
    {
        return Err(bad(check, "Send pending through a dedicated notice task. End both reminder paths at the same separate end event."));
    }
    attributes(end, &["name"], &[])?;
    children(end, &["incoming"])?;
    children(task, &["incoming", "outgoing", "documentation"])?;
    let mut metadata = annotations(task)?;
    metadata["task"] = json!(task_id);
    metadata["label"] = json!(required(task, "name")?);
    metadata["timer"] = json!(required(boundary, "id")?);
    metadata["check"] = json!(check_id);
    metadata["end"] = json!(end_id);
    if let Some(description) = optional(task, "documentation")? {
        metadata["description"] = json!(display(description, text(description)?)?);
    }
    let Some(Binding::Call {
        operation,
        input,
        if_unchanged: None,
        call_as: CallAs::Service,
        result_of: None,
    }) = bindings.remove(&local_id(task, task_id)?)
    else {
        return Err(bad(
            task,
            &format!("Bind {task_id} to a service Messaging call in workflow.bindings."),
        ));
    };
    isolated.extend([check_id, task_id, end_id]);
    Ok(PendingReminder {
        task: task_id.into(),
        metadata,
        after_seconds: after.get(),
        operation,
        input,
    })
}

pub(in crate::authoring) fn resolve_reminders(
    pending: BTreeMap<String, PendingReminder>,
    operations: &BTreeMap<String, ResolvedOperation>,
) -> Result<BTreeMap<String, Reminder>> {
    pending
        .into_iter()
        .map(|(wait, notice)| {
            let call = messaging_call(notice.operation, operations).ok_or_else(|| {
                CoordinatorError::new(
                    "procedure.reminder",
                    format!("The reminder {} needs a Messaging operation.", notice.task),
                )
                .at(
                    "workflow.yaml",
                    format!("/workflow/bindings/{}/operation", notice.task),
                )
                .suggest("Select an alias for messaging.submit-message/v1.")
            })?;
            Ok((
                wait,
                Reminder {
                    after_seconds: notice.after_seconds,
                    call,
                    input: notice.input.into(),
                },
            ))
        })
        .collect()
}

/// Give each correction window its message.
pub(in crate::authoring) fn resolve_notices(
    windows: &mut BTreeMap<String, CorrectionWindow>,
    pending: BTreeMap<String, AuthoredNotice>,
    operations: &BTreeMap<String, ResolvedOperation>,
) -> Result<()> {
    for (read, notice) in pending {
        let window = windows
            .get_mut(&read)
            .expect("a notice is collected with its window");
        let call = messaging_call(notice.operation, operations).ok_or_else(|| {
            CoordinatorError::new(
                "definition.correction-notice",
                "The notice of a correction needs a Messaging operation.",
            )
            .at(
                "workflow.yaml",
                format!("/workflow/bindings/{}/notice/operation", window.step),
            )
            .suggest("Select an alias for messaging.submit-message/v1.")
        })?;
        window.notice = Some(CorrectionNotice {
            call,
            input: notice.input.into(),
            without_reason: notice.without_reason,
            reason_required: notice.reason_required,
        });
    }
    Ok(())
}

/// The service's call of a Messaging alias. `None` for any other operation.
fn messaging_call(
    alias: LocalId,
    operations: &BTreeMap<String, ResolvedOperation>,
) -> Option<Call> {
    let resolved = operations
        .get(alias.as_str())
        .filter(|op| op.uses == Operation::SubmitMessage)?;
    Some(Call {
        alias: alias.into_string(),
        operation: resolved.uses,
        connection: resolved.connection.clone(),
        call_as: CallAs::Service,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cutoffs_compare_elapsed_seconds_across_different_timer_units() {
        let timeout = seconds("P7D").unwrap();
        for (duration, valid) in [
            ("PT0S", false),
            ("PT167H", true),
            ("PT10080M", false),
            ("PT604801S", false),
        ] {
            assert_eq!(
                offset(duration, StopTimer::Length(timeout)).is_some(),
                valid,
                "{duration}"
            );
        }
    }
}

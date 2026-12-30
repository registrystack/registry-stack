// SPDX-License-Identifier: Apache-2.0
//! The closed contract of the `hooks` an author writes in casework.yaml.
use registry_casework_core::{task_hook_fields, CaseworkProject};
use registry_platform_hooks::{HookHandlerSource, HookPhase};

const EXAMPLE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/casework/examples/multi-stage-routing-clocks/casework.yaml"
));

const HOOK: &str = "  officer-notice:
    phase: after
    trigger: task.opened
    projection: [taskId, queue]
    handler:
      type: url
      destinationId: officer-messages
";

fn with_hooks(hooks: &str) -> String {
    format!("{}\nhooks:\n{hooks}", EXAMPLE.trim_end())
}

fn refusals(text: &str) -> Vec<String> {
    match CaseworkProject::read("casework.yaml", text.as_bytes()) {
        Ok(_) => Vec::new(),
        Err(report) => report
            .diagnostics()
            .iter()
            .map(|finding| format!("{} {}", finding.path, finding.code))
            .collect(),
    }
}

#[test]
fn a_hook_becomes_the_shared_after_commit_declaration() {
    let project = CaseworkProject::read("casework.yaml", with_hooks(HOOK).as_bytes())
        .unwrap()
        .value;
    let declarations = project.hook_declarations();
    assert_eq!(declarations.len(), 1);
    let hook = &declarations[0];
    assert_eq!(hook.id, "officer-notice");
    assert_eq!(hook.phase, HookPhase::After);
    assert_eq!(hook.trigger, "task.opened");
    assert!(hook.when.is_none() && hook.principal.is_none());
    assert!(matches!(
        &hook.handler,
        HookHandlerSource::Url { destination_id } if destination_id == "officer-messages"
    ));
}

/// A project without hooks is written, and so digested, as before.
#[test]
fn a_project_without_hooks_does_not_mention_them() {
    let project = CaseworkProject::read("casework.yaml", EXAMPLE.as_bytes())
        .unwrap()
        .value;
    assert!(project.hooks.is_empty());
    assert!(serde_json::to_value(&project)
        .unwrap()
        .get("hooks")
        .is_none());
}

#[test]
fn a_hook_outside_the_closed_contract_is_refused_where_it_is_written() {
    for (from, to, expected) in [
        (
            "phase: after",
            "phase: before",
            "/hooks/officer-notice/phase ",
        ),
        (
            "trigger: task.opened",
            "trigger: task.overdue",
            "/hooks/officer-notice/trigger ",
        ),
        (
            "type: url\n      destinationId: officer-messages",
            "type: rhai\n      script: notice.rhai",
            "/hooks/officer-notice/handler/type ",
        ),
        (
            "destinationId: officer-messages",
            "destinationId: https://receiver.example.test",
            "/hooks/officer-notice/handler/destinationId ",
        ),
        (
            "    phase: after\n",
            "    phase: after\n    when: {queue: triage}\n",
            "/hooks/officer-notice/when config.unknown-key",
        ),
        (
            "    phase: after\n",
            "    phase: after\n    principal: casework\n",
            "/hooks/officer-notice/principal config.unknown-key",
        ),
        (
            "[taskId, queue]",
            "[taskId, reason]",
            "/hooks/officer-notice/projection/1 casework.project.unsupported-hook-projection",
        ),
        // Only the assignment event may name the person.
        (
            "[taskId, queue]",
            "[assignee]",
            "/hooks/officer-notice/projection/0 casework.project.unsupported-hook-projection",
        ),
    ] {
        let found = refusals(&with_hooks(&HOOK.replace(from, to)));
        assert!(
            found.iter().any(|refusal| refusal.starts_with(expected)),
            "{expected}: {found:?}"
        );
    }
}

#[test]
fn no_trigger_offers_case_content_or_the_person_who_acted() {
    for trigger in ["task.opened", "task.assigned", "task.reminder"] {
        let fields = task_hook_fields(trigger).unwrap();
        for private in [
            "summary",
            "snapshot",
            "notes",
            "note",
            "decision",
            "outcome",
            "reason",
            "actor",
            "initiator",
            "subject",
            "requesterReference",
            "title",
        ] {
            assert!(!fields.contains(&private), "{trigger} offers {private}");
        }
        assert_eq!(fields.contains(&"assignee"), trigger == "task.assigned");
    }
    assert!(task_hook_fields("task.decided").is_none());
}

#[test]
fn a_reminder_hook_needs_a_reminder_that_a_policy_uses() {
    let hook = HOOK.replace("task.opened", "task.reminder");
    assert_eq!(refusals(&with_hooks(&hook)), Vec::<String>::new());
    let reminders = "    reminders:
      due-soon:
        before:
          workingDays: 1
";
    assert!(EXAMPLE.contains(reminders));
    assert_eq!(
        refusals(&with_hooks(&hook).replace(reminders, "")),
        ["/hooks/officer-notice/trigger casework.project.hook-without-reminder"]
    );
}

#[test]
fn hook_ids_that_differ_only_by_separator_are_refused() {
    let second = HOOK.replace("officer-notice", "officer_notice");
    assert!(refusals(&with_hooks(&format!("{HOOK}{second}")))
        .iter()
        .any(|refusal| refusal.ends_with("casework.project.hook-id-collision")));
}

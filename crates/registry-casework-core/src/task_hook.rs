// SPDX-License-Identifier: Apache-2.0
//! Task hooks: the shared Registry Stack hook declaration narrowed to the
//! closed Casework contract. A hook tells one receiver that an officer has
//! something to do. It runs after commit, delivers to a URL destination the
//! runtime configuration binds, and carries identifiers and times only.

use registry_platform_hooks::{validate_hooks, HookDeclaration, HookHandlerSource, HookPhase};
use registry_platform_yaml::Identified;
use serde::{Deserialize, Serialize};

use crate::finding::{Findings, IDENTIFIER_ACTION, IDENTIFIER_MESSAGE};
use crate::CaseworkProject;

pub const TASK_OPENED_TRIGGER: &str = "task.opened";
pub const TASK_ASSIGNED_TRIGGER: &str = "task.assigned";
pub const TASK_REMINDER_TRIGGER: &str = "task.reminder";

/// The most task hooks one project declares.
pub const MAXIMUM_TASK_HOOKS: usize = 64;

/// The closed fields each trigger can publish. Case content, notes,
/// decisions, reasons and the person who acted have no name here.
pub const TASK_OPENED_FIELDS: &[&str] = &["taskId", "queue", "reviewPolicy", "stage", "dueAt"];
pub const TASK_ASSIGNED_FIELDS: &[&str] = &[
    "taskId",
    "queue",
    "reviewPolicy",
    "stage",
    "dueAt",
    "assignee",
];
pub const TASK_REMINDER_FIELDS: &[&str] = &[
    "taskId",
    "queue",
    "reviewPolicy",
    "stage",
    "dueAt",
    "clock",
    "reminder",
    "reminderAt",
];

/// The closed projection `trigger` publishes, or `None` for a trigger
/// Casework does not raise.
#[must_use]
pub fn task_hook_fields(trigger: &str) -> Option<&'static [&'static str]> {
    match trigger {
        TASK_OPENED_TRIGGER => Some(TASK_OPENED_FIELDS),
        TASK_ASSIGNED_TRIGGER => Some(TASK_ASSIGNED_FIELDS),
        TASK_REMINDER_TRIGGER => Some(TASK_REMINDER_FIELDS),
        _ => None,
    }
}

/// When a task hook runs. Casework runs every hook after the change commits,
/// never inside an officer's decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum TaskHookPhase {
    After,
}

/// The task event a hook follows.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TaskHookTrigger {
    /// A task became free to take in a queue: it is new, it moved there, or
    /// its holder gave it back.
    #[serde(rename = "task.opened")]
    TaskOpened,
    /// Someone else, or absence cover, gave the task to an officer. An
    /// officer who takes a task raises nothing.
    #[serde(rename = "task.assigned")]
    TaskAssigned,
    /// A reminder declared on a stage clock is due.
    #[serde(rename = "task.reminder")]
    TaskReminder,
}

impl TaskHookTrigger {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TaskOpened => TASK_OPENED_TRIGGER,
            Self::TaskAssigned => TASK_ASSIGNED_TRIGGER,
            Self::TaskReminder => TASK_REMINDER_TRIGGER,
        }
    }

    const fn fields(self) -> &'static [&'static str] {
        match self {
            Self::TaskOpened => TASK_OPENED_FIELDS,
            Self::TaskAssigned => TASK_ASSIGNED_FIELDS,
            Self::TaskReminder => TASK_REMINDER_FIELDS,
        }
    }
}

/// Where a task hook delivers, chosen by its `type` member. Casework delivers
/// to a URL destination the runtime configuration binds, and to nothing else.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum TaskHookHandler {
    Url {
        #[serde(deserialize_with = "crate::typed::local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
        destination_id: String,
    },
}
registry_platform_yaml::tagged_union!(TaskHookHandler);

/// The serialized form of [`TaskHookHandler`].
#[derive(Serialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum TaskHookHandlerWire<'a> {
    Url { destination_id: &'a str },
}

impl Serialize for TaskHookHandler {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Url { destination_id } => TaskHookHandlerWire::Url { destination_id },
        }
        .serialize(serializer)
    }
}

/// One task hook. It takes no condition and no proposal principal.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskHookPolicy {
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    pub phase: TaskHookPhase,
    pub trigger: TaskHookTrigger,
    /// The fields of the trigger's closed list the receiver gets. Every
    /// trigger offers `taskId`, `queue`, `reviewPolicy`, `stage` and `dueAt`.
    /// `task.assigned` also offers `assignee`, which identifies a person.
    /// `task.reminder` also offers `clock`, `reminder` and `reminderAt`. A
    /// hook that needs none lists none.
    #[serde(deserialize_with = "crate::typed::unique_list")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::UniqueList<String>")
    )]
    pub projection: Vec<String>,
    pub handler: TaskHookHandler,
}

impl Identified for TaskHookPolicy {
    fn id(&self) -> &str {
        &self.id
    }
}

impl TaskHookPolicy {
    /// The runtime destination this hook delivers to.
    #[must_use]
    pub fn destination_id(&self) -> &str {
        let TaskHookHandler::Url { destination_id } = &self.handler;
        destination_id
    }

    /// The shared declaration the hook runtime reads.
    #[must_use]
    pub fn declaration(&self) -> HookDeclaration {
        HookDeclaration {
            id: self.id.clone(),
            phase: match self.phase {
                TaskHookPhase::After => HookPhase::After,
            },
            trigger: self.trigger.as_str().to_owned(),
            when: None,
            principal: None,
            projection: self.projection.iter().cloned().collect(),
            handler: HookHandlerSource::Url {
                destination_id: self.destination_id().to_owned(),
            },
        }
    }
}

impl CaseworkProject {
    /// The shared declarations of this project's task hooks, sorted by id.
    #[must_use]
    pub fn hook_declarations(&self) -> Vec<HookDeclaration> {
        self.hooks.iter().map(TaskHookPolicy::declaration).collect()
    }

    pub(crate) fn task_hook_findings(&self, findings: &mut Findings) {
        if self.hooks.len() > MAXIMUM_TASK_HOOKS {
            findings.push(
                "casework.project.too-many-hooks",
                "/hooks",
                format!("at most {MAXIMUM_TASK_HOOKS} hooks may be declared"),
                "Remove hooks until no more than the bound remain.",
            );
        }
        for hook in &self.hooks {
            let at = format!(
                "/hooks/{}",
                registry_platform_yaml::escape_pointer_segment(&hook.id)
            );
            if !crate::typed::valid_local_identifier(&hook.id) {
                findings.push(
                    "casework.project.invalid-hook-id",
                    at.clone(),
                    IDENTIFIER_MESSAGE,
                    IDENTIFIER_ACTION,
                );
            }
            if !crate::valid_hook_destination_id(hook.destination_id()) {
                findings.push(
                    "casework.project.invalid-hook-destination",
                    format!("{at}/handler/destinationId"),
                    "expected a local identifier of 1 to 64 lowercase letters, digits, `-`, or `_` starting with a lowercase letter and ending with a letter or digit",
                    "Name a lowercase destination identifier ending with a letter or digit that runtime.yaml binds under destinations.hooks.",
                );
            }
            let fields = hook.trigger.fields();
            for (index, field) in hook.projection.iter().enumerate() {
                if !fields.contains(&field.as_str()) {
                    findings.push(
                        "casework.project.unsupported-hook-projection",
                        format!("{at}/projection/{index}"),
                        format!(
                            "the {} trigger does not offer this field",
                            hook.trigger.as_str()
                        ),
                        format!("List only these fields: {}.", fields.join(", ")),
                    );
                }
            }
            if hook.trigger == TaskHookTrigger::TaskReminder && !self.declares_a_reminder() {
                findings.push(
                    "casework.project.hook-without-reminder",
                    format!("{at}/trigger"),
                    "no clock declares a reminder, so this hook would never run",
                    "Declare a reminder on a stage clock a review policy uses, or remove the hook.",
                );
            }
        }
        // The rules above name each member; the shared validator stays the
        // backstop for the declaration shape every product shares.
        if validate_hooks(&self.hook_declarations()).is_err() {
            findings.push(
                "casework.project.invalid-hook",
                "/hooks",
                "a hook does not fit the shared hook declaration",
                "Write each hook with phase, trigger, projection, and a url handler.",
            );
        }
    }

    /// Whether a review policy uses a clock that declares a reminder.
    fn declares_a_reminder(&self) -> bool {
        self.clocks.iter().any(|clock| {
            matches!(clock, crate::ClockPolicy::Stage { reminders, .. } if !reminders.is_empty())
                && self
                    .review_policies
                    .iter()
                    .any(|policy| policy.clocks.iter().any(|id| id == clock.id()))
        })
    }
}

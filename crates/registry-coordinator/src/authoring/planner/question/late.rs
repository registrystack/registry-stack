// SPDX-License-Identifier: Apache-2.0
//! What happens when an owner's question gets no answer in the time that the
//! owner set. Only the owner can choose, so nothing is chosen for them.
use crate::authoring::planner::lines::{self, WorkLeft};
use registry_platform_yaml::LocalId;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, Value};

/// The owner's choice for a step that is late.
#[derive(Clone, Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub(in crate::authoring::planner) enum WhenLate {
    /// The step stays open until the limit of the whole case. A late answer
    /// counts if it arrives before that limit. The system looks for an answer
    /// from time to time. An answer in the last minutes can be missed.
    KeepWaiting {
        /// The office that gets its prepared notice after the owner's days.
        #[serde(default)]
        tell: Option<LocalId>,
    },
    /// The case closes when the time is over, and no notice is sent.
    CloseCase {},
}
registry_platform_yaml::tagged_union!(WhenLate);

impl Serialize for WhenLate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.saved().serialize(serializer)
    }
}

impl WhenLate {
    /// Both choices with the words that stand for them in a text.
    pub(in crate::authoring::planner) const WORDS: [(&'static str, &'static str); 2] = [
        ("keep-waiting", "keep the case open"),
        ("close-case", "close the case"),
    ];

    /// The choice as a project saves it.
    fn saved(&self) -> Value {
        let [(keeps_waiting, _), (closes_case, _)] = Self::WORDS;
        match self {
            Self::KeepWaiting { tell: Some(office) } => json!({"type":keeps_waiting,"tell":office}),
            Self::KeepWaiting { tell: None } => json!({"type":keeps_waiting}),
            Self::CloseCase {} => json!({"type":closes_case}),
        }
    }

    /// Whether the step stays open until the limit of the case.
    pub(in crate::authoring::planner) fn keeps_waiting(&self) -> bool {
        matches!(self, Self::KeepWaiting { .. })
    }

    /// The office that gets the notice.
    pub(in crate::authoring::planner) fn tell(&self) -> Option<&LocalId> {
        match self {
            Self::KeepWaiting { tell } => tell.as_ref(),
            Self::CloseCase {} => None,
        }
    }

    /// The choice with what it does. `left` is the work after a closed case.
    pub(in crate::authoring::planner) fn describe(&self, left: WorkLeft) -> Value {
        let mut entry = self.saved();
        entry["text"] = json!(match self {
            Self::KeepWaiting { tell: Some(_) } =>
                format!("{} {}", lines::KEEPS_WAITING, lines::NOTICE),
            Self::KeepWaiting { tell: None } =>
                format!("{} {}", lines::KEEPS_WAITING, lines::NOBODY_TOLD),
            Self::CloseCase {} => lines::case_closes(left),
        });
        entry
    }
}

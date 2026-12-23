// SPDX-License-Identifier: Apache-2.0
//! What an office may be asked and shown. The person who runs the installation
//! writes it. An owner chooses from it and cannot add to it, and no name here
//! gives any access to a register or to Casework.
use super::{refusal, LocalId, Office, Result};
use crate::authoring::{planner::valid_line, FieldName};
use registry_platform_yaml::{
    local_id_collision_diagnostics, AuthoredId, DisplayText, Document, UniqueList,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Name of the fixed display value that holds the owner's instructions.
pub(in crate::authoring) const INSTRUCTIONS: &str = "instructions";
/// Characters that this display value holds.
pub(in crate::authoring) const MAXIMUM_INSTRUCTIONS: usize = 2000;
const MAX_FACTS: usize = 63;

/// One fact that an office may see with a question.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct OfficeFact {
    /// Name of the fact in the policy's display schema. The name instructions
    /// is reserved.
    pub id: LocalId,
    /// The words that the owner and the staff read.
    pub label: DisplayText,
    /// Required text field of a type that an installed service supplies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<FactSource>,
    /// What another office recorded earlier in the same case, in place of from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_of: Option<ResultOf>,
}

/// Where a service keeps a fact.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct FactSource {
    /// Local alias of the service in releases.
    pub pack: LocalId,
    /// Type in that service.
    #[serde(rename = "type")]
    pub kind: LocalId,
    /// Required text field of the type.
    pub field: FieldName,
}

/// Part of an earlier answer that this office may see.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct ResultOf {
    /// The office that gave the answer.
    pub office: LocalId,
    /// The part of its answer. The private reason never leaves its office.
    pub part: Part,
}

/// What an office passes on. There is no part for a private reason.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) enum Part {
    /// The chosen answer, in the owner's words.
    Answer,
    /// The public reason, as the office wrote it.
    Reason,
}

/// The general policy under which an office answers an owner's questions.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) struct Questions {
    /// Policy ID in Casework, with purpose answer.
    pub policy: LocalId,
    /// Every outcome of that policy.
    pub outcomes: UniqueList<QuestionOutcome>,
}

/// An outcome of the general answer policy.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(in crate::authoring) enum QuestionOutcome {
    /// The office gave one of the owner's answers.
    Done,
    /// The office could not answer and said why.
    CouldNotDo,
}

impl QuestionOutcome {
    pub(in crate::authoring) const fn id(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::CouldNotDo => "could-not-do",
        }
    }
}

impl Office {
    pub(in crate::authoring) fn fact(&self, id: &str) -> Option<&OfficeFact> {
        self.facts.iter().find(|fact| fact.id.as_str() == id)
    }
}

/// Check everything about the offices that needs no installed service.
pub(super) fn check(document: &Document, offices: &BTreeMap<LocalId, Office>) -> Result<()> {
    // One policy in one connection has one queue. Two offices with the same
    // pair would send the same request whichever of them the owner chose.
    let mut asked = BTreeMap::new();
    for (id, office) in offices {
        let base = format!("/workLists/{id}");
        let refused = |path: String, reason: &str, action: &str| {
            refusal(
                document,
                &path,
                "coordinator.dependencies.office",
                reason,
                action,
            )
        };
        if let Some(questions) = &office.questions {
            let Some(connection) = &office.connection else {
                return Err(refused(
                    format!("{base}/questions"),
                    "The office answers questions but has no connection.",
                    "Set connection to the logical name of the Casework connection.",
                ));
            };
            if questions.outcomes.len() != 2 {
                return Err(refused(
                    format!("{base}/questions/outcomes"),
                    "The outcomes do not match the general answer policy.",
                    "List done and could-not-do. The policy must declare exactly these two.",
                ));
            }
            if let Some(other) = asked.insert((connection, &questions.policy), id) {
                return Err(refused(
                    format!("{base}/questions/policy"),
                    &format!("Offices {other} and {id} answer under the same policy, so choosing between them has no effect."),
                    "Give each office a policy of its own in Casework.",
                ));
            }
        }
        check_facts(document, &base, &office.facts, offices)?;
    }
    Ok(())
}

fn check_facts(
    document: &Document,
    base: &str,
    facts: &[OfficeFact],
    offices: &BTreeMap<LocalId, Office>,
) -> Result<()> {
    let refused = |path: String, reason: &str, action: &str| {
        refusal(
            document,
            &path,
            "coordinator.dependencies.office-fact",
            reason,
            action,
        )
    };
    if facts.len() > MAX_FACTS {
        return Err(refused(
            format!("{base}/facts"),
            "Too many facts for one office.",
            "List at most 63 facts.",
        ));
    }
    let ids = facts
        .iter()
        .enumerate()
        .map(|(index, fact)| (fact.id.to_string(), format!("{base}/facts/{index}/id")))
        .collect::<Vec<_>>();
    let entries = ids
        .iter()
        .map(|(id, path)| AuthoredId::at_value(id, path))
        .collect::<Vec<_>>();
    let found = local_id_collision_diagnostics(
        document,
        "coordinator.dependencies.fact-id-collision",
        &entries,
    );
    if !found.is_empty() {
        return Err(crate::CoordinatorError::from_diagnostics(&found));
    }
    for (index, fact) in facts.iter().enumerate() {
        let place = format!("{base}/facts/{index}");
        if fact.id.as_str() == INSTRUCTIONS {
            return Err(refused(
                format!("{place}/id"),
                "The name instructions is reserved for the instructions of the owner.",
                "Choose another id for this fact.",
            ));
        }
        if !valid_line(&fact.label) {
            return Err(refused(
                format!("{place}/label"),
                "The label of a fact is missing or too long.",
                "Give each fact a nonblank single-line label of at most 512 bytes.",
            ));
        }
        match (&fact.from, &fact.result_of) {
            (Some(_), None) => {}
            (None, Some(result)) => {
                if offices
                    .get(&result.office)
                    .is_none_or(|office| office.questions.is_none())
                {
                    return Err(refused(
                        format!("{place}/resultOf/office"),
                        "This office answers no questions, so it has nothing to pass on.",
                        "Name an office in workLists that has questions.",
                    ));
                }
            }
            _ => {
                return Err(refused(
                    place,
                    "A fact needs exactly one source.",
                    "Set from for a fact of a service, or resultOf for the answer of another office.",
                ));
            }
        }
    }
    Ok(())
}

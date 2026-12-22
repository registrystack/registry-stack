// SPDX-License-Identifier: Apache-2.0
//! Local Coordinator authoring edges from the current compiled project contract.

use super::spec::{DocumentRules, FileRule, NameRule as N};

const DECLARATIONS: &[N] = &[
    N::global("project/id", "Coordinator workflow"),
    N::global("types/$key", "Coordinator type"),
    N::global("transforms/$key", "Coordinator Transform"),
    N::global("contracts/$key", "Coordinator contract import"),
    N::global("operations/$key", "Coordinator Operation"),
    N::global("workflow/steps/$key", "Coordinator Step"),
    N::global("workflow/bindings/$key", "Coordinator Step"),
    N::global("workflow/activities/$key", "Coordinator activity"),
    N::global("workflow/workLists/$key", "Coordinator work list"),
    N::global("workflow/outcomes/$key", "Coordinator outcome"),
    N::global("workflow/eventTriggers/$key", "Coordinator event trigger"),
];

const REFERENCES: &[N] = &[
    N::global("workflow/start", "Coordinator Step"),
    N::global("workflow/steps/*/next", "Coordinator Step"),
    N::global("workflow/steps/*/onDeclaredRefusal", "Coordinator Step"),
    N::global("workflow/steps/*/onTimeout", "Coordinator Step"),
    N::global("workflow/steps/*/onCancel", "Coordinator Step"),
    N::global("workflow/steps/*/resultOf", "Coordinator Step"),
    N::global("workflow/steps/*/cases/*", "Coordinator Step"),
    N::global("workflow/steps/*/completion/step", "Coordinator Step"),
    N::global("workflow/steps/*/operation", "Coordinator Operation"),
    N::global("workflow/steps/*/outcome", "Coordinator outcome"),
    N::global("workflow/bindings/*/completion/step", "Coordinator Step"),
    N::global("workflow/bindings/*/read", "Coordinator Step"),
    N::global("workflow/bindings/*/request", "Coordinator Step"),
    N::global("workflow/bindings/*/resultOf", "Coordinator Step"),
    N::global("workflow/bindings/*/operation", "Coordinator Operation"),
    N::global("workflow/bindings/*/outcome", "Coordinator outcome"),
    N::global(
        "workflow/bindings/*/followUp/office",
        "Coordinator work list",
    ),
    N::global("workflow/deadlineFollowUp/office", "Coordinator work list"),
    N::global("workflow/activities/*/elements/*", "Coordinator Step"),
    N::global("workflow/activities/*/subject/step", "Coordinator Step"),
    N::global(
        "workflow/activities/*/requires/*/activity",
        "Coordinator activity",
    ),
    N::global("workflow/review/outcomes/$key", "Coordinator outcome"),
    N::global(
        "operations/*/action/contract",
        "Coordinator contract import",
    ),
    N::global(
        "operations/*/completions/*/interpret",
        "Coordinator Transform",
    ),
    N::global("operations/*/interpret", "Coordinator Transform"),
    // Whole-schema reference positions only. Nested JSON Schema is left to its own tools.
    N::global("types/*/typeRef", "Coordinator type"),
    N::global("types/*/operationInput", "Coordinator Operation"),
    N::global("types/*/operationOutput", "Coordinator Operation"),
    N::global("types/*/operationRefusal", "Coordinator Operation"),
    N::global(
        "types/*/completionOutput/operation",
        "Coordinator Operation",
    ),
    N::global("transforms/*/inputs/*/typeRef", "Coordinator type"),
    N::global(
        "transforms/*/inputs/*/operationInput",
        "Coordinator Operation",
    ),
    N::global(
        "transforms/*/inputs/*/operationOutput",
        "Coordinator Operation",
    ),
    N::global(
        "transforms/*/inputs/*/operationRefusal",
        "Coordinator Operation",
    ),
    N::global(
        "transforms/*/inputs/*/completionOutput/operation",
        "Coordinator Operation",
    ),
    N::global("transforms/*/output/typeRef", "Coordinator type"),
    N::global(
        "transforms/*/output/operationInput",
        "Coordinator Operation",
    ),
    N::global(
        "transforms/*/output/operationOutput",
        "Coordinator Operation",
    ),
    N::global(
        "transforms/*/output/operationRefusal",
        "Coordinator Operation",
    ),
    N::global(
        "transforms/*/output/completionOutput/operation",
        "Coordinator Operation",
    ),
    N::global("operations/*/responseSchema/typeRef", "Coordinator type"),
    N::global(
        "operations/*/responseSchema/operationInput",
        "Coordinator Operation",
    ),
    N::global(
        "operations/*/responseSchema/operationOutput",
        "Coordinator Operation",
    ),
    N::global(
        "operations/*/responseSchema/operationRefusal",
        "Coordinator Operation",
    ),
    N::global(
        "operations/*/responseSchema/completionOutput/operation",
        "Coordinator Operation",
    ),
    N::global("workflow/input/typeRef", "Coordinator type"),
    N::global("workflow/input/operationInput", "Coordinator Operation"),
    N::global("workflow/input/operationOutput", "Coordinator Operation"),
    N::global("workflow/input/operationRefusal", "Coordinator Operation"),
    N::global(
        "workflow/input/completionOutput/operation",
        "Coordinator Operation",
    ),
    N::global("workflow/outcomes/*/typeRef", "Coordinator type"),
    N::global(
        "workflow/outcomes/*/operationInput",
        "Coordinator Operation",
    ),
    N::global(
        "workflow/outcomes/*/operationOutput",
        "Coordinator Operation",
    ),
    N::global(
        "workflow/outcomes/*/operationRefusal",
        "Coordinator Operation",
    ),
    N::global(
        "workflow/outcomes/*/completionOutput/operation",
        "Coordinator Operation",
    ),
    N::global("workflow/eventTriggers/*/event/typeRef", "Coordinator type"),
    N::global(
        "workflow/eventTriggers/*/event/operationInput",
        "Coordinator Operation",
    ),
    N::global(
        "workflow/eventTriggers/*/event/operationOutput",
        "Coordinator Operation",
    ),
    N::global(
        "workflow/eventTriggers/*/event/operationRefusal",
        "Coordinator Operation",
    ),
    N::global(
        "workflow/eventTriggers/*/event/completionOutput/operation",
        "Coordinator Operation",
    ),
];

// Inline steps and BPMN bindings use the same typed mappings. Only follow
// References in their declared positions, never keys inside literal payloads.
macro_rules! mapping_references {
    ($($path:literal),+ $(,)?) => {
        &[$(
            N {
                only_when: Some(("type", "transform")),
                ..N::global(concat!($path, "/transform"), "Coordinator Transform")
            },
            N {
                only_when: Some(("type", "step")),
                ..N::global(concat!($path, "/step"), "Coordinator Step")
            },
            N {
                only_when: Some(("type", "step")),
                ..N::global(concat!($path, "/inputs/*/step"), "Coordinator Step")
            },
            N {
                only_when: Some(("type", "step")),
                ..N::global(concat!($path, "/fields/*/step"), "Coordinator Step")
            },
        )+]
    };
}

const FIXTURE_REFERENCES: &[N] = &[
    N::global("replies/$key", "Coordinator Step"),
    N::global("recovery/$key", "Coordinator Step"),
    N::global("waits/$key", "Coordinator Step"),
    N::global("expect/path/*", "Coordinator Step"),
    N::global("expect/reminders/*/step", "Coordinator Step"),
    N::global("expect/followUp", "Coordinator work list"),
    N {
        only_when: Some(("type", "named")),
        ..N::global("expect/outcome/value", "Coordinator outcome")
    },
];

pub(super) const DOCUMENTS: &[DocumentRules] = &[
    DocumentRules {
        pattern: "workflow.yaml",
        declarations: DECLARATIONS,
        references: REFERENCES,
        // Assets remain navigation targets; no Rhai or generated contract bytes are indexed.
        files: &[
            FileRule::root("transforms/*/source", false),
            FileRule::root("contracts/*/source", false),
            FileRule::root("workflow/procedure", false),
        ],
    },
    DocumentRules {
        pattern: "workflow.yaml",
        declarations: &[],
        references: mapping_references!(
            "workflow/steps/*/input",
            "workflow/steps/*/choose",
            "workflow/steps/*/waitUntil",
            "workflow/steps/*/output",
            "workflow/bindings/*/input",
            "workflow/bindings/*/choose",
            "workflow/bindings/*/waitUntil",
            "workflow/bindings/*/output",
            "workflow/eventTriggers/*/input",
        ),
        files: &[],
    },
    DocumentRules {
        pattern: "fixtures/*.yaml",
        declarations: &[],
        references: FIXTURE_REFERENCES,
        files: &[],
    },
    DocumentRules {
        pattern: "fixtures/*.yml",
        declarations: &[],
        references: FIXTURE_REFERENCES,
        files: &[],
    },
];

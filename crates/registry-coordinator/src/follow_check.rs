// SPDX-License-Identifier: Apache-2.0
//! `check` warnings for a wait that follows a BReg Proposal: a wait longer
//! than 90 days holds a run across drain-based upgrades, and a wait with no
//! `onTimeout` fails the run with `wait-timed-out` when no decision comes.

use registry_platform_yaml::{escape_pointer_segment, Diagnostic, Document, Severity};

use crate::definition::{CompletionKind, Step, Workflow};

/// Ninety days: the longest Proposal follow, and the longest case, that
/// `check` accepts without a warning.
pub(crate) const LONG_FOLLOW_SECONDS: u32 = 90 * 86_400;

/// The follow warnings for every wait-for step on a Proposal completion,
/// placed at the authored step in `document`.
pub(crate) fn warnings(workflow: &Workflow, document: &Document) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (name, step) in &workflow.steps {
        let Step::WaitFor {
            wait_for,
            timeout_seconds,
            on_timeout,
            ..
        } = step
        else {
            continue;
        };
        if !workflow
            .completion(wait_for)
            .is_some_and(|completion| matches!(completion.kind, CompletionKind::BregProposal {}))
        {
            continue;
        }
        let base = crate::authoring::step_path(document);
        let bpmn = base == "/workflow/bindings";
        let pointer = format!("{base}/{}", escape_pointer_segment(name));
        if timeout_seconds.is_some_and(|seconds| seconds > LONG_FOLLOW_SECONDS) {
            let timer = if bpmn {
                pointer.clone()
            } else {
                format!("{pointer}/timeoutSeconds")
            };
            found.push(document.diagnostic_at_value(
                Severity::Warning,
                "coordinator.follow.long",
                &timer,
                "This wait follows a request for more than 90 days. Long waits delay drain-based upgrades; shorten the time limit or route the timeout.",
                if bpmn {
                    "In procedure.bpmn, shorten the boundary timer to P90D or less, or route it to a step that handles the request."
                } else {
                    "Set timeoutSeconds to 7776000 or less, or route the timeout to a step that handles the request."
                },
            ));
        }
        if on_timeout.is_none() {
            found.push(document.diagnostic_at_value(
                Severity::Warning,
                "coordinator.follow.timeout-unrouted",
                &pointer,
                if bpmn {
                    "The boundary timer ends the run with wait-timed-out if no decision arrives."
                } else {
                    "This wait has no route for a request that gets no decision in time, so the run fails with wait-timed-out. Add onTimeout."
                },
                if bpmn {
                    "In procedure.bpmn, route the boundary timer to the step that handles an overdue request."
                } else {
                    "Add onTimeout naming the step that handles a request with no decision."
                },
            ));
        }
    }
    found
}

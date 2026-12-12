// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use serde_json::Value;

#[derive(Default)]
pub(super) struct RunStateTrace {
    transitions: Vec<(&'static str, Duration)>,
}

impl RunStateTrace {
    pub(super) fn observe(&mut self, state: &str, elapsed: Duration) {
        let state = run_state_label(state);
        if self
            .transitions
            .last()
            .is_none_or(|(previous, _)| *previous != state)
        {
            self.transitions.push((state, elapsed));
        }
    }

    pub(super) fn diagnostic(&self, status: &Value) -> String {
        let last = self
            .transitions
            .last()
            .map_or("unobserved", |(state, _)| *state);
        let transitions = self
            .transitions
            .iter()
            .map(|(state, elapsed)| format!("{state} at {elapsed:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        // Progress can change between polls without a state transition. Select
        // only progress fields from the latest status, excluding terminal output.
        let progress = [
            "failureCode",
            "failurePath",
            "step",
            "uncertain",
            "nextDueAt",
        ]
        .map(|key| format!("{key}={}", status[key]))
        .join(", ");
        format!("last observed state {last}; observed transitions [{transitions}]; {progress}")
    }
}

fn run_state_label(state: &str) -> &'static str {
    match state {
        "running" => "running",
        "finished" => "finished",
        "failed" => "failed",
        "cancelled" => "cancelled",
        "cancelled-after-effect" => "cancelled-after-effect",
        "expired" => "expired",
        "attention" => "attention",
        "cancel-requested" => "cancel-requested",
        _ => "unknown",
    }
}

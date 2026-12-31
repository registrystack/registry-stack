// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{Diagnostic, Index, Plan, Progress, Stimulus};
use serde_json::Value;

// Drive the same execution as a worker for a serial process with unique step IDs.
pub fn run(
    plan: &Plan,
    process: &str,
    input: &Value,
    replies: &Index<Value>,
) -> Result<Progress, Diagnostic> {
    let mut replies = replies.clone();
    let mut state = plan.begin("fixture", process, input, 0)?;
    let mut event = Stimulus::Wake;
    loop {
        let change = plan.decide(&state, 0, event)?;
        state = change.state;
        event = Stimulus::Wake;
        if change.more {
            continue;
        }
        assert!(state.pending.len() <= 1);
        if let Some((key, intent)) = state.pending.first_key_value() {
            if let Some(output) = replies.remove(&intent.call.step) {
                event = Stimulus::Verified {
                    key: key.clone(),
                    output,
                    receipt: format!("fixture:{key}"),
                };
                continue;
            }
            state.progress.next = Some(intent.call.clone());
        }
        if let Some((key, output)) = replies.pop_first() {
            plan.decide(
                &state,
                0,
                Stimulus::Verified {
                    key,
                    output,
                    receipt: "fixture:unexpected".into(),
                },
            )?;
            panic!("accepted an unrequested reply");
        }
        return Ok(state.progress);
    }
}

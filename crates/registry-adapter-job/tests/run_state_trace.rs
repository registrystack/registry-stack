// SPDX-License-Identifier: Apache-2.0
#[path = "support/run_state_trace.rs"]
mod run_state_trace;

use std::time::Duration;

use run_state_trace::RunStateTrace;
use serde_json::json;

#[test]
fn outcome_wait_diagnostic_records_state_transitions_once() {
    let mut trace = RunStateTrace::default();
    trace.observe("running", Duration::ZERO);
    trace.observe("running", Duration::from_millis(50));
    trace.observe("attention", Duration::from_millis(125));
    trace.observe("private-record-value", Duration::from_millis(200));

    let diagnostic = trace.diagnostic(&json!({}));
    assert!(diagnostic.contains(
        "last observed state unknown; observed transitions [running at 0ns, attention at 125ms, unknown at 200ms]"
    ));
    assert!(!diagnostic.contains("private-record-value"));
}

#[test]
fn outcome_wait_diagnostic_shows_latest_progress_without_output() {
    let mut trace = RunStateTrace::default();
    trace.observe("running", Duration::ZERO);
    trace.observe("running", Duration::from_secs(1));
    let status = json!({
        "step": "review",
        "failureCode": "input-invalid",
        "failurePath": "/request/id",
        "uncertain": true,
        "nextDueAt": "2026-01-01T00:00:00Z",
        "output": {"record": "private-record-value"}
    });
    let diagnostic = trace.diagnostic(&status);
    assert!(diagnostic.contains(r#"step="review""#));
    assert!(diagnostic.contains(r#"failureCode="input-invalid""#));
    assert!(diagnostic.contains(r#"failurePath="/request/id""#));
    assert!(diagnostic.contains("uncertain=true"));
    assert!(diagnostic.contains(r#"nextDueAt="2026-01-01T00:00:00Z""#));
    assert!(!diagnostic.contains("output"));
    assert!(!diagnostic.contains("private-record-value"));
}

// SPDX-License-Identifier: Apache-2.0

use registry_flow::Command;
use serde_json::{json, Value};

fn report() -> Value {
    json!({"action":"close-unverified","commandId":"de1413cb-d47d-4892-8c15-00a71238fb69",
        "expectedRevision":42,"reasonCode":"incident",
        "report":{"occurrence":"opaque-handle","reportedDisposition":"unknown",
          "evidenceDigest": format!("sha256:{}", "a".repeat(64))}})
}

#[test]
fn an_officer_records_a_bounded_report_without_any_authoritative_result() {
    let input = report();
    let command: Command = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(command).unwrap(), input);
    for (field, value) in [
        ("output", json!("issued")),
        ("reportedDisposition", json!("verified")),
        ("evidenceDigest", json!("bad")),
    ] {
        let mut forged = report();
        forged["report"][field] = value;
        assert!(serde_json::from_value::<Command>(forged).is_err());
    }
}

#[test]
fn old_commands_keep_their_exact_idempotency_body() {
    let mut input = report();
    input.as_object_mut().unwrap().remove("report");
    input["action"] = json!("reconcile");
    let command: Command = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(command).unwrap(), input);
}

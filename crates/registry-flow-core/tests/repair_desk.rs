// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, owner_review::proposal, simulation::Simulation};

#[test]
fn repair_desk_asks_again_after_a_refused_write_and_stops_after_three_rounds() {
    let project = load("tests/fixtures/repair-desk").unwrap();
    let report = project.test();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    let coverage = Simulation::capture(&project, &report).coverage.unwrap();
    assert!(coverage.untested.is_empty());
    let owner = proposal(&project, None).unwrap();
    assert_eq!(
        owner.examples["examples/booked.json"].record_update_requested,
        Some(true)
    );
    assert_eq!(
        owner.examples["examples/declined.json"].record_update_requested,
        Some(false)
    );

    let booked = &report.examples["examples/booked.json"];
    assert_eq!(booked.end.as_deref(), Some("booked"));
    let calls = &booked.calls;
    assert_eq!(calls.len(), 5);
    assert_eq!(calls[1].step, "again[1]/review");
    assert!(calls[1].values.get("previousReason").is_none());
    assert_eq!(calls[3].step, "again[2]/review");
    assert_eq!(calls[3].values["previousReason"], "refused");
    assert_ne!(calls[2].values["approval"], calls[4].values["approval"]);

    let exhausted = &report.examples["examples/exhausted.json"];
    assert_eq!(exhausted.end.as_deref(), Some("escalated"));
    assert_eq!(exhausted.calls.len(), 7);
    assert_eq!(exhausted.calls[5].values["previousReason"], "conflict");
}

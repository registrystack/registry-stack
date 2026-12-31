// SPDX-License-Identifier: Apache-2.0
use super::{drawing, load_sources, BODY};
use registry_flow_core::Bounds;

#[test]
fn ten_one_year_rounds_fit_but_an_eleventh_exceeds_the_run_horizon() {
    let year = BODY.replace("PT1S", "P365D");
    let sources =
        |n| drawing(&year.replace("maximumRounds=\"3\"", &format!("maximumRounds=\"{n}\"")));
    let checked = load_sources(sources(10)).unwrap();
    let bounds = checked.plan.composition.unwrap().bounds["desk"];
    assert_eq!(bounds.duration_seconds, Bounds::LIMITS.duration_seconds);
    assert_eq!(bounds.steps, 1 + 10 * 3 + 1);
    assert_eq!(bounds.waits, 1);
    let errors = load_sources(sources(11)).unwrap_err();
    assert_eq!(errors[0].code, "flow.call.limit");
    assert_eq!(errors[0].object_id, "retry");
    assert!(errors[0].message.contains("retry"));
}

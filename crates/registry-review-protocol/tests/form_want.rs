// SPDX-License-Identifier: Apache-2.0
use registry_review_protocol::ReviewAskWant;
use serde_json::json;

#[test]
fn a_form_want_round_trips_the_declared_form_id() {
    let wire = json!({"kind":"form","form":"household-details"});
    let want: ReviewAskWant = serde_json::from_value(wire.clone()).expect("decode a form want");
    assert_eq!(serde_json::to_value(want).unwrap(), wire);
}

#[test]
fn a_form_want_requires_only_its_form_member() {
    for invalid in [
        json!({"kind":"form"}),
        json!({"kind":"form","formId":"household-details"}),
        json!({"kind":"form","form":"household-details","input":{"size":4}}),
        json!({"kind":"answer","form":"household-details"}),
        json!({"kind":"document","form":"household-details"}),
    ] {
        assert!(
            serde_json::from_value::<ReviewAskWant>(invalid.clone()).is_err(),
            "accepted {invalid}"
        );
    }
}

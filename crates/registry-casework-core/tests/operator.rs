// SPDX-License-Identifier: Apache-2.0
use registry_casework_core::{
    CaseworkActsAs, CompletionDeliveryPage, CompletionDeliveryState, CompletionFailureClass,
    OperatorReviewRequestPage, OperatorReviewState,
};
use serde_json::{json, Value};

#[test]
fn operator_contract_is_closed_and_omits_absent_metadata() {
    assert_eq!(json!(CaseworkActsAs::Operator), "operator");
    assert_eq!(OperatorReviewState::Closed.as_str(), "closed");
    assert_eq!(
        CompletionDeliveryState::DeadLettered.as_str(),
        "dead-lettered"
    );
    let id = "35034bca-a835-442b-a552-c15103b1c105";
    let time = "2026-07-01T00:00:00Z";
    let mut page = json!({"items":[{"requestId":id,"createdAt":time,"state":"closed"}]});
    let parsed: OperatorReviewRequestPage = serde_json::from_value(page.clone()).unwrap();
    assert_eq!(json!(parsed), page);
    page["items"][0]["decision"] = Value::String("accepted".into());
    assert!(serde_json::from_value::<OperatorReviewRequestPage>(page).is_err());
    let page = json!({"items":[{"requestId":id,"eventId":id,"completedAt":time,
        "updatedAt":time,"state":"pending","attempts":0}]});
    let parsed: CompletionDeliveryPage = serde_json::from_value(page.clone()).unwrap();
    assert_eq!(json!(parsed), page);
}

#[test]
fn unrecognized_stored_failures_never_reach_the_wire() {
    assert_eq!(
        json!(CompletionFailureClass::from_stored("delivery_failed")),
        "delivery_failed"
    );
    assert_eq!(
        json!(CompletionFailureClass::from_stored("private diagnostic")),
        "other"
    );
}

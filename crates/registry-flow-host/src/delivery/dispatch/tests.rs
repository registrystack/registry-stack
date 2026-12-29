// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_notifications_client::Recipient;

#[test]
fn prevention_binds_the_original_keys_and_cannot_replace_either_acceptance() {
    let trace = Trace {
        step: "send".into(),
        operation: "mail.send".into(),
        key: digest(&"original").unwrap(),
        scope: digest(&"run").unwrap(),
        request: digest(&"prepared").unwrap(),
    };
    let template = Template::new(
        "desk",
        "return",
        "1",
        "en",
        ResultKind::Independent,
        Transport::SmsReports,
        Evidence::Delivered,
    )
    .unwrap();
    let effect = Effect {
        institution: "service",
        run: "filing",
        element: &trace.key,
        operation: &trace.operation,
        destination: "messages",
    };
    let notice = template
        .message(
            effect,
            &trace.request,
            &Recipient::Phone("+12025550129".into()),
            json!({"instructions":"Private synthetic notice."}),
            None,
        )
        .unwrap();
    let Observation::Closed { evidence } = trace.prevented(&notice, None, None).unwrap() else {
        panic!("prevention must close")
    };
    assert_eq!(
        evidence,
        json!({"prevented":true,"key":trace.key,"messageKey":notice.key(),"requestDigest":notice.digest()})
    );
    let receipt = json!({"receipt":"prior"});
    let saved = Acceptance {
        binding: receipt.clone(),
        created_at: "2026-03-15T10:00:00Z".parse().unwrap(),
        available_until: "2026-03-15T12:00:00Z".parse().unwrap(),
        due_at: None,
    };
    assert!(trace.prevented(&notice, Some(&saved), None).is_err());
    assert!(trace.prevented(&notice, None, Some(&receipt)).is_err());
}

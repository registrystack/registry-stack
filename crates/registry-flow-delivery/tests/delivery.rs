// SPDX-License-Identifier: Apache-2.0

use chrono::{DateTime, TimeDelta, Utc};
use registry_flow_delivery::{
    delivery::ResultKind,
    documents::{DocumentTemplate, RecoveryWindow},
    notices::{Evidence, Template, Transport},
    Effect, Failure,
};
use registry_notifications_client::Recipient;
use serde_json::json;

fn scope() -> Effect<'static> {
    Effect {
        institution: "city",
        run: "run-1",
        element: "message",
        operation: "send",
        destination: "messaging.counter",
    }
}

fn completed_at() -> DateTime<Utc> {
    "2026-03-19T13:16:07Z".parse().unwrap()
}

#[test]
fn delivery_evidence_requires_a_transport_with_reports() {
    for transport in [Transport::Smtp, Transport::Sms] {
        assert!(matches!(
            Template::new(
                "counter",
                "refused",
                "1",
                "en",
                ResultKind::Independent,
                transport,
                Evidence::Delivered
            ),
            Err(Failure::Unavailable)
        ));
    }
}

#[test]
fn receipt_recovery_cannot_outlive_the_owner_or_change_the_first_attempt_clock() {
    let at = completed_at();
    assert!(RecoveryWindow::new(at, TimeDelta::hours(2), TimeDelta::hours(1)).is_err());
    assert!(RecoveryWindow::new(at, TimeDelta::zero(), TimeDelta::hours(1)).is_err());
    let window = RecoveryWindow::new(at, TimeDelta::hours(1), TimeDelta::days(1)).unwrap();
    assert!(window.check(at).is_ok());
    assert!(window.check(at - TimeDelta::seconds(1)).is_err());
    assert_eq!(
        window.check(at + TimeDelta::hours(1)),
        Err(Failure::Expired)
    );
}

#[test]
fn independent_render_projects_closed_rows_and_pins_the_issuance_time() {
    let digest = format!("sha256:{}", "1".repeat(64));
    let template = DocumentTemplate::new("letter", 7, &digest, "fr", ["title", "members"]).unwrap();
    let facts = json!({"title":"Un avis","members":[{"name":"Zoé"},{"name":"Alix"}]});
    let effect = Effect {
        operation: "make",
        destination: "pdf",
        ..scope()
    };
    let command = template
        .project(effect, &digest, completed_at(), &facts)
        .unwrap();
    assert_eq!(
        command.request(),
        &json!({"data":facts,"issuedAt":completed_at(),"locale":"fr"})
    );
    let mut extra = facts.clone();
    extra["phone"] = json!("private");
    assert!(template
        .project(effect, &digest, completed_at(), &extra)
        .is_err());
    let changed = template
        .project(
            effect,
            &digest,
            completed_at() + TimeDelta::seconds(1),
            &facts,
        )
        .unwrap();
    assert_eq!(changed.key(), command.key());
    assert_ne!(changed.digest(), command.digest());
}

#[test]
fn a_standalone_email_needs_no_grant_and_a_document_notice_requires_the_exact_grant() {
    let digest = format!("sha256:{}", "2".repeat(64));
    let email = Template::new(
        "correspondence",
        "due",
        "4",
        "fr",
        ResultKind::Independent,
        Transport::Smtp,
        Evidence::Accepted,
    )
    .unwrap();
    let address = Recipient::Email("member@example.org".into());
    let fields = json!({"title":"Un livre","copies":3});
    let notice = email
        .message(scope(), &digest, &address, fields.clone(), None)
        .unwrap();
    assert!(notice.grant_id().is_none());
    assert_eq!(notice.request().locale.as_deref(), Some("fr"));
    assert_eq!(notice.request().data.as_ref(), Some(&fields));
    // Only an address that the author wrote is outside the limit for one address.
    assert!(!notice.request().fixed_recipient);
    let mapped = notice.digest().to_owned();
    let email = email.to_fixed_recipient();
    let notice = email
        .message(scope(), &digest, &address, fields.clone(), None)
        .unwrap();
    assert!(notice.request().fixed_recipient);
    assert_ne!(notice.digest(), mapped);
    let ready = Template::new(
        "correspondence",
        "notice",
        "3",
        "fr",
        ResultKind::Ready,
        Transport::SmsReports,
        Evidence::Delivered,
    )
    .unwrap();
    assert!(ready
        .message(
            scope(),
            &digest,
            &Recipient::Phone("+15555550100".into()),
            fields,
            None
        )
        .is_err());
}

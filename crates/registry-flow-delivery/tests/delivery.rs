// SPDX-License-Identifier: Apache-2.0

use chrono::{DateTime, TimeDelta, Utc};
use registry_flow_delivery::{
    delivery::{Application, BoundReview, Decision, Origin, ResultKind, Reviewed, Target},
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

fn target() -> Target {
    Target::new("reader-1", Recipient::Phone("+15555550100".into())).unwrap()
}

fn origin() -> Origin {
    Origin::new(
        "application:123:revision:1",
        "office:certificates",
        "certificate",
        "review-id",
        &format!("sha256:{}", "1".repeat(64)),
    )
    .unwrap()
}

fn original() -> Application {
    Application::new(scope(), origin(), target(), [("name", json!("Ada"))]).unwrap()
}

fn completed_at() -> DateTime<Utc> {
    "2026-03-19T13:16:07Z".parse().unwrap()
}

#[test]
fn the_accepted_review_and_the_observed_decision_must_bind_the_same_projection_and_recipient() {
    let identity = original().binding().unwrap();
    let app = original();
    let approved = app
        .resolve(&identity, &origin(), completed_at(), Decision::Approved)
        .unwrap();
    assert!(matches!(approved, Reviewed::Approved(_)));
    let changed = [
        Application::new(
            scope(),
            origin(),
            Target::new("reader-2", Recipient::Phone("+15555550100".into())).unwrap(),
            [("name", json!("Ada"))],
        )
        .unwrap(),
        Application::new(
            scope(),
            origin(),
            Target::new("reader-1", Recipient::Phone("+15555550102".into())).unwrap(),
            [("name", json!("Ada"))],
        )
        .unwrap(),
        Application::new(scope(), origin(), target(), [("name", json!("Bob"))]).unwrap(),
        Application::new(
            Effect {
                run: "run-2",
                ..scope()
            },
            origin(),
            target(),
            [("name", json!("Ada"))],
        )
        .unwrap(),
    ];
    for app in changed {
        assert!(matches!(
            app.resolve(&identity, &origin(), completed_at(), Decision::Approved),
            Err(Failure::Binding)
        ));
    }
    let different_subject = Origin::new(
        "application:123:revision:2",
        "office:certificates",
        "certificate",
        "review-id",
        &format!("sha256:{}", "1".repeat(64)),
    )
    .unwrap();
    assert!(matches!(
        original().resolve(
            &identity,
            &different_subject,
            completed_at(),
            Decision::Approved
        ),
        Err(Failure::Binding)
    ));
    assert!(matches!(
        original().resolve(
            &identity,
            &origin(),
            completed_at(),
            Decision::Refused("".into())
        ),
        Err(Failure::Binding)
    ));
}

#[test]
fn content_is_bound_to_the_authorized_directory_and_contact_requires_a_selection() {
    let target = |selected, other: &str| {
        Target::directory(
            [
                ("counter".to_string(), target()),
                (
                    "relief".to_string(),
                    Target::new(other, Recipient::Phone("+15555550100".into())).unwrap(),
                ),
            ]
            .into_iter()
            .collect(),
            selected,
        )
    };
    let original = |t| Application::new(scope(), origin(), t, [("name", json!("Ada"))]).unwrap();
    let application = original(target(None, "reader-2").unwrap());
    let binding = application.binding().unwrap();
    let second = original(target(Some("relief"), "reader-2").unwrap());
    assert_eq!(binding.as_str(), second.binding().unwrap().as_str());
    assert!(target(Some("unknown"), "reader-2").is_err());
    assert!(target(Some("counter"), "reader-1").is_err());
    assert_ne!(
        binding.as_str(),
        original(target(None, "reader-3").unwrap())
            .binding()
            .unwrap()
            .as_str()
    );
    let Reviewed::Refused(refused) = application
        .resolve(
            &binding,
            &origin(),
            completed_at(),
            Decision::Refused("Missing details".into()),
        )
        .unwrap()
    else {
        panic!()
    };
    let template = Template::new(
        "counter",
        "refused",
        "1",
        "en",
        ResultKind::Refusal,
        Transport::SmsReports,
        Evidence::Delivered,
    )
    .unwrap();
    assert!(template.refusal(scope(), &refused).is_err());
    let Reviewed::Refused(selected) = second
        .resolve(
            &binding,
            &origin(),
            completed_at(),
            Decision::Refused("Missing details".into()),
        )
        .unwrap()
    else {
        panic!()
    };
    assert!(template.refusal(scope(), &selected).is_ok());
}

#[test]
fn renders_only_reviewed_fields_with_the_recorded_issue_time() {
    let identity = original().binding().unwrap();
    let Reviewed::Approved(approval) = original()
        .resolve(&identity, &origin(), completed_at(), Decision::Approved)
        .unwrap()
    else {
        panic!()
    };
    let make = Effect {
        element: "make",
        operation: "render",
        destination: "render.certificates",
        ..scope()
    };
    let package = format!("sha256:{}", "a".repeat(64));
    let template = DocumentTemplate::new("certificate", 2, &package, "en", ["name"]).unwrap();
    let prepared = template.prepare(make, &approval).unwrap();
    assert_eq!(
        prepared.request(),
        &json!({"locale":"en","issuedAt":"2026-03-19T13:16:07Z","data":{"name":"Ada"}})
    );
    assert_ne!(prepared.key(), scope().key("message").unwrap());
    assert!(
        DocumentTemplate::new("certificate", 2, &package, "en", ["name", "unknown"])
            .unwrap()
            .prepare(make, &approval)
            .is_err()
    );
    assert!(template
        .prepare(
            Effect {
                run: "another",
                ..make
            },
            &approval
        )
        .is_err());
}

#[test]
fn refusal_only_releases_the_public_reason_and_cannot_use_an_approval_template() {
    let binding: BoundReview = original().binding().unwrap();
    let Reviewed::Refused(refused) = original()
        .resolve(
            &binding,
            &origin(),
            completed_at(),
            Decision::Refused("Incomplete".into()),
        )
        .unwrap()
    else {
        panic!()
    };
    let refusal = Template::new(
        "counter",
        "refused",
        "1",
        "en",
        ResultKind::Refusal,
        Transport::SmsReports,
        Evidence::Delivered,
    )
    .unwrap();
    let pending = refusal.refusal(scope(), &refused).unwrap();
    let body = serde_json::to_value(pending.request()).unwrap();
    assert_eq!(body["data"], json!({"publicReason":"Incomplete"}));
    assert_eq!(body["to"], json!({"phone":"+15555550100"}));
    assert_eq!(body["template"], json!({"id":"refused","version":"1"}));
    assert!(body.get("content").is_none());
    assert!(body.get("attachments").is_none());
    let ready = Template::new(
        "counter",
        "ready",
        "2",
        "en",
        ResultKind::Ready,
        Transport::SmsReports,
        Evidence::Delivered,
    )
    .unwrap();
    assert!(ready.refusal(scope(), &refused).is_err());
    assert!(Template::new(
        "counter",
        "refused",
        "1",
        "en",
        ResultKind::Refusal,
        Transport::Smtp,
        Evidence::Delivered
    )
    .is_err());
    assert!(Template::new(
        "counter",
        "refused",
        "1",
        "en",
        ResultKind::Refusal,
        Transport::Sms,
        Evidence::Delivered
    )
    .is_err());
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

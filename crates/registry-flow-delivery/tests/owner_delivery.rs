// SPDX-License-Identifier: Apache-2.0

//! Real owner applications with synthetic, already verified review inputs.
//! The caller deliberately discards first responses and reconstructs the
//! original invocations to test each owner's recovery contract.
mod support;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use registry_documents_client::{Digest, DocumentsClientError, PageRequest, ProblemCode};
use registry_flow_delivery::{
    delivery::{Application, Decision, Origin, ResultKind, Reviewed, Target},
    documents::{DocumentTemplate, RecoveryWindow, Status},
    notices::{Evidence, Progress, Template, Transport},
    Effect, Failure, Mode,
};
use registry_messaging_client::{MessageStatus, Recipient};
use serde_json::json;
use support::{Deployment, Gateway, Issuer};
use tokio::time::sleep;

fn effect(
    run: &'static str,
    operation: &'static str,
    destination: &'static str,
) -> Effect<'static> {
    Effect {
        institution: "city",
        run,
        element: operation,
        operation,
        destination,
    }
}

fn review(run: &'static str, recipient: &str, decision: Decision) -> Reviewed {
    let origin = || {
        Origin::new(
            &format!("application:{run}:v1"),
            "casework.municipal",
            "certificate",
            &format!("review-{run}"),
            &registry_platform_config::sha256_uri(run.as_bytes()),
        )
        .unwrap()
    };
    let target = Target::new(recipient, Recipient::Phone("+15555550100".into())).unwrap();
    let app = Application::new(
        effect(run, "review", "casework.municipal"),
        origin(),
        target,
        [("name", json!("Ada Example"))],
    )
    .unwrap();
    let binding = app.binding().unwrap();
    let completed: DateTime<Utc> = "2026-03-19T13:16:07Z".parse().unwrap();
    app.resolve(&binding, &origin(), completed, decision)
        .unwrap()
}

fn template(kind: ResultKind) -> Template {
    let (id, version) = match kind {
        ResultKind::Ready => ("ready", "2"),
        ResultKind::Refusal => ("refused", "1"),
    };
    Template::new(
        "counter",
        id,
        version,
        "en",
        kind,
        Transport::SmsReports,
        Evidence::Delivered,
    )
    .unwrap()
}

#[tokio::test]
async fn approval_and_refusal_use_the_bound_owner_receipts() {
    let issuer = Issuer::new();
    let gateway = Gateway::start().await;
    let docs = Deployment::start("documents", &issuer, None).await;
    let messaging = Deployment::start("messaging", &issuer, Some(&gateway)).await;
    let render = Deployment::start("render", &issuer, None).await;
    let store = docs.store();
    let sender = messaging.sender();
    let initial_audit = render.audit();

    verify_refusal(&issuer, &docs, &messaging, &gateway).await;
    assert_eq!(render.audit(), initial_audit);

    let Reviewed::Approved(approval) = review("b", "reader-b", Decision::Approved) else {
        panic!()
    };
    let document =
        DocumentTemplate::new("certificate", 2, render.package_digest(), "en", ["name"]).unwrap();
    let command = document
        .prepare(effect("b", "render", "render.certificates"), &approval)
        .unwrap();
    let renderer = render.render_client();
    let pdf = command.render(&renderer, &issuer.render()).await.unwrap();
    assert!(pdf.bytes().starts_with(b"%PDF-"));
    let content = pdf.reference().clone();
    assert!(command
        .restore(content.clone(), b"%PDF-not-the-same".to_vec())
        .is_err());
    let restored = command
        .restore(content.clone(), pdf.bytes().to_vec())
        .unwrap();
    drop(pdf);
    let Reviewed::Approved(other) = review("c", "reader-a", Decision::Approved) else {
        panic!()
    };
    assert!(store
        .prepare_reservation(
            effect("c", "reserve_and_upload", "documents.municipal"),
            &other,
            &content
        )
        .is_err());
    let reserve = store
        .prepare_reservation(
            effect("b", "reserve_and_upload", "documents.municipal"),
            &approval,
            &content,
        )
        .unwrap();
    assert_ne!(reserve.key(), reserve.upload_key());
    let window = RecoveryWindow::new(
        Utc::now() - TimeDelta::seconds(1),
        TimeDelta::hours(1),
        TimeDelta::days(1),
    )
    .unwrap();
    let first = store
        .reserve(&reserve, &issuer.store(), window)
        .await
        .unwrap();
    let reserved = store
        .reserve(&reserve, &issuer.store(), window)
        .await
        .unwrap();
    assert_eq!(first.document(), reserved.document());
    assert_eq!(first.version(), reserved.version());
    assert!(matches!(
        store.observe(&reserved, &issuer.store()).await.unwrap(),
        Status::AwaitingContent
    ));
    let _ = store
        .upload(&reserved, &restored, &issuer.store())
        .await
        .unwrap();
    let ready = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match store.observe(&reserved, &issuer.store()).await.unwrap() {
                Status::Pending => sleep(Duration::from_millis(100)).await,
                Status::Ready(ready) => break ready,
                _ => panic!("owner did not accept the uploaded content"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(ready.document(), reserved.document());
    assert!(store
        .prepare_grant(effect("c", "grant", "documents.municipal"), &other, &ready)
        .is_err());
    let request = store
        .prepare_grant(
            effect("b", "grant", "documents.municipal"),
            &approval,
            &ready,
        )
        .unwrap();
    let issued = store
        .grant(&request, &issuer.store(), window)
        .await
        .unwrap();
    let grant = store
        .grant(&request, &issuer.store(), window)
        .await
        .unwrap();
    assert_eq!(issued.id(), grant.id());
    let client = docs.documents_client();
    let grants = client
        .received_grants(&issuer.reader("reader-b"), &PageRequest::default())
        .await
        .unwrap()
        .value;
    assert_eq!(grants.items.len(), 1);
    assert_eq!(grants.items[0].id, grant.id());
    let digest = Digest::new(content.digest()).unwrap();
    let download = client
        .download_content(
            &issuer.reader("reader-b"),
            grant.document(),
            grant.version(),
            &digest,
        )
        .await
        .unwrap()
        .value;
    assert!(download.bytes == restored.bytes());
    assert!(matches!(
        client
            .download_content(
                &issuer.reader("reader-a"),
                grant.document(),
                grant.version(),
                &digest
            )
            .await,
        Err(DocumentsClientError::Problem {
            code: ProblemCode::ResourceNotFound,
            ..
        })
    ));
    for table in [
        "documents_documents",
        "documents_versions",
        "documents_contents",
        "documents_grants",
    ] {
        assert_eq!(docs.count(table).await, 1);
    }
    println!("Approval produced one document, one exact PDF version and one 48-hour grant. Only its recipient downloaded matching bytes.");

    let ready_template = template(ResultKind::Ready);
    assert!(ready_template
        .ready(effect("c", "send", "messaging.counter"), &other, &grant)
        .is_err());
    let notice = ready_template
        .ready(effect("b", "send", "messaging.counter"), &approval, &grant)
        .unwrap();
    assert!(matches!(
        sender
            .exchange(&notice, &issuer.notices(), Mode::First, None)
            .await,
        Err(Failure::Denied)
    ));
    let first = sender
        .exchange(
            &notice,
            &issuer.notices(),
            Mode::First,
            Some((&store, &issuer.store())),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), MessageStatus::Queued);
    let ack = sender
        .exchange(&notice, &issuer.notices(), Mode::Lookup, None)
        .await
        .unwrap();
    assert_eq!(first.id(), ack.id());
    let sms = gateway.receive(1).await;
    assert_eq!(sms.message, ack.id());
    assert_eq!(sms.body["to"], gateway.receive(0).await.body["to"]);
    assert_eq!(
        sms.body["text"].as_str().unwrap().trim(),
        format!(
            "Document {} is ready. Sign in to view it.",
            grant.document()
        )
    );
    assert_eq!(sms.body.as_object().unwrap().len(), 4);
    let pending = sender
        .observe(
            &notice,
            &ack,
            &issuer.notices(),
            Some((&store, &issuer.store())),
        )
        .await
        .unwrap();
    assert_eq!(pending.progress, Progress::Waiting);
    assert_ne!(pending.status, MessageStatus::Delivered);
    assert!(gateway.report(&messaging, &sms, true).await.is_success());
    let observed = sender
        .observe(
            &notice,
            &ack,
            &issuer.notices(),
            Some((&store, &issuer.store())),
        )
        .await
        .unwrap();
    assert_eq!(observed.status, MessageStatus::Delivered);
    assert_eq!(observed.progress, Progress::Confirmed);
    assert_eq!(messaging.count("messaging_messages").await, 2);
    assert_eq!(messaging.count("messaging_attempts").await, 2);
    assert_eq!(messaging.count("messaging_receipts").await, 2);
    assert_eq!(gateway.len(), 2);
    let _ = client
        .revoke_grant(&issuer.store(), grant.id())
        .await
        .unwrap();
    assert!(matches!(
        sender
            .exchange(
                &notice,
                &issuer.notices(),
                Mode::First,
                Some((&store, &issuer.store()))
            )
            .await,
        Err(Failure::InactiveGrant)
    ));
    assert_eq!(gateway.len(), 2);
    assert!(client
        .download_content(
            &issuer.reader("reader-b"),
            grant.document(),
            grant.version(),
            &digest
        )
        .await
        .is_err());
    for audit in [docs.audit(), messaging.audit(), render.audit()] {
        assert!(!audit.is_empty());
        for private in [
            "Ada Example",
            "+15555550100",
            "Incomplete application",
            "%PDF-",
            "Bearer ",
        ] {
            assert!(
                !audit.contains(private),
                "a protected value appeared in audit"
            )
        }
    }
    println!("Both messages progressed from queued through a pending state to authenticated delivery. Revocation blocked further ready notices.");
    render.finish().await;
    messaging.finish().await;
    docs.finish().await;
}

#[tokio::test]
async fn refusal_does_not_require_render_access() {
    let issuer = Issuer::new();
    let gateway = Gateway::start().await;
    let docs = Deployment::start("documents", &issuer, None).await;
    let messaging = Deployment::start("messaging", &issuer, Some(&gateway)).await;
    verify_refusal(&issuer, &docs, &messaging, &gateway).await;
    messaging.finish().await;
    docs.finish().await;
}

async fn verify_refusal(
    issuer: &Issuer,
    docs: &Deployment,
    messaging: &Deployment,
    gateway: &Gateway,
) {
    let sender = messaging.sender();
    let Reviewed::Refused(rejected) = review(
        "a",
        "reader-a",
        Decision::Refused("Incomplete application".into()),
    ) else {
        panic!()
    };
    let refusal = template(ResultKind::Refusal)
        .refusal(effect("a", "send", "messaging.counter"), &rejected)
        .unwrap();
    assert!(matches!(
        sender
            .exchange(&refusal, &issuer.notices(), Mode::Lookup, None)
            .await,
        Err(Failure::Unknown)
    ));
    assert!(matches!(
        sender
            .exchange(&refusal, &issuer.notices(), Mode::Repeat, None)
            .await,
        Err(Failure::UnsafeRepeat)
    ));
    assert_eq!(gateway.len(), 0);
    let queued = sender
        .exchange(&refusal, &issuer.notices(), Mode::First, None)
        .await
        .unwrap();
    assert_eq!(queued.status(), MessageStatus::Queued);
    let receipt = sender
        .exchange(&refusal, &issuer.notices(), Mode::Lookup, None)
        .await
        .unwrap();
    assert_eq!(queued.id(), receipt.id());
    let refused = gateway.receive(0).await;
    assert_eq!(refused.message, receipt.id());
    assert_eq!(refused.body["to"], "+15555550100");
    assert_eq!(
        refused.body["text"].as_str().unwrap().trim(),
        "Request refused. Incomplete application"
    );
    assert_eq!(refused.body.as_object().unwrap().len(), 4);
    assert!(!gateway
        .report(messaging, &refused, false)
        .await
        .is_success());
    let pending = sender
        .observe(&refusal, &receipt, &issuer.notices(), None)
        .await
        .unwrap();
    assert_eq!(pending.progress, Progress::Waiting);
    assert_ne!(pending.status, MessageStatus::Delivered);
    assert!(gateway.report(messaging, &refused, true).await.is_success());
    let observed = sender
        .observe(&refusal, &receipt, &issuer.notices(), None)
        .await
        .unwrap();
    assert_eq!(observed.progress, Progress::Confirmed);
    assert_eq!(observed.status, MessageStatus::Delivered);
    for table in [
        "documents_documents",
        "documents_versions",
        "documents_contents",
        "documents_grants",
    ] {
        assert_eq!(docs.count(table).await, 0);
    }
    assert_eq!(messaging.count("messaging_messages").await, 1);
    assert_eq!(messaging.count("messaging_attempts").await, 1);
    assert_eq!(messaging.count("messaging_receipts").await, 1);
    println!(
        "Refusal delivered after signed callback. One SMS, one receipt, no documents or grants."
    );
}

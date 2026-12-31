// SPDX-License-Identifier: Apache-2.0

//! Real owner applications with synthetic, already verified review inputs.
//! The caller deliberately discards first responses and reconstructs the
//! original invocations to test each owner's recovery contract.
#[path = "support/closing.rs"]
mod closing;
#[path = "support/grants.rs"]
mod grants;
#[path = "support/permits.rs"]
mod permits;
#[path = "support/signed_in.rs"]
mod signed_in;
mod support;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use registry_documents_client::{Digest, DocumentsClientError, PageRequest, ProblemCode};
use registry_flow_delivery::{
    delivery::{Application, Decision, Origin, ResultKind, Reviewed, Target},
    documents::{DocumentTemplate, RecoveryWindow, Status},
    handoff::Handoff,
    notices::{Evidence, Progress, Template, Transport},
    Effect, Failure, Mode,
};
use registry_notifications_client::{MessageStatus, Recipient};
use serde_json::json;
use support::{Deployment, Gateway, Issuer, ISSUER};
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
    review_person(run, recipient, None, decision)
}

fn review_person(
    run: &'static str,
    recipient: &str,
    sign_in_issuer: Option<&str>,
    decision: Decision,
) -> Reviewed {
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
    let mut target = Target::new(recipient, Recipient::Phone("+15555550100".into())).unwrap();
    if let Some(issuer) = sign_in_issuer {
        target = target.signing_in_at(issuer).unwrap();
    }
    let app = Application::new(
        effect(run, "review", "casework.municipal"),
        origin(),
        target,
        [(
            "name",
            json!(if run == "c" {
                "Second Applicant"
            } else {
                "Ada Example"
            }),
        )],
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
        ResultKind::Independent => unreachable!("certificate template helper"),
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
    exercise_approval(false).await;
}

#[tokio::test]
async fn revocation_while_a_notice_is_pending_preserves_the_late_report() {
    exercise_approval(true).await;
}

#[tokio::test]
async fn a_cancel_settles_the_keys_of_a_stored_document_and_its_access() {
    closing::check_cancelled_steps().await;
}

#[tokio::test]
async fn reservation_lookup_is_read_only_and_first_upload_can_be_claimed_once() {
    let issuer = Issuer::new();
    let verifier = support::Verifier::start().await;
    let docs = Deployment::verified_documents(&issuer, &verifier).await;
    let render = Deployment::start("document-generation", &issuer, None).await;
    let (db, schema) = support::flow_database().await;
    let journal = Handoff::new(&db);
    let budget = TimeDelta::hours(1);
    let Reviewed::Approved(approval) = review("held", "reader", Decision::Approved) else {
        panic!()
    };
    let template =
        DocumentTemplate::new("certificate", 2, render.package_digest(), "en", ["name"]).unwrap();
    let command = template
        .prepare(effect("held", "render", "render.certificates"), &approval)
        .unwrap();
    let content = journal
        .render(
            &command,
            &render.render_client(),
            &issuer.render(),
            Mode::First,
        )
        .await
        .unwrap();
    verifier.approve(content.digest());
    let store = docs.store();
    let request = store
        .prepare_reservation(
            effect("held", "reserve_and_upload", "documents.municipal"),
            &approval,
            &content,
        )
        .unwrap();
    let token = issuer.store();
    let invoke = |mode| journal.store(&command, &request, &store, &token, mode, budget);
    let resume = || journal.resume_upload(&command, &request, &store, &token, budget);
    assert!(matches!(resume().await, Err(Failure::Unknown)));
    // Lose the reservation between owner commit and local journal write.
    // Inject the interruption only in this test's private Flow schema.
    db.batch_execute(
        "ALTER TABLE flow_delivery_attempts ADD CONSTRAINT dropped_reply
        CHECK (receipt IS NULL)",
    )
    .await
    .unwrap();
    assert!(matches!(
        invoke(Mode::First).await,
        Err(Failure::Unavailable)
    ));
    db.batch_execute("ALTER TABLE flow_delivery_attempts DROP CONSTRAINT dropped_reply")
        .await
        .unwrap();
    assert!(matches!(resume().await, Err(Failure::Unknown)));
    for _ in 0..2 {
        assert!(matches!(
            invoke(Mode::Lookup).await,
            Ok(Status::AwaitingContent)
        ));
    }
    assert!(matches!(
        invoke(Mode::First).await,
        Err(Failure::UnsafeRepeat)
    ));
    assert!(matches!(
        invoke(Mode::Repeat).await,
        Err(Failure::UnsafeRepeat)
    ));
    assert!(matches!(
        journal
            .resume_upload(&command, &request, &store, &issuer.reader("reader"), budget)
            .await,
        Err(Failure::Binding)
    ));
    assert!(matches!(
        journal
            .resume_upload(&command, &request, &store, &token, budget * 2)
            .await,
        Err(Failure::Binding)
    ));
    assert_eq!(docs.count("documents_documents").await, 1);
    assert_eq!(docs.count("documents_contents").await, 0);
    let (first, second) = tokio::join!(resume(), resume());
    assert!(first.is_ok() || second.is_ok());
    for result in [first, second] {
        assert!(matches!(
            result,
            Ok(Status::Pending | Status::Ready(_)) | Err(Failure::UnsafeRepeat)
        ));
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        while matches!(invoke(Mode::Lookup).await.unwrap(), Status::Pending) {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let recovered = invoke(Mode::Lookup).await;
    assert!(matches!(recovered, Ok(Status::Ready(_))));
    assert!(matches!(
        journal.load(&command, &content).await,
        Err(Failure::Expired)
    ));
    assert_eq!(docs.count("documents_contents").await, 1);
    // The owner records one request and one result for every upload.
    // Count both explicitly so a repeated request cannot hide in one row.
    let uploads: Vec<serde_json::Value> = docs
        .audit()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["record"].clone())
        .filter(|record| record["event"] == "documents.upload-content")
        .collect();
    assert_eq!(uploads.len(), 2);
    assert!(uploads[0]["uploadId"].is_string());
    assert_eq!(uploads[1]["outcome"], "finalized");
    assert_eq!(uploads[1]["byteCount"], content.length());
    // Reuse the recovered version and its isolated owner for the grant
    // journey without opening another set of database pools.
    if let Ok(Status::Ready(ready)) = recovered {
        grants::check_grant_limits_and_revocation(&docs, &issuer, &ready).await;
    }
    db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    docs.finish().await;
    render.finish().await;
}

async fn exercise_approval(revoke_pending: bool) {
    let issuer = Issuer::new();
    let gateway = Gateway::start().await;
    let verifier = support::Verifier::start().await;
    let docs = Deployment::verified_documents(&issuer, &verifier).await;
    let (db, schema) = support::flow_database().await;
    let protected = Handoff::new(&db);
    let budget = TimeDelta::hours(1);
    let notifications = Deployment::start("notifications", &issuer, Some(&gateway)).await;
    let render = Deployment::start("document-generation", &issuer, None).await;
    let store = docs.store();
    let sender = notifications.sender();
    let initial_audit = render.audit();

    verify_refusal(&issuer, &docs, &notifications, &gateway).await;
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
    assert!(matches!(
        protected
            .render(&command, &renderer, &issuer.render(), Mode::Lookup)
            .await,
        Err(Failure::NoReceipt)
    ));
    // Nobody listens there, so nothing was asked. The same request follows
    // once the service is back.
    let away = support::renderer(&support::closed_origin());
    assert!(matches!(
        protected
            .render(&command, &away, &issuer.render(), Mode::First)
            .await,
        Err(Failure::NotSent)
    ));
    let content = protected
        .render(&command, &renderer, &issuer.render(), Mode::First)
        .await
        .unwrap();
    let audit_after_render = render.audit();
    assert_ne!(audit_after_render, initial_audit);
    let saved = protected
        .render(&command, &renderer, &issuer.render(), Mode::Lookup)
        .await
        .unwrap();
    assert!(saved == content);
    assert_eq!(render.audit(), audit_after_render);
    // Closing a letter that is kept returns the letter.
    assert!(protected.close_render(&command).await.unwrap() == Some(content.clone()));
    // Two workers can both receive a PDF. The first one kept is the letter.
    let raced = document
        .prepare(effect("b", "render-race", "render.certificates"), &approval)
        .unwrap();
    let token = issuer.render();
    let (left, right) = tokio::join!(
        protected.render(&raced, &renderer, &token, Mode::Repeat),
        protected.render(&raced, &renderer, &token, Mode::Repeat)
    );
    assert!(left.unwrap() == right.unwrap());
    // Once the key is closed, a slow worker cannot keep a letter any more.
    let closed = document
        .prepare(effect("b", "render-late", "render.certificates"), &approval)
        .unwrap();
    assert!(protected.close_render(&closed).await.unwrap().is_none());
    assert!(protected.close_render(&closed).await.unwrap().is_none());
    for mode in [Mode::Repeat, Mode::Lookup] {
        assert!(matches!(
            protected.render(&closed, &renderer, &token, mode).await,
            Err(Failure::Expired)
        ));
    }
    let restored = protected.load(&command, &saved).await.unwrap();
    assert!(restored.bytes().starts_with(b"%PDF-"));
    assert!(command
        .restore(content.clone(), b"%PDF-not-the-same".to_vec())
        .is_err());
    verifier.approve(content.digest());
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
    assert!(matches!(
        protected
            .store(
                &command,
                &reserve,
                &store,
                &issuer.store(),
                Mode::Lookup,
                budget
            )
            .await,
        Err(Failure::Unknown)
    ));
    assert_eq!(docs.count("documents_documents").await, 0);
    let _ = protected
        .store(
            &command,
            &reserve,
            &store,
            &issuer.store(),
            Mode::First,
            budget,
        )
        .await
        .unwrap();
    // A recovered reservation is never a fresh authorisation to upload.
    // Lookup is read-only. Even if the first upload was delayed, repeating
    // that mutation would require a separate, bounded recovery decision.
    assert!(matches!(
        protected
            .store(
                &command,
                &reserve,
                &store,
                &issuer.store(),
                Mode::First,
                budget
            )
            .await,
        Err(Failure::UnsafeRepeat)
    ));
    // Repeat creation under the original key and unchanged caller. No second resource may appear.
    let reserved = store
        .reserve(&reserve, &issuer.store(), window)
        .await
        .unwrap();
    let ready = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match protected
                .store(
                    &command,
                    &reserve,
                    &store,
                    &issuer.store(),
                    Mode::Lookup,
                    budget,
                )
                .await
                .unwrap()
            {
                Status::Pending => sleep(Duration::from_millis(100)).await,
                Status::Ready(ready) => break ready,
                _ => panic!("owner did not accept the uploaded content"),
            }
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        protected.load(&command, &content).await,
        Err(Failure::Expired)
    ));
    assert_eq!(ready.document(), reserved.document());
    assert!(ready.holds(&content));
    let mut changed = serde_json::to_value(&content).unwrap();
    changed["length"] = json!(content.length() + 1);
    assert!(!ready.holds(&serde_json::from_value(changed).unwrap()));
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
    let issued = protected
        .grant(&request, &store, &issuer.store(), Mode::First, budget)
        .await
        .unwrap();
    let recovered = protected
        .grant(&request, &store, &issuer.store(), Mode::Lookup, budget)
        .await
        .unwrap();
    assert_eq!(issued.id(), recovered.id());
    // A freshly minted credential for another principal cannot recover the
    // operation, even if it supplies the exact body, digest and original key.
    assert!(matches!(
        protected
            .grant(
                &request,
                &store,
                &issuer.reader("reader-a"),
                Mode::Lookup,
                budget
            )
            .await,
        Err(Failure::Binding)
    ));
    assert!(matches!(
        protected
            .store(
                &command,
                &reserve,
                &store,
                &issuer.reader("reader-a"),
                Mode::Lookup,
                budget
            )
            .await,
        Err(Failure::Binding)
    ));
    // Simulate loss after the owner committed but before the local journal
    // saw the response. Only the protected test schema loses the receipt.
    assert_eq!(
        db.execute(
            "UPDATE flow_delivery_attempts SET receipt=NULL WHERE operation_key=$1",
            &[&request.key()],
        )
        .await
        .unwrap(),
        1
    );
    assert!(matches!(
        protected
            .grant(&request, &store, &issuer.store(), Mode::First, budget)
            .await,
        Err(Failure::UnsafeRepeat)
    ));
    let found = protected
        .grant(&request, &store, &issuer.store(), Mode::Lookup, budget)
        .await
        .unwrap();
    assert_eq!(found.id(), issued.id());
    assert_eq!(docs.count("documents_grants").await, 1);
    assert!(matches!(
        protected
            .grant(
                &request,
                &store,
                &issuer.reader("reader-a"),
                Mode::Repeat,
                budget
            )
            .await,
        Err(Failure::Binding)
    ));
    let replay = protected
        .grant(&request, &store, &issuer.store(), Mode::Repeat, budget)
        .await
        .unwrap();
    assert_eq!(replay.id(), issued.id());
    // The answer is lost once more, and an operator names the sign-in issuer
    // meanwhile. The open request is not taken for one that the store refused:
    // nothing leaves, and the first request still finds its own grant.
    db.execute(
        "UPDATE flow_delivery_attempts SET receipt=NULL WHERE operation_key=$1",
        &[&request.key()],
    )
    .await
    .unwrap();
    let Reviewed::Approved(person) =
        review_person("b", "reader-b", Some(ISSUER), Decision::Approved)
    else {
        panic!()
    };
    let named = store
        .prepare_grant(effect("b", "grant", "documents.municipal"), &person, &ready)
        .unwrap();
    assert_eq!(named.key(), request.key());
    assert_eq!(named.digest(), request.digest());
    for mode in [Mode::First, Mode::Lookup, Mode::Repeat] {
        assert_eq!(
            protected
                .grant(&named, &store, &issuer.store(), mode, budget)
                .await
                .err(),
            Some(Failure::SignInIssuerChanged)
        );
    }
    assert_eq!(docs.count("documents_grants").await, 1);
    let found = protected
        .grant(&request, &store, &issuer.store(), Mode::Lookup, budget)
        .await
        .unwrap();
    assert_eq!(found.id(), issued.id());
    assert!(recovered.covers(&ready));
    let mut unrelated = serde_json::to_value(&ready).unwrap();
    unrelated["version"] = json!(uuid::Uuid::new_v4());
    assert!(!recovered.covers(&serde_json::from_value(unrelated).unwrap()));
    let count: i64 = db
        .query_one(
            "SELECT count(*) FROM flow_delivery_attempts WHERE receipt IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 3);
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
        .ready(
            effect("c", "send", "messaging.counter"),
            &other,
            &grant,
            &issuer.store()
        )
        .is_err());
    let notice = ready_template
        .ready(
            effect("b", "send", "messaging.counter"),
            &approval,
            &grant,
            &issuer.store(),
        )
        .unwrap();
    // The store left the issuer out of this grant, so it opens for a person of
    // the token's issuer. A notice to anybody else would promise access.
    for (sign_in_issuer, permitted) in [(ISSUER, true), ("https://provider.example.test", false)] {
        let Reviewed::Approved(person) =
            review_person("b", "reader-b", Some(sign_in_issuer), Decision::Approved)
        else {
            panic!()
        };
        let notice = ready_template.ready(
            effect("b", "send", "messaging.counter"),
            &person,
            &grant,
            &issuer.store(),
        );
        assert_eq!(notice.is_ok(), permitted, "{sign_in_issuer}");
    }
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
    assert!(pending.accepted_at < pending.expires_at);
    assert!(pending.reported_at.is_none());
    assert_ne!(pending.status, MessageStatus::Delivered);
    if revoke_pending {
        client
            .revoke_grant(&issuer.store(), grant.id())
            .await
            .unwrap();
        let revoked = sender
            .observe(
                &notice,
                &ack,
                &issuer.notices(),
                Some((&store, &issuer.store())),
            )
            .await
            .unwrap();
        assert_eq!(revoked.progress, Progress::InactiveGrant);
        assert_ne!(revoked.status, MessageStatus::Delivered);
        // Even a genuine revoked grant ID cannot establish loss of access
        // for a different reader, version or original validity period.
        for (pointer, changed) in [
            ("/receipt/grantee/subject", "reader-a"),
            ("/receipt/versionId", "different-version"),
            ("/receipt/expiresAt", "2026-01-01T00:00:00Z"),
        ] {
            let mut saved = serde_json::to_value(&grant).unwrap();
            *saved.pointer_mut(pointer).unwrap() = json!(changed);
            let other = serde_json::from_value(saved).unwrap();
            assert_eq!(
                store.check_access(&other, &issuer.store()).await,
                Err(Failure::InvalidEvidence)
            );
        }
    }
    assert!(gateway
        .report(&notifications, &sms, true)
        .await
        .is_success());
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
    assert_eq!(observed.accepted_at, pending.accepted_at);
    assert!(observed.reported_at.unwrap() >= pending.accepted_at);
    assert_eq!(
        observed.progress,
        if revoke_pending {
            Progress::InactiveGrant
        } else {
            Progress::Confirmed
        }
    );
    assert_eq!(notifications.count("messaging_messages").await, 2);
    assert_eq!(notifications.count("messaging_attempts").await, 2);
    assert_eq!(notifications.count("messaging_receipts").await, 2);
    assert_eq!(gateway.len(), 2);
    if !revoke_pending {
        client
            .revoke_grant(&issuer.store(), grant.id())
            .await
            .unwrap();
    }
    assert!(matches!(
        protected
            .grant(&request, &store, &issuer.store(), Mode::Lookup, budget)
            .await,
        Err(Failure::InactiveGrant)
    ));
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
    if !revoke_pending {
        // A different certificate is outside this installation's allow-list.
        let refused_template = document
            .prepare(effect("c", "render", "render.certificates"), &other)
            .unwrap();
        let invalid = protected
            .render(&refused_template, &renderer, &issuer.render(), Mode::First)
            .await
            .unwrap();
        assert_ne!(content.digest(), invalid.digest());
        let task = store
            .prepare_reservation(
                effect("c", "reserve_and_upload", "documents.municipal"),
                &other,
                &invalid,
            )
            .unwrap();
        let _ = protected
            .store(
                &refused_template,
                &task,
                &store,
                &issuer.store(),
                Mode::First,
                budget,
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                match protected
                    .store(
                        &refused_template,
                        &task,
                        &store,
                        &issuer.store(),
                        Mode::Lookup,
                        budget,
                    )
                    .await
                    .unwrap()
                {
                    Status::Pending => sleep(Duration::from_millis(100)).await,
                    Status::Rejected => break,
                    _ => panic!("unexpected verdict on unapproved bytes"),
                }
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            protected.load(&refused_template, &invalid).await,
            Err(Failure::Expired)
        ));
        assert_eq!(docs.count("documents_grants").await, 1);
        assert_eq!(notifications.count("messaging_messages").await, 2);
        assert_eq!(gateway.len(), 2);
        println!(
            "The owner rejected the different certificate. No further grant or SMS was issued."
        );
    }
    db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    for audit in [docs.audit(), notifications.audit(), render.audit()] {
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
    notifications.finish().await;
    docs.finish().await;
}

#[tokio::test]
async fn refusal_does_not_require_render_access() {
    let issuer = Issuer::new();
    let gateway = Gateway::start().await;
    let docs = Deployment::start("documents", &issuer, None).await;
    let notifications = Deployment::start("notifications", &issuer, Some(&gateway)).await;
    verify_refusal(&issuer, &docs, &notifications, &gateway).await;
    notifications.finish().await;
    docs.finish().await;
}

async fn verify_refusal(
    issuer: &Issuer,
    docs: &Deployment,
    notifications: &Deployment,
    gateway: &Gateway,
) {
    let sender = notifications.sender();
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
        Err(Failure::NoReceipt)
    ));
    // Nobody listens there, so the request never left.
    let closed = support::sender(&support::closed_origin());
    assert!(matches!(
        closed
            .exchange(&refusal, &issuer.notices(), Mode::First, None)
            .await,
        Err(Failure::NotSent)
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
    // The same request under the same key is the same message.
    let repeated = sender
        .exchange(&refusal, &issuer.notices(), Mode::Repeat, None)
        .await
        .unwrap();
    assert_eq!(queued.id(), repeated.id());
    let refused = gateway.receive(0).await;
    assert_eq!(refused.message, receipt.id());
    assert_eq!(refused.body["to"], "+15555550100");
    assert_eq!(
        refused.body["text"].as_str().unwrap().trim(),
        "Request refused. Incomplete application"
    );
    assert_eq!(refused.body.as_object().unwrap().len(), 4);
    assert!(!gateway
        .report(notifications, &refused, false)
        .await
        .is_success());
    let pending = sender
        .observe(&refusal, &receipt, &issuer.notices(), None)
        .await
        .unwrap();
    assert_eq!(pending.progress, Progress::Waiting);
    assert_ne!(pending.status, MessageStatus::Delivered);
    assert!(gateway
        .report(notifications, &refused, true)
        .await
        .is_success());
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
    assert_eq!(notifications.count("messaging_messages").await, 1);
    assert_eq!(notifications.count("messaging_attempts").await, 1);
    assert_eq!(notifications.count("messaging_receipts").await, 1);
    println!(
        "Refusal delivered after signed callback. One SMS, one receipt, no documents or grants."
    );
}

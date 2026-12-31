// SPDX-License-Identifier: Apache-2.0
//! Synthetic committed owner data, two installed document types and readers.
//! The external product exchanges below use actual binaries and signed tokens.
use super::*;
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn extracted_text(bytes: &[u8]) -> String {
    let mut proc = Command::new("pdftotext")
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("install pdftotext for the permit readback test");
    proc.stdin.take().unwrap().write_all(bytes).unwrap();
    let output = proc.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test]
async fn permit_alternatives_are_pinned_and_only_the_selected_counter_can_read() {
    let issuer = Issuer::new();
    let render = Deployment::permits(&issuer).await;
    let (db, schema) = support::flow_database().await;
    let journal = Handoff::new(&db);
    let gateway = Gateway::start().await;
    let notifications = Deployment::start("notifications", &issuer, Some(&gateway)).await;
    let sender = notifications.sender();
    let renderer = render.render_client();
    let mut first = None;
    for (index, (id, version, selected, other)) in [
        ("permit", 1, "counter", "relief"),
        ("permit-summary", 2, "relief", "counter"),
    ]
    .into_iter()
    .enumerate()
    {
        let verifier = support::Verifier::start().await;
        let docs = Deployment::verified_documents(&issuer, &verifier).await;
        let archive = docs.independent_store(None);
        let store = docs.independent_store(Some(48));
        let ttl = TimeDelta::hours(1);
        let reference = "permit-005";
        let conditions = "Keep the east exit open";
        let instant = "2026-05-01T12:00:00Z";
        let subject = sha256_uri(id.as_bytes());
        let template = DocumentTemplate::new(
            id,
            version,
            render.package_digest(),
            "en",
            ["permit", "capacity", "conditions"],
        )
        .unwrap();
        let make = template
            .project(
                effect(id, "render", "render.certificates"),
                &subject,
                instant.parse().unwrap(),
                &json!({"permit":reference,"capacity":240,"conditions":conditions}),
            )
            .unwrap();
        assert_eq!(
            make.request(),
            &json!({"locale":"en","issuedAt":instant,
            "data":{"permit":reference,"capacity":240,"conditions":conditions}})
        );
        let content = journal
            .render(&make, &renderer, &issuer.render(), Mode::First)
            .await
            .unwrap();
        if let Some(prior) = &first {
            assert_ne!(prior, content.digest());
        }
        first = Some(content.digest().to_owned());
        let bytes = journal.load(&make, &content).await.unwrap();
        verifier.approve(content.digest());
        let reserve = archive
            .prepare_document(
                effect(id, "reserve_and_upload", "documents.municipal"),
                &content,
                None,
            )
            .unwrap();
        let mut state = journal
            .archive(
                make.key(),
                &reserve,
                &archive,
                &issuer.store(),
                Mode::First,
                ttl,
            )
            .await
            .unwrap()
            .unwrap();
        let ready = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                match state {
                    Status::Pending => sleep(Duration::from_millis(100)).await,
                    Status::Ready(ready) => break ready,
                    _ => panic!("permit failed verification"),
                }
                state = journal
                    .archive(
                        make.key(),
                        &reserve,
                        &archive,
                        &issuer.store(),
                        Mode::Lookup,
                        ttl,
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }
        })
        .await
        .unwrap();
        let grant_effect = effect(id, "grant", "documents.municipal");
        journal.clear(make.key(), &content).await.unwrap();
        let request = store
            .prepare_release(grant_effect, reader(selected, None), &ready)
            .unwrap();
        let grant = journal
            .grant(&request, &store, &issuer.store(), Mode::First, ttl)
            .await
            .unwrap();
        // Same office phone, same record and same operation, different reader.
        let changed = store
            .prepare_release(grant_effect, reader(other, None), &ready)
            .unwrap();
        assert!(matches!(
            journal
                .grant(&changed, &store, &issuer.store(), Mode::Repeat, ttl)
                .await,
            Err(Failure::Binding)
        ));
        assert!(!grant
            .recipient()
            .answers(&reader(other, None), Some(ISSUER)));
        assert!(grant
            .recipient()
            .answers(&reader(selected, None), Some(ISSUER)));
        let hash = Digest::new(content.digest()).unwrap();
        let client = docs.documents_client();
        let file = client
            .download_content(
                &issuer.reader(selected),
                grant.document(),
                grant.version(),
                &hash,
            )
            .await
            .unwrap()
            .value;
        assert!(file.bytes == bytes.bytes());
        let text = extracted_text(&file.bytes);
        for expected in [reference, "240", conditions, instant] {
            assert!(text.contains(expected), "missing permit fact");
        }
        assert!(!text.contains("15555550100"));
        assert!(matches!(
            client
                .download_content(
                    &issuer.reader(other),
                    grant.document(),
                    grant.version(),
                    &hash
                )
                .await,
            Err(DocumentsClientError::Problem {
                code: ProblemCode::ResourceNotFound,
                ..
            })
        ));
        let notice = super::template(ResultKind::Ready)
            .message(
                effect(id, "send", "messaging.counter"),
                &subject,
                &phone(),
                json!({"document":grant.document()}),
                Some(&grant),
            )
            .unwrap();
        let receipt = sender
            .exchange(
                &notice,
                &issuer.notices(),
                Mode::First,
                Some((&store, &issuer.store())),
            )
            .await
            .unwrap();
        let actual = gateway.receive(index).await;
        assert_eq!(actual.message, receipt.id());
        assert_eq!(
            actual.body["text"].as_str().unwrap().trim(),
            format!(
                "Document {} is ready. Sign in to view it.",
                grant.document()
            )
        );
        // Receiving the gateway request does not mean that the Notifications
        // worker has committed the submit result yet.
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let state = sender
                    .observe(
                        &notice,
                        &receipt,
                        &issuer.notices(),
                        Some((&store, &issuer.store())),
                    )
                    .await
                    .unwrap();
                assert_eq!(state.progress, Progress::Waiting);
                if state.status == MessageStatus::Submitted {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        assert!(gateway
            .report(&notifications, &actual, true)
            .await
            .is_success());
        let delivery = sender
            .observe(
                &notice,
                &receipt,
                &issuer.notices(),
                Some((&store, &issuer.store())),
            )
            .await
            .unwrap();
        assert_eq!(delivery.progress, Progress::Confirmed);
        assert_eq!(delivery.status, MessageStatus::Delivered);
        assert_eq!(docs.count("documents_grants").await, 1);
        println!("Installed {id} v{version}, {} PDF bytes. Selected reader matched, alternate denied, text and delivery verified.",file.bytes.len());
        docs.finish().await;
    }
    assert_eq!(gateway.len(), 2);
    println!("Verified permit package {}", render.package_digest());
    notifications.finish().await;
    render.finish().await;
    db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

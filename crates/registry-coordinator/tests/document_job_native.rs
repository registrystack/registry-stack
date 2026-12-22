// SPDX-License-Identifier: Apache-2.0
//! A person selects a real BReg attachment. Coordinator handles a reference,
//! an interrupted command and a status. Only the person can confirm the value.
#![cfg(feature = "postgres-test")]
#[path = "support/breg_service.rs"]
mod breg_service;
#[path = "support/document_connector.rs"]
mod document_connector;
#[path = "support/document_draft.rs"]
mod document_draft;
mod support;
#[path = "support/worker_cli.rs"]
mod worker_cli;

use document_draft::{DocumentDraft, COORDINATOR_PROFILE, PERSON_PROFILE};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const FILE_A: &[u8] = b"synthetic file A";
const FILE_B: &[u8] = b"synthetic file B";

fn sha256(file: &[u8]) -> String {
    Sha256::digest(file)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn assert_conflict((status, problem): (u16, Value)) {
    assert_eq!(status, 412);
    assert!(problem["code"] == "precondition.failed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn a_replaced_document_never_receives_an_old_suggestion() {
    let issuer = document_draft::issuer().start().await;
    let draft = Arc::new(DocumentDraft::start(&issuer, "Unconfirmed", FILE_A).await);
    let with_a = draft.open().await;
    assert_eq!(with_a.sha256, sha256(FILE_A));
    let first =
        document_connector::suggest(&draft, &with_a, FILE_A, "Suggested from A", true).await;
    assert!(first.current(&draft).await);
    assert!(first.value == "Suggested from A");
    assert!(draft.label().await == "Unconfirmed");

    let with_b = draft.replace_file(FILE_B).await;
    assert_eq!(with_b.sha256, sha256(FILE_B));
    assert!(with_b.revision > with_a.revision);
    assert!(draft.file_for(&with_a).await.is_none());
    assert!(draft.file_for(&with_b).await.as_deref() == Some(FILE_B));
    // The file changed between comparison and save. Even the in-flight
    // confirmation carries A's original validator.
    let before = draft.view().await;
    assert_conflict(first.confirm(&draft).await);
    assert!(draft.view().await == before);
    assert!(!first.current(&draft).await);

    // Manual entry needs no processor. It invalidates an earlier edit even
    // when the attachment itself stays the same.
    assert_eq!(draft.save(&with_b, "Typed by hand").await.0, 200);
    assert!(draft.label().await == "Typed by hand");
    let reopened = draft.open().await;
    assert_eq!(reopened.sha256, with_b.sha256);
    assert!(reopened.revision > with_b.revision);
    assert!(draft.file_for(&with_b).await.is_none());
    let before = draft.view().await;
    assert_conflict(draft.save(&with_b, "Earlier draft").await);
    assert!(draft.view().await == before);

    // Neither its own profile nor naming the person's lets Coordinator edit.
    for profile in [COORDINATOR_PROFILE, PERSON_PROFILE] {
        let (status, problem) = draft
            .save_as_coordinator(profile, &reopened, "Written by Coordinator")
            .await;
        assert_eq!(status, 403, "{profile}");
        assert!(
            problem["code"] == "profile.not-authorized",
            "{profile}: code"
        );
        assert!(draft.view().await == before, "{profile}: the draft changed");
    }

    // A suggestion made for this file and this draft, confirmed by the person.
    let second =
        document_connector::suggest(&draft, &reopened, FILE_B, "Suggested from B", false).await;
    assert_ne!(second.job, first.job);
    assert!(draft.label().await == "Typed by hand");
    assert!(second.current(&draft).await);
    assert_eq!(second.confirm(&draft).await.0, 200);
    assert!(draft.label().await == "Suggested from B");
    assert_eq!(draft.open().await.sha256, sha256(FILE_B));

    Arc::into_inner(draft).expect("connector stopped").finish();
    issuer.stop().await;
}

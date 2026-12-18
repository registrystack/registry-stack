// SPDX-License-Identifier: Apache-2.0
//! The reviewed migration's `openWork` statement for a Proposal Action whose
//! change needs one, and the frozen review authority a carried submission
//! still needs. Activation bookkeeping runs against the verified
//! predecessor archive inside a transaction that rolls back.
#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/carry_fixture.rs"]
#[allow(dead_code)]
mod carry_fixture;
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[path = "support/proposal_activation.rs"]
#[allow(dead_code)]
mod proposal_activation;
use carry_fixture::*;

use registry_breg::package::VerifiedPredecessorPackage;
use registry_breg::proposal_retention::{OpenWorkStatement, OpenWorkStatements};
use registry_breg::CompiledRegistry;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const LEDGER: &str = "registry_internal.registry_proposal_activation_compatibility";

/// Run activation bookkeeping for `candidate` with `statement` on
/// `correct-name`, then answer the Proposal's block, detail code and carry
/// rows, and roll back.
async fn classify(
    fixture: &client_http::ClientFixture,
    predecessor: &VerifiedPredecessorPackage,
    candidate: &CompiledRegistry,
    statement: OpenWorkStatement,
    id: &str,
) -> (Option<String>, Option<String>, i64) {
    let (mut migration, task) = fixture.database.connect_migration().await;
    let transaction = migration.transaction().await.unwrap();
    let activation = uuid::Uuid::new_v4().to_string();
    let statements: OpenWorkStatements = BTreeMap::from([("correct-name".to_owned(), statement)]);
    registry_breg::proposal_retention::classify_open_work_for_test(
        &transaction,
        candidate,
        &format!("sha256:{}", "c".repeat(64)),
        &activation,
        predecessor.migration_baseline(),
        &statements,
    )
    .await
    .unwrap();
    let row = transaction
        .query_one(
            &format!(
                "SELECT s.blocked_reason,s.blocked_detail,
                    (SELECT count(*) FROM {LEDGER} c
                      WHERE c.proposal_id=s.proposal_id AND c.activation_id::text=$2)
                   FROM registry_internal.registry_proposal_state s WHERE s.proposal_id=$1"
            ),
            &[&uuid::Uuid::parse_str(id).unwrap(), &activation],
        )
        .await
        .unwrap();
    let answer = (row.get(0), row.get(1), row.get(2));
    transaction.rollback().await.unwrap();
    drop(migration);
    task.abort();
    answer
}

fn blocked(detail: &str) -> (Option<String>, Option<String>, i64) {
    (
        Some("package-changed".to_owned()),
        Some(detail.to_owned()),
        0,
    )
}

const CARRIED: (Option<String>, Option<String>, i64) = (None, None, 1);

/// `continue` carries the submission across a guard change; `resubmit`
/// blocks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_work_statement_decides_a_guard_change() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, submitted) = submitted(&fixture.http, "correct-name", "statement").await;
    let candidate = compile(&guarded(&source));
    let predecessor = published.predecessor();
    assert_eq!(
        classify(
            &fixture,
            &predecessor,
            &candidate,
            OpenWorkStatement::Continue,
            submitted.id()
        )
        .await,
        CARRIED,
        "`continue` carries the submission"
    );
    assert_eq!(
        classify(
            &fixture,
            &predecessor,
            &candidate,
            OpenWorkStatement::Resubmit { revisions: None },
            submitted.id()
        )
        .await,
        blocked("statement-resubmit"),
        "`resubmit` without revisions blocks every open submission"
    );
    fixture.finish().await;
}

/// `resubmit` that names frozen revisions blocks only the submissions frozen
/// under one of them; the others carry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resubmit_with_revisions_blocks_only_submissions_frozen_under_them() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, submitted) = submitted(&fixture.http, "correct-name", "named").await;
    let candidate = compile(&guarded(&source));
    let predecessor = published.predecessor();
    let frozen = revision(&fixture.registry, "correct-name");
    let named = |revision: &str| OpenWorkStatement::Resubmit {
        revisions: Some(BTreeSet::from([revision.to_owned()])),
    };
    assert_eq!(
        classify(
            &fixture,
            &predecessor,
            &candidate,
            named(&frozen),
            submitted.id()
        )
        .await,
        blocked("statement-resubmit"),
        "the statement names the submission's frozen revision"
    );
    assert_eq!(
        classify(
            &fixture,
            &predecessor,
            &candidate,
            named(&format!("sha256:{}", "f".repeat(64))),
            submitted.id()
        )
        .await,
        CARRIED,
        "a submission frozen under another revision carries"
    );
    fixture.finish().await;
}

fn reviewed(source: &Value, authority: &str) -> Value {
    let mut source = source.clone();
    source["reviewAuthorities"] =
        json!({authority:{"protocol":"id.registrystack.org/protocols/review/v1"}});
    source["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({
        "type":"required","authority":authority,"source":"proposal-carry-ledger",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}
    });
    source
}

/// A carried submission still needs the review authority it was frozen
/// with: when the candidate no longer declares it, the submission blocks
/// whatever the statement says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frozen_review_authority_absent_from_the_candidate_blocks() {
    let source = reviewed(&registry_source(false), "local-review");
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        with_undecided_review,
        None,
    )
    .await;
    let (_, submitted) = submitted(&fixture.http, "correct-name", "reviewed").await;
    let candidate = compile(&reviewed(&registry_source(false), "other-review"));
    assert_eq!(
        classify(
            &fixture,
            &published.predecessor(),
            &candidate,
            OpenWorkStatement::Continue,
            submitted.id()
        )
        .await,
        blocked("review-authority-absent")
    );
    fixture.finish().await;
}

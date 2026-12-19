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

use registry_breg::migration_plan::{OpenWorkMode, OpenWorkStatement};
use registry_breg::package::VerifiedPredecessorPackage;
use registry_breg::proposal_retention::OpenWorkStatements;
use registry_breg::CompiledRegistry;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The reviewed migration's statement for `correct-name`.
fn stated(mode: OpenWorkMode, revisions: Option<Vec<String>>) -> OpenWorkStatement {
    OpenWorkStatement {
        action: "correct-name".to_owned(),
        mode,
        revisions,
    }
}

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
            stated(OpenWorkMode::Continue, None),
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
            stated(OpenWorkMode::Resubmit, None),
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
    let named = |revision: &str| stated(OpenWorkMode::Resubmit, Some(vec![revision.to_owned()]));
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
            stated(OpenWorkMode::Continue, None),
            submitted.id()
        )
        .await,
        blocked("review-authority-absent")
    );
    fixture.finish().await;
}

/// Move the stored revision of `record`, as a reviewed migration that
/// rewrites it would, under the frozen submission.
async fn move_record(fixture: &client_http::ClientFixture, record: &str) {
    let table = &fixture.registry.entities()["target"].physical_table;
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                &format!(
                    "UPDATE registry_data.\"{table}\" SET record_revision=record_revision+1
                      WHERE record_id=$1"
                ),
                &[&uuid::Uuid::parse_str(record).unwrap()],
            )
            .await
            .unwrap(),
        1
    );
}

/// A carried submission still stands on the records and fields it was
/// frozen against: a moved target or a changed written field blocks it,
/// each with its own detail, and an untouched one carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carried_submission_blocks_when_its_target_or_field_moved() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (moved_record, moved) = submitted(&fixture.http, "correct-name", "moved").await;
    let (_, untouched) = submitted(&fixture.http, "correct-name", "untouched").await;
    move_record(&fixture, &moved_record).await;
    let predecessor = published.predecessor();
    let continued = || stated(OpenWorkMode::Continue, None);
    let candidate = compile(&guarded(&source));
    assert_eq!(
        classify(&fixture, &predecessor, &candidate, continued(), moved.id()).await,
        blocked("target-changed"),
        "a frozen Patch whose target moved blocks"
    );
    assert_eq!(
        classify(
            &fixture,
            &predecessor,
            &candidate,
            continued(),
            untouched.id()
        )
        .await,
        CARRIED,
        "an untouched submission carries"
    );
    // The Plan writes the `value` input to `name`, whose type it matches.
    let mut widened = guarded(&source);
    widened["recordTypes"]["target"]["fields"][0]["maximumLength"] = json!(128);
    widened["actions"]["correct-name"]["inputs"][1]["maximumLength"] = json!(128);
    assert_eq!(
        classify(
            &fixture,
            &predecessor,
            &compile(&widened),
            continued(),
            untouched.id()
        )
        .await,
        blocked("field-changed"),
        "a frozen effect whose field changed contract blocks"
    );
    fixture.finish().await;
}

/// Apply promotes a frozen file as the active Action says, so a submission
/// that holds a file in a slot whose promotions changed blocks whatever the
/// statement says. One with no file there has nothing the change can move.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_promotion_blocks_only_a_submission_holding_its_file() {
    let promoted = promoting(&registry_source(false));
    let edited = |edit: fn(&mut Value)| {
        let mut candidate = promoted.clone();
        edit(&mut candidate);
        candidate
    };
    let unpromoted = edited(|source| {
        source["actions"]["correct-name"]["plan"]["effects"][0]
            .as_object_mut()
            .unwrap()
            .remove("attachments");
    });
    let renamed_effect = edited(|source| {
        source["actions"]["correct-name"]["plan"]["effects"][0]["id"] = json!("renamed");
    });
    let other_slot = edited(|source| {
        source["actions"]["correct-name"]["plan"]["effects"][0]["attachments"] =
            json!({"remark":{"fromAttachment":"document"}});
    });
    let narrower_media = edited(|source| {
        source["recordTypes"]["target"]["attachments"][0]["contentTypes"] = json!(["text/plain"]);
    });
    let smaller = edited(|source| {
        source["recordTypes"]["target"]["attachments"][0]["maximumBytes"] = json!(48);
    });
    let cases = [
        (
            &promoted,
            vec![
                ("removed", &unpromoted),
                ("renamed effect", &renamed_effect),
                ("other Record slot", &other_slot),
                ("narrower media", &narrower_media),
                ("smaller file", &smaller),
            ],
        ),
        (&unpromoted, vec![("added", &promoted)]),
    ];
    for (source, candidates) in cases {
        let (fixture, published) = proposal_activation::start_over_published_package(
            source,
            claims(),
            |mutations| mutations,
            None,
        )
        .await;
        let held = submitted_with_files(&fixture.http, &["document", "note"], "held").await;
        let other = submitted_with_files(&fixture.http, &["note"], "other").await;
        let predecessor = published.predecessor();
        for (change, candidate) in candidates {
            let candidate = compile(candidate);
            let continued = || stated(OpenWorkMode::Continue, None);
            assert_eq!(
                classify(&fixture, &predecessor, &candidate, continued(), held.id()).await,
                blocked("promotion-changed"),
                "{change}: the submission holds the file"
            );
            assert_eq!(
                classify(&fixture, &predecessor, &candidate, continued(), other.id()).await,
                CARRIED,
                "{change}: the submission holds no file in the slot"
            );
            assert_eq!(
                registry_breg::proposal_retention::count_open_work_blocks(
                    &fixture.database.admin,
                    &candidate,
                    Some(predecessor.migration_baseline()),
                    &BTreeMap::from([("correct-name".to_owned(), continued())]),
                )
                .await
                .unwrap(),
                BTreeMap::from([(
                    "correct-name".to_owned(),
                    BTreeMap::from([("promotion-changed".to_owned(), 1)])
                )]),
                "{change}: `bregctl plan` counts the block"
            );
        }
        // An unrelated guard change moves no file.
        assert_eq!(
            classify(
                &fixture,
                &predecessor,
                &compile(&guarded(source)),
                stated(OpenWorkMode::Continue, None),
                held.id()
            )
            .await,
            CARRIED,
            "unchanged promotions carry the file"
        );
        fixture.finish().await;
    }
}

/// `bregctl plan` reads what activation would block, by Action and detail,
/// with the predicate activation applies; a moved record is decided at
/// activation only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_open_work_count_names_each_block_by_detail() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (record, _) = submitted(&fixture.http, "correct-name", "counted").await;
    submitted(&fixture.http, "correct-name", "counted-too").await;
    move_record(&fixture, &record).await;
    let predecessor = published.predecessor();
    let candidate = compile(&guarded(&source));
    let count = |statements: OpenWorkStatements| {
        let candidate = &candidate;
        let predecessor = &predecessor;
        let fixture = &fixture;
        async move {
            registry_breg::proposal_retention::count_open_work_blocks(
                &fixture.database.admin,
                candidate,
                Some(predecessor.migration_baseline()),
                &statements,
            )
            .await
            .unwrap()
        }
    };
    assert_eq!(
        count(OpenWorkStatements::new()).await,
        BTreeMap::from([(
            "correct-name".to_owned(),
            BTreeMap::from([("statement-missing".to_owned(), 2)])
        )])
    );
    assert_eq!(
        count(BTreeMap::from([(
            "correct-name".to_owned(),
            stated(OpenWorkMode::Resubmit, None)
        )]))
        .await,
        BTreeMap::from([(
            "correct-name".to_owned(),
            BTreeMap::from([("statement-resubmit".to_owned(), 2)])
        )])
    );
    assert_eq!(
        count(BTreeMap::from([(
            "correct-name".to_owned(),
            stated(OpenWorkMode::Continue, None)
        )]))
        .await,
        BTreeMap::new(),
        "the moved record is decided at activation, not counted"
    );
    fixture.finish().await;
}

/// The report `plan` and `apply` print counts every open submission of a
/// changed Action as carried or blocked, and leaves out an Action with
/// nothing to say and a Proposal an earlier activation already blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_open_proposal_report_counts_carried_and_blocked_submissions() {
    use registry_breg::open_work_report::{open_proposal_impacts, OpenProposalImpact};
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    submitted(&fixture.http, "correct-name", "reported").await;
    submitted(&fixture.http, "correct-name", "reported-too").await;
    let (_, earlier) = submitted(&fixture.http, "correct-name", "reported-earlier").await;
    submitted(&fixture.http, "correct-note", "reported-note").await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state
                SET blocked_reason='package-changed',blocked_detail='shape-changed'
              WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(earlier.id()).unwrap()],
        )
        .await
        .unwrap();
    let predecessor = published.predecessor();
    let report = |candidate: CompiledRegistry, statements: OpenWorkStatements| {
        let (fixture, predecessor) = (&fixture, &predecessor);
        async move {
            open_proposal_impacts(
                &fixture.database.admin,
                &candidate,
                Some(predecessor.migration_baseline()),
                &fixture.identity,
                &statements,
            )
            .await
            .unwrap()
        }
    };
    let impact = |carried: u64, blocked: &[(&str, u64)]| OpenProposalImpact {
        action_id: "correct-name".to_owned(),
        carried,
        blocked: blocked.iter().map(|(_, count)| count).sum(),
        blocked_by_detail: blocked
            .iter()
            .map(|(detail, count)| ((*detail).to_owned(), *count))
            .collect(),
        evidence_revision_changed: 0,
        review_requests_unsettled: 0,
        dropped_recovery_targets: Vec::new(),
    };
    let state = |mode| BTreeMap::from([("correct-name".to_owned(), stated(mode, None))]);
    assert_eq!(
        report(compile(&guarded(&source)), state(OpenWorkMode::Continue)).await,
        [impact(2, &[])]
    );
    assert_eq!(
        report(compile(&guarded(&source)), state(OpenWorkMode::Resubmit)).await,
        [impact(0, &[("statement-resubmit", 2)])]
    );
    assert_eq!(
        report(compile(&guarded(&source)), OpenWorkStatements::new()).await,
        [impact(0, &[("statement-missing", 2)])]
    );
    assert_eq!(
        report(compile(&source), OpenWorkStatements::new()).await,
        [],
        "an unchanged Action is not reported"
    );
    fixture.finish().await;
}

/// The gauges count what is still frozen under another Action revision,
/// blocked or not, and read zero once the last of it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_prior_revision_gauges_read_zero_once_drained() {
    use tower::ServiceExt;
    let source = registry_source(false);
    let fixture = client_http::ClientFixture::start(compile(&source), claims()).await;
    let (_, first) = submitted(&fixture.http, "correct-name", "draining").await;
    submitted(&fixture.http, "correct-name", "draining-too").await;
    let admin = &fixture.database.admin;
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_submissions
                SET created_at=created_at - interval '1 day' WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(first.id()).unwrap()],
        )
        .await
        .unwrap();
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state
                SET blocked_reason='package-changed',blocked_detail='statement-missing'
              WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(first.id()).unwrap()],
        )
        .await
        .unwrap();
    let scrape = |registry: CompiledRegistry| {
        let pool = fixture.pool.clone();
        async move {
            let response = registry_breg::metrics::metrics_app(
                std::sync::Arc::new(
                    registry_breg::metrics::Metrics::with_pool_for_test(pool)
                        .with_proposal_actions(&registry),
                ),
                registry_platform_config::Posture::Production,
            )
            .oneshot(
                axum::http::Request::builder()
                    .uri("/metrics")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
            let body = axum::body::to_bytes(response.into_body(), 128 * 1024)
                .await
                .unwrap();
            String::from_utf8(body.to_vec()).unwrap()
        }
    };
    let value = |text: &str, family: &str, action: &str| -> f64 {
        let series = format!("{family}{{action=\"{action}\"}} ");
        text.lines()
            .find_map(|line| line.strip_prefix(series.as_str()))
            .unwrap_or_else(|| panic!("{series} is missing: {text}"))
            .parse()
            .unwrap()
    };
    const OPEN: &str = "breg_proposal_prior_revision_open";
    const AGE: &str = "breg_proposal_prior_revision_oldest_age_seconds";

    let current = scrape(compile(&source)).await;
    assert_eq!(value(&current, OPEN, "correct-name"), 0.0);
    assert_eq!(value(&current, AGE, "correct-name"), 0.0);

    let changed = compile(&guarded(&source));
    let behind = scrape(changed.clone()).await;
    assert_eq!(value(&behind, OPEN, "correct-name"), 2.0);
    let age = value(&behind, AGE, "correct-name");
    assert!((86_400.0..90_000.0).contains(&age), "{age}");
    assert_eq!(value(&behind, OPEN, "correct-note"), 0.0);
    assert!(!behind.contains(first.id()), "no label names a Proposal");

    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state
                SET state='cancelled',blocked_reason=NULL,blocked_detail=NULL",
            &[],
        )
        .await
        .unwrap();
    let drained = scrape(changed).await;
    assert_eq!(value(&drained, OPEN, "correct-name"), 0.0);
    assert_eq!(value(&drained, AGE, "correct-name"), 0.0);
    fixture.finish().await;
}

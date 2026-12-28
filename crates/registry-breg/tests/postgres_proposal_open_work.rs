// SPDX-License-Identifier: Apache-2.0
//! The reviewed migration's `openWork` statement for a Proposal Action whose
//! change needs one, and the frozen review authority a carried submission
//! still needs. Activation bookkeeping runs against the verified
//! predecessor archive inside a transaction that rolls back.
#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/action_evidence_provider.rs"]
#[allow(dead_code)]
mod action_evidence_provider;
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
#[path = "support/proposal_commit_evidence.rs"]
#[allow(dead_code)]
mod proposal_commit_evidence;
#[path = "support/proposal_review_authority.rs"]
#[allow(dead_code)]
mod proposal_review_authority;
use carry_fixture::*;

use registry_breg as breg;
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

/// Automatic application reads a guard field under the system grant of the
/// candidate Action. When the candidate no longer reads a field a frozen guard
/// needs, the submission blocks, wherever in the predicate the field stands.
/// A candidate that still reads every one of them carries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frozen_guard_field_outside_the_candidate_read_ceiling_blocks() {
    let on = |when: Value| json!([{"input":"target","when":when}]);
    let note = json!({"field":"note","equals":"Before"});
    let place = json!({"field":"jurisdiction","equals":"zone-a"});
    let other_note = json!({"field":"note","equals":"Other"});
    let neither = [(
        "no field",
        json!([{"input":"target","revision":"unchanged"}]),
    )];
    let one_of_two = [
        ("only the other field", on(place.clone())),
        ("only the note", on(note.clone())),
    ];
    let cases = [
        ("one field", on(note.clone()), &neither[..]),
        (
            "compared with an input",
            on(json!({"not":{"field":"note","equals":{"input":"value"}}})),
            &neither[..],
        ),
        (
            "under allOf",
            on(json!({"allOf":[note.clone(),place.clone()]})),
            &one_of_two[..],
        ),
        (
            "under anyOf",
            on(json!({"anyOf":[other_note.clone(),place.clone()]})),
            &one_of_two[..],
        ),
        (
            "under not inside allOf",
            on(json!({"allOf":[place.clone(),{"not":other_note}]})),
            &one_of_two[..],
        ),
        (
            "in two guards",
            json!([{"input":"target","when":note.clone()},{"input":"target","when":place.clone()}]),
            &one_of_two[..],
        ),
    ];
    let guarded_by = |guards: &Value| {
        let mut source = registry_source(true);
        source["actions"]["correct-name"]["commitGuards"]["targets"] = guards.clone();
        source
    };
    let reads_both = guarded_by(&on(json!({"anyOf":[note,place]})));
    for (shape, frozen, candidates) in cases {
        let (fixture, published) = proposal_activation::start_over_published_package(
            &guarded_by(&frozen),
            claims(),
            |mutations| mutations,
            None,
        )
        .await;
        let (_, submitted) = submitted(&fixture.http, "correct-name", "ceiling").await;
        let predecessor = published.predecessor();
        let continued = || stated(OpenWorkMode::Continue, None);
        for (reads, guards) in candidates {
            assert_eq!(
                classify(
                    &fixture,
                    &predecessor,
                    &compile(&guarded_by(guards)),
                    continued(),
                    submitted.id()
                )
                .await,
                blocked("outside-ceiling"),
                "frozen {shape}, candidate reads {reads}"
            );
        }
        assert_eq!(
            classify(
                &fixture,
                &predecessor,
                &compile(&reads_both),
                continued(),
                submitted.id()
            )
            .await,
            CARRIED,
            "frozen {shape}, candidate reads both fields"
        );
        fixture.finish().await;
    }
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

/// A `correct-name` whose commit Evidence must answer its `expected` input.
fn evidence_compares_an_input() -> Value {
    let mut source = proposal_commit_evidence::project_source(false);
    let action = &mut source["actions"]["correct-name"];
    action["inputs"].as_array_mut().unwrap().push(json!(
        {"id":"expected","type":"boolean","required":true,"classification":"internal"}
    ));
    action["commitGuards"]["targets"] = json!([{"input":"target","revision":"unchanged"}]);
    action["commitGuards"]["evidence"][0]["when"] =
        json!({"output":"active","equals":{"input":"expected"}});
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("expected"));
    source
}

/// Store the submission as Submit froze it before it recorded which inputs
/// its commit Evidence compares as timestamps.
async fn forget_evidence_timestamp_inputs(fixture: &client_http::ClientFixture, id: &str) {
    let id = uuid::Uuid::parse_str(id).unwrap();
    let admin = &fixture.database.admin;
    let mut snapshot: Value = admin
        .query_one(
            "SELECT snapshot FROM registry_internal.registry_proposal_submissions
              WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    snapshot["applicationPreconditions"]
        .as_object_mut()
        .unwrap()
        .remove("evidenceTimestampInputs")
        .expect("Submit records the Evidence timestamp inputs");
    let digest = effect_digest(&snapshot, id, "correct-name");
    snapshot["effectDigest"] = json!(digest);
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_submissions
                SET effect_digest=$2,snapshot=$3 WHERE proposal_id=$1",
            &[&id, &digest, &snapshot],
        )
        .await
        .unwrap();
}

/// A submission frozen before Submit recorded its Evidence timestamp inputs
/// reads them from the active Action, so activation blocks it once an input
/// its commit Evidence compares changed type or is gone. With the input
/// unchanged it carries and applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frozen_evidence_rule_without_timestamp_inputs_blocks_when_its_input_changed() {
    use proposal_commit_evidence::{compile_source, ProposalCommitEvidenceHarness, FARMER_NUMBER};
    let source = evidence_compares_an_input();
    let provider = action_evidence_provider::EvidenceProvider::start().await;
    let evidence = provider.client();
    let with_evidence = |mutations: registry_breg::postgres::PostgresRecordMutationService| {
        mutations.with_evidence_evaluator(std::sync::Arc::new(
            registry_breg::action_evidence::ActionEvidenceEvaluator::new(evidence.clone()),
        ))
    };
    let packaged = |source: &Value| {
        let mut source = source.clone();
        let contracts = proposal_commit_evidence::farmer_contracts_asset();
        source["x-fixture-assets"] =
            json!({contracts.path: String::from_utf8(contracts.bytes).unwrap()});
        source
    };
    let (fixture, published) = proposal_activation::start_over_published_package(
        &packaged(&source),
        claims(),
        with_evidence,
        None,
    )
    .await;
    let mut harness = ProposalCommitEvidenceHarness {
        fixture,
        provider,
        expected_outage_status: registry_breg_client::BRegProposalStatus::Processing,
    };
    let (draft, _) = harness
        .create_and_start_with(FARMER_NUMBER, "evidence", json!({"expected":true}))
        .await;
    let submitted = harness.submit(&draft, "evidence-submit").await.unwrap();

    // The candidate's own rule no longer reads `expected`; the frozen one does.
    let mut retyped = source.clone();
    let action = &mut retyped["actions"]["correct-name"];
    action["commitGuards"]["evidence"][0]["when"] = json!({"output":"active","equals":true});
    action["inputs"][2] = json!({"id":"expected","type":"string","required":true,
        "maximumLength":8,"classification":"internal"});
    let mut removed = retyped.clone();
    removed["actions"]["correct-name"]["inputs"]
        .as_array_mut()
        .unwrap()
        .pop();
    removed["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"] =
        json!(["target", "value"]);
    let candidates = [
        ("retyped", compile_source(retyped)),
        ("removed", compile_source(removed)),
    ];
    let predecessor = published.predecessor();
    let continued = || stated(OpenWorkMode::Continue, None);
    let (fixture, id) = (&harness.fixture, submitted.id());
    for (change, candidate) in &candidates {
        assert_eq!(
            classify(fixture, &predecessor, candidate, continued(), id).await,
            CARRIED,
            "{change}: the submission holds its own timestamp inputs"
        );
    }
    forget_evidence_timestamp_inputs(fixture, id).await;
    for (change, candidate) in &candidates {
        assert_eq!(
            classify(fixture, &predecessor, candidate, continued(), id).await,
            blocked("evidence-input-changed"),
            "{change}: the active Action no longer answers as at Submit"
        );
    }

    let successor =
        proposal_activation::stating(&packaged(&guarded(&source)), "correct-name", "continue");
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        fixture,
        &fixture.registry,
        &fixture.identity,
        &predecessor,
        &successor,
    )
    .await;
    assert_ne!(
        revision(&fixture.registry, "correct-name"),
        revision(package.registry(), "correct-name"),
        "the submission is carried, not frozen under the active revision"
    );
    harness.fixture = client_http::ClientFixture::from_activated_with_mutations(
        harness.fixture.database,
        package.registry().clone(),
        active,
        claims(),
        with_evidence,
    )
    .await;
    let client = &harness.fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let carried = client
        .get_proposal(&get, submitted.id())
        .await
        .unwrap()
        .value;
    assert_eq!(carried.blocked_reason(), None);
    assert_eq!(harness.provider.calls(), 0);
    let applied = harness
        .apply_once(&carried, "evidence-apply")
        .await
        .unwrap();
    assert_eq!(
        applied.state(),
        registry_breg_client::BRegProposalState::Applied
    );
    assert_eq!(
        harness.provider.calls(),
        1,
        "Apply verified the frozen rule"
    );
    harness.fixture.finish().await;
}

/// An approved Proposal whose Evidence moved to a configuration revision this
/// package does not name is held for staff: nothing is written, the approval
/// stands, the hooks hear once, and a retry asks again to the same end. The
/// activation that adopts the revision lifts the hold, and it applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_evidence_change_holds_an_approved_proposal_until_a_package_adopts_it() {
    evidence_change(true, true).await;
}

/// The same for a Proposal an official applies: the block, its reason and its
/// event are recorded, and the official applies it after the adoption.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_evidence_change_holds_a_manual_apply_until_a_package_adopts_it() {
    evidence_change(false, true).await;
}

/// A held Proposal never waits for a retry that cannot succeed: when the next
/// package no longer asks what was approved, activation closes its application
/// work and blocks it for a new submission, and nothing applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_that_no_longer_fits_closes_the_held_application() {
    evidence_change(true, false).await;
    evidence_change(false, false).await;
}

/// Approve a Proposal, let Evidence move to revision 2 while the package names
/// revision 1, and activate a successor that names revision 2 or, when it does
/// not fit, no longer asks for the Evidence at all.
async fn evidence_change(automatic: bool, fits: bool) {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};
    use registry_breg_client::BRegProposalState;
    let policy =
        json!({"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    let mut source = proposal_commit_evidence::project_source(automatic);
    source["reviewAuthorities"] =
        json!({"local-review":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    source["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({
        "type":"required","authority":"local-review","source":"proposal-test","policy":policy
    });
    let authority =
        proposal_review_authority::LocalAuthority::start(serde_json::from_value(policy).unwrap())
            .await;
    let provider = action_evidence_provider::EvidenceProvider::start().await;
    let evidence = provider.client();
    let configured = |mutations: registry_breg::postgres::PostgresRecordMutationService| {
        mutations
            .with_review_result_source(authority.registry.clone())
            .with_evidence_evaluator(std::sync::Arc::new(
                registry_breg::action_evidence::ActionEvidenceEvaluator::new(evidence.clone()),
            ))
    };
    let packaged = |revision: char| {
        let contracts = proposal_commit_evidence::farmer_contracts_asset();
        let text = String::from_utf8(contracts.bytes)
            .unwrap()
            .replace(&"1".repeat(64), &revision.to_string().repeat(64));
        let mut source = source.clone();
        source["x-fixture-assets"] = json!({contracts.path: text});
        source
    };
    let (fixture, published) = proposal_activation::start_over_published_package(
        &packaged('1'),
        claims(),
        configured,
        None,
    )
    .await;
    let mut harness = ProposalCommitEvidenceHarness {
        fixture,
        provider,
        expected_outage_status: registry_breg_client::BRegProposalStatus::Approved,
    };
    let (draft, target) = harness.create_and_start(FARMER_NUMBER, "adopted").await;
    assert_eq!(
        draft.first_submitted_at(),
        None,
        "a draft was not submitted yet"
    );
    let submitted = harness.submit(&draft, "adopted-submit").await.unwrap();
    for _ in 0..2 {
        assert!(
            registry_breg::review_store::run_review_authority_once_for_test(
                &harness.fixture.pool,
                &authority.registry,
                &harness.fixture.mutations,
            )
            .await
            .unwrap()
        );
    }

    // Evidence signs revision 2 while the package names revision 1.
    harness.provider.mode("revision");
    let before = harness.proposal_state(submitted.id()).await;
    if automatic {
        assert!(harness.run_automatic_once().await);
        harness
            .assert_blocked_evidence_not_accepted(&submitted, &target, 1, 1)
            .await;
    } else {
        let approved = harness.read_proposal(&submitted).await;
        assert_eq!(approved.blocked_reason(), None);
        assert_eq!(
            harness.apply_over_http(&approved, "adopted-apply").await.0,
            503
        );
        let held = harness
            .assert_manual_held_for_retry(&submitted, &target, &before)
            .await;
        // Applying again asks again, to the same end and with no second event.
        assert_eq!(harness.apply_over_http(&held, "adopted-again").await.0, 503);
        harness
            .assert_manual_held_for_retry(&submitted, &target, &before)
            .await;
    }
    let asked = harness.provider.calls();
    assert_eq!(asked, if automatic { 1 } else { 2 });
    let held = harness.proposal_state(submitted.id()).await;
    assert_eq!(held.blocked_reason, None, "the submission stays approved");
    assert_eq!(held.workflow_revision, before.workflow_revision + 1);
    let events = blocked_events(&harness.fixture, submitted.id()).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let data = &events[0]["data"];
    assert_eq!(data["authorityKind"], "system", "{data}");
    assert_eq!(data["turn"], "official", "{data}");
    assert_eq!(data["revision"], held.workflow_revision, "{data}");

    let mut successor = packaged('2');
    if !fits {
        successor["actions"]["correct-name"]
            .as_object_mut()
            .unwrap()
            .remove("commitGuards");
    }
    let successor = proposal_activation::stating(&successor, "correct-name", "continue");
    let predecessor = published.predecessor();
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        &harness.fixture,
        &harness.fixture.registry,
        &harness.fixture.identity,
        &predecessor,
        &successor,
    )
    .await;
    harness.fixture = client_http::ClientFixture::from_activated_with_mutations(
        harness.fixture.database,
        package.registry().clone(),
        active,
        claims(),
        configured,
    )
    .await;
    // A link from before the activation names the contract it replaced.
    let client = &harness.fixture.http.client;
    let contract = client.registry_contract(Some("clerk")).await.unwrap().value;
    let get = contract.select_proposal_get("clerk").unwrap();
    let after = client
        .get_proposal(&get, submitted.id())
        .await
        .unwrap()
        .value;
    assert_eq!(after.submission_version(), submitted.submission_version());
    if !fits {
        assert_eq!(after.blocked_reason(), Some("package-changed"));
        assert!(
            after
                .link("rebase")
                .unwrap()
                .availability()
                .unwrap()
                .available
        );
        if automatic {
            assert_eq!(harness.application_job(&submitted).await.state, "cancelled");
        } else {
            let (status, problem) = harness.apply_over_http(&after, "adopted-late").await;
            assert!((400..500).contains(&status), "{problem}");
        }
        assert!(!harness.run_automatic_once().await);
        assert_eq!(harness.provider.calls(), asked, "nothing asks Evidence");
        assert_eq!(harness.application_count(submitted.id()).await, 0);
        assert_eq!(
            blocked_events(&harness.fixture, submitted.id()).await.len(),
            2,
            "the activation tells the hooks what the block is now"
        );
        harness.fixture.finish().await;
        return;
    }
    assert_eq!(after.blocked_reason(), None);
    assert_eq!(after.effect_digest(), submitted.effect_digest());
    if automatic {
        let job = harness.application_job(&submitted).await;
        assert_eq!(
            job.state, "queued",
            "the activation adopts what it waited for"
        );
        assert_eq!(job.last_error_code, None);
        assert!(harness.run_automatic_once().await);
    } else {
        harness.apply_once(&after, "adopted-late").await.unwrap();
    }
    assert_eq!(
        harness.read_proposal(&after).await.state(),
        BRegProposalState::Applied
    );
    assert_eq!(harness.application_count(submitted.id()).await, 1);
    assert_eq!(harness.total_evidence_use_count().await, 1);
    assert!(!harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), asked + 1);
    assert_eq!(
        blocked_events(&harness.fixture, submitted.id()).await.len(),
        1
    );
    harness.fixture.finish().await;
}

/// The `proposal.blocked` envelopes the outbox holds for one Proposal.
async fn blocked_events(fixture: &client_http::ClientFixture, id: &str) -> Vec<Value> {
    fixture
        .database
        .admin
        .query(
            "SELECT payload FROM registry_internal.registry_outbox
              WHERE event_type='proposal.blocked' ORDER BY record_revision",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| serde_json::from_slice::<Value>(&row.get::<_, Vec<u8>>(0)).unwrap())
        .filter(|event| event["data"]["proposalId"] == id)
        .collect()
}

/// A submission frozen under a guard evaluation this release does not run
/// blocks at activation, whether its Action changed or not: no release can
/// decide it as it was decided at Submit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_submission_under_an_unlisted_evaluation_contract_blocks() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, listed) = submitted(&fixture.http, "correct-name", "listed").await;
    let predecessor = published.predecessor();
    let candidates = [compile(&source), compile(&guarded(&source))];
    let continued = || stated(OpenWorkMode::Continue, None);
    for candidate in &candidates {
        let (reason, detail, _) =
            classify(&fixture, &predecessor, candidate, continued(), listed.id()).await;
        assert_eq!(
            (reason, detail),
            (None, None),
            "a listed contract continues"
        );
    }
    for contract in [None, Some(json!(2)), Some(json!("1"))] {
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_submissions
                    SET snapshot=(snapshot-'evaluationContract')
                        || jsonb_strip_nulls(jsonb_build_object('evaluationContract',$2::jsonb))
                  WHERE proposal_id=$1",
                &[&uuid::Uuid::parse_str(listed.id()).unwrap(), &contract],
            )
            .await
            .unwrap();
        for candidate in &candidates {
            assert_eq!(
                classify(&fixture, &predecessor, candidate, continued(), listed.id()).await,
                blocked("evaluation-contract-retired"),
                "{contract:?}"
            );
        }
    }
    fixture.finish().await;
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
/// changed Action as continuing or blocked, and leaves out an Action with
/// nothing to say and a Proposal an earlier activation already blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_open_proposal_report_counts_continuing_and_blocked_submissions() {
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
    let oldest: chrono::DateTime<chrono::Utc> = fixture
        .database
        .admin
        .query_one(
            "SELECT min(p.created_at)
               FROM registry_internal.registry_proposal_submissions p
               JOIN registry_internal.registry_proposal_state s USING(action_id,proposal_id)
              WHERE s.action_id='correct-name' AND s.blocked_reason IS NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let impact = |continues: u64, blocked: &[(&str, u64)]| OpenProposalImpact {
        action_id: "correct-name".to_owned(),
        closed_to_new_work: false,
        continues,
        blocked: blocked.iter().map(|(_, count)| count).sum(),
        oldest_blocked_at: (!blocked.is_empty()).then_some(oldest),
        blocked_by_detail: blocked
            .iter()
            .map(|(detail, count)| ((*detail).to_owned(), *count))
            .collect(),
        review_requests_unsettled: 0,
        may_be_blocked: 0,
        may_be_blocked_by_record_type: Default::default(),
        additional_forms_changed: 0,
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
    let mut closed = guarded(&source);
    closed["accessProfiles"]["clerk"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .retain(|grant| grant["action"] != "correct-name");
    assert_eq!(
        report(compile(&closed), state(OpenWorkMode::Resubmit)).await,
        [OpenProposalImpact {
            closed_to_new_work: true,
            ..impact(0, &[("statement-resubmit", 2)])
        }],
        "the report says that nobody can Rebase what it blocks"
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

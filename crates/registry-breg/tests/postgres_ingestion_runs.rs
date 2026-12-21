// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use client_http::ClientHttp;
use postgres_harness::TestDatabase;
use registry_breg::api::{
    authenticated_router, router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture,
    VerifiedClaimValue, VerifiedRequestClaims,
};
use registry_breg::audit::RegistryAudit;
use registry_breg::auth::{AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::{parse_module_json, parse_project_json};
use registry_breg::cursor::CursorCodec;
use registry_breg::field_encryption::{FieldEncryptionProvider, FieldEncryptionService};
use registry_breg::import_authority::{
    ImportAuthority, ImportAuthorityOpenRequest, ImportAuthorityOperatorService,
    ImportAuthorityStatus, DEFAULT_IMPORT_AUTHORITY_WINDOW,
};
use registry_breg::mutation::MutationFaultPoint;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, ExpectedManagedCatalog,
    PostgresRecordMutationService, PostgresRecordReadService, RegistryLockKey,
    RegistryStateTestIdentity,
};
use registry_breg_client::{
    BRegAccessReason, BRegBatchBuilder, BRegBatchOperation, BRegCreateRequest, BRegIdempotencyKey,
    BRegIngestionChunk, BRegIngestionRunRequest, BRegIngestionRunStatus, BaseRegistryClientError,
    BREG_INGESTION_CHUNK_ALGORITHM_VERSION,
};
use registry_platform_audit::{derive_principal_pseudonym, AuditProfile};
use registry_platform_config::{SecretProvider, SecretReference, SecretResolver};
use registry_platform_oidc::call_context::{
    CallContextCall, CallContextFunction, CallContextPerson, CallContextSigner,
    CallContextSigningInput, CallContextVerifier, TXN_TOKEN_HEADER,
};
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{
    access_token_test_key, assert_json_absent_strings, fixtures, jwks_from_private_jwk,
    oidc_verifier_config, sign_ed25519_compact_jwt_with_key,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::Service as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const PRINCIPAL: &str = "ingestion-principal-must-not-enter-audit";
const OTHER_PRINCIPAL: &str = "ingestion-other-principal";
const RECORD_CANARY: &str = "ingestion-record-value-must-not-enter-run-rows";
const PACKAGE_ID: &str = "ingestion-registry";
const PACKAGE_REVISION: &str = "package-ingestion-1";

/// The SDK accepts the runtime's creation checkpoint only when it echoes the
/// whole announcement, then accepts the terminal checkpoint only when its
/// committed totals and prefix digest close that announcement exactly. The
/// receipt GET returns the same committed Batch through the public SDK.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_validates_real_run_creation_and_completion_checkpoints() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("client-checkpoints", 5);
    let chunks = plan_chunks(&items, 3);
    let package_revision = registry_breg::postgres::test_package_digest(PACKAGE_REVISION);
    let request = BRegIngestionRunRequest::builder()
        .operation(BRegBatchOperation::Create)
        .profile("operator")
        .unwrap()
        .package_revision(&package_revision)
        .unwrap()
        .schema_fingerprint(&harness.identity.schema_fingerprint)
        .unwrap()
        .input_digest(&chunks.input_digest)
        .unwrap()
        .input_length(u64::try_from(chunks.input_length).unwrap())
        .item_count(u64::try_from(chunks.item_count).unwrap())
        .unwrap()
        .chunk_count(u64::try_from(chunks.chunk_count).unwrap())
        .unwrap()
        .chunk_algorithm_version(BREG_INGESTION_CHUNK_ALGORITHM_VERSION)
        .unwrap()
        .build()
        .unwrap();
    let http = ClientHttp::start(harness.app.clone(), claims).await;

    let created = http
        .client
        .create_ingestion_run("widgets", &request)
        .await
        .expect("the SDK accepts the runtime's exact creation checkpoint")
        .value;
    assert_eq!(created.status(), BRegIngestionRunStatus::Open);
    assert!(!created.complete());
    assert_eq!(created.operation(), BRegBatchOperation::Create);
    assert_eq!(created.profile_id(), "operator");
    assert_eq!(created.package_revision(), package_revision);
    assert_eq!(
        created.schema_fingerprint(),
        harness.identity.schema_fingerprint
    );
    assert_eq!(created.input_digest(), chunks.input_digest);
    assert_eq!(created.input_length(), chunks.input_length as u64);
    assert_eq!(created.item_count(), chunks.item_count as u64);
    assert_eq!(created.chunk_count(), chunks.chunk_count as u64);
    assert_eq!(
        created.chunk_algorithm_version(),
        BREG_INGESTION_CHUNK_ALGORITHM_VERSION
    );
    assert_eq!(created.next_chunk_index(), 0);
    assert_eq!(created.committed_items(), 0);
    assert_eq!(created.committed_prefix_digest(), hex_digest(&[]));
    assert!(created.last_attempt().is_none());

    let run_id = created.run_id();
    let mut completed = None;
    for index in 0..chunks.starts.len() {
        let chunk = BRegIngestionChunk::new(
            index as u64,
            chunks.items[chunks.starts[index]..chunks.ends[index]].to_vec(),
            chunks.prefix_digests[index].clone(),
        )
        .unwrap();
        let submission = http
            .client
            .submit_ingestion_chunk("widgets", run_id, &chunk, "operator")
            .await
            .expect("the SDK accepts the runtime's next exact checkpoint")
            .value;
        completed = Some(submission);
    }
    let submitted = completed.expect("the plan carries a terminal chunk");
    let completed = submitted.run();
    assert_eq!(completed.status(), BRegIngestionRunStatus::Complete);
    assert!(completed.complete());
    assert_eq!(completed.next_chunk_index(), completed.chunk_count());
    assert_eq!(completed.committed_items(), completed.item_count());
    assert_eq!(
        completed.committed_prefix_digest(),
        completed.input_digest()
    );

    let receipt = submitted.receipt();
    let fetched = http
        .client
        .ingestion_chunk_receipt("widgets", run_id, receipt.chunk_index(), "operator")
        .await
        .expect("the SDK decodes the runtime's bare receipt GET")
        .value;
    assert_eq!(fetched.chunk_index(), receipt.chunk_index());
    assert_eq!(fetched.digest(), receipt.digest());
    assert_eq!(fetched.batch(), receipt.batch());
    let batch = serde_json::to_value(fetched.batch()).expect("serialize the decoded Batch");
    assert_eq!(batch["results"][0]["record"]["revisionId"], "1");
    assert!(batch["results"][0]["record"]["domainData"].is_object());

    drop(http);
    harness.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingestion_run_journey_commits_resumes_and_replays_without_duplicates() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items: Vec<Value> = (0..5)
        .map(|index| {
            json!({"operation":"create", "data": {
                "jurisdiction": "zone-a",
                "label": format!("{RECORD_CANARY}-{index}"),
                "quantity": index
            }})
        })
        .collect();
    let chunks = plan_chunks(&items, 3);

    let created = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &claims,
            harness.run_body("create", &chunks),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let run = body_json(created).await["run"].clone();
    assert_eq!(run["recordType"], "widget");
    assert!(run.get("entityId").is_none());
    assert_eq!(run["status"], "open");
    assert_eq!(run["complete"], false);
    assert_eq!(run["nextChunkIndex"], 0);
    assert_eq!(run["committedItems"], 0);
    assert_eq!(run["itemCount"], 5);
    assert_eq!(run["chunkCount"], 2);
    assert_eq!(run["maximumItems"], 3);
    assert_eq!(
        run["chunkAlgorithmVersion"],
        "greedy-canonical-http-batch-v1"
    );
    assert_eq!(run["lastAttempt"], Value::Null);
    let run_id = run["runId"].as_str().expect("run id").to_owned();

    let first = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_body = body_json(first).await;
    assert_eq!(first_body["run"]["nextChunkIndex"], 1);
    assert_eq!(first_body["run"]["committedItems"], 3);
    assert_eq!(first_body["run"]["complete"], false);
    assert_eq!(first_body["receipt"]["chunkIndex"], 0);
    assert_eq!(first_body["receipt"]["replayed"], false);
    assert_eq!(first_body["receipt"]["digest"], chunks.digests[0]);
    assert_eq!(
        first_body["receipt"]["batch"]["results"]
            .as_array()
            .expect("receipt results")
            .len(),
        3
    );

    // A restarted process resumes from the stored checkpoint alone: the new
    // router shares only the database with the one that committed chunk 0.
    let resumed = harness.restart(None).await;
    let second = resumed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = body_json(second).await;
    assert_eq!(second_body["run"]["status"], "complete");
    assert_eq!(second_body["run"]["complete"], true);
    assert_eq!(second_body["run"]["committedItems"], 5);
    assert_eq!(second_body["run"]["nextChunkIndex"], 2);
    assert_eq!(second_body["receipt"]["replayed"], false);

    let durable = durable_widget_count(&harness).await;
    assert_eq!(durable, 5, "every announced item is committed exactly once");

    // Resubmitting the exact final chunk answers with the original receipt
    // and mutates nothing.
    let replay = resumed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    let replay_body = body_json(replay).await;
    assert_eq!(replay_body["receipt"]["replayed"], true);
    assert_eq!(
        replay_body["receipt"]["batch"],
        second_body["receipt"]["batch"]
    );
    assert_eq!(durable_widget_count(&harness).await, 5);

    // The receipt-recovery endpoint returns the same stored receipt.
    let recovered = resumed
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(recovered.status(), StatusCode::OK);
    let recovered_body = body_json(recovered).await;
    assert_eq!(recovered_body["chunkIndex"], 0);
    assert_eq!(recovered_body["digest"], chunks.digests[0]);
    assert_eq!(recovered_body["replayed"], true);
    assert_eq!(
        recovered_body["batch"]["results"]
            .as_array()
            .expect("results")
            .len(),
        3
    );

    // A completed run refuses further chunks.
    let refused = resumed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            json!({"chunkIndex": 2, "items": [
                {"operation":"create", "data": {"jurisdiction": "zone-a", "label": "post-completion", "quantity": 1}
            }], "digest": zero_digest(), "prefixDigest": zero_digest()}),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.run-not-open");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn event_inventory_faults_are_unavailable_for_direct_and_ingestion_writes() {
    let registry = Arc::new(compiled_registry_with_created_webhook());
    let harness = IngestionHarness::from_registry(registry.clone()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("inventory-fault", 1), 1);
    let run_id = harness.create_run(&claims, &chunks).await;

    // Build a process surface over the valid installed package identity but
    // with one changed serialized delivery member. Normal package activation
    // admits only the compiler output; this injected surface proves a runtime
    // inconsistency remains a service fault on direct and ingestion writes.
    let mut altered = serde_json::to_value(&*registry).expect("compiled registry serializes");
    altered["eventDeliveryInventory"]["deliveries"][0]["classificationCeiling"] = json!("internal");
    let altered =
        Arc::new(serde_json::from_value(altered).expect("changed delivery inventory deserializes"));
    let faulted = harness
        .build_surface(altered, harness.identity.clone(), None, None)
        .await;

    let direct = send(
        &faulted.app,
        Method::POST,
        "/v1/records/widgets",
        Some(claims.clone()),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "inventory-fault-direct-create"),
        ],
        serde_json::to_vec(&json!({"data": {
            "jurisdiction": "zone-a",
            "label": "inventory-fault-direct",
            "quantity": 1
        }}))
        .expect("direct body serializes"),
    )
    .await;
    assert_eq!(direct.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(direct).await["code"], "service.unavailable");

    let chunk = faulted
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(chunk.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(chunk).await["code"], "service.unavailable");

    assert_eq!(durable_widget_count(&harness).await, 0);
    let durable = harness
        .database
        .admin
        .query_one(
            "SELECT
                 (SELECT count(*) FROM registry_internal.registry_revisions
                   WHERE entity_id = 'widget'),
                 (SELECT count(*) FROM registry_internal.registry_outbox),
                 (SELECT count(*) FROM registry_internal.registry_ingestion_run_chunks
                   WHERE run_id = $1),
                 (SELECT committed_items FROM registry_internal.registry_ingestion_runs
                   WHERE run_id = $1),
                 (SELECT next_chunk_index FROM registry_internal.registry_ingestion_runs
                   WHERE run_id = $1)",
            &[&Uuid::parse_str(&run_id).expect("run id parses")],
        )
        .await
        .expect("durable mutation state is inspectable");
    assert_eq!(durable.get::<_, i64>(0), 0, "no revision was written");
    assert_eq!(durable.get::<_, i64>(1), 0, "no event was captured");
    assert_eq!(durable.get::<_, i64>(2), 0, "no chunk receipt was written");
    assert_eq!(durable.get::<_, i64>(3), 0, "no item was committed");
    assert_eq!(durable.get::<_, i64>(4), 0, "the checkpoint did not move");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_chunk_response_replays_original_receipt_without_duplicate_mutation() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items: Vec<Value> = (0..5)
        .map(|index| {
            json!({"operation":"create", "data": {
                "jurisdiction": "zone-a",
                "label": format!("{RECORD_CANARY}-faulted-{index}"),
                "quantity": index
            }})
        })
        .collect();
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;

    // The commit lands and the response is lost: the client sees an outage.
    let faulted = harness
        .restart(Some(MutationFaultPoint::AfterCommitBeforeResponseRelease))
        .await;
    let lost = faulted
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(lost.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(durable_widget_count(&harness).await, 3);

    // The same client rereads the file and resubmits the exact chunk.
    let recovered = harness.restart(None).await;
    let replay = recovered
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    let replay_body = body_json(replay).await;
    assert_eq!(replay_body["receipt"]["replayed"], true);
    assert_eq!(replay_body["receipt"]["chunkIndex"], 0);
    assert_eq!(durable_widget_count(&harness).await, 3);
    assert_eq!(
        replay_body["run"]["committedItems"], 3,
        "the lost-response recovery advances the checkpoint exactly once"
    );

    // The run still finishes from the recovered checkpoint.
    let finish = recovered
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(finish.status(), StatusCode::OK);
    assert_eq!(body_json(finish).await["run"]["complete"], true);
    assert_eq!(durable_widget_count(&harness).await, 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn divergent_chunk_submissions_are_refused_without_moving_the_checkpoint() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items: Vec<Value> = (0..5)
        .map(|index| {
            json!({"operation":"create", "data": {
                "jurisdiction": "zone-a",
                "label": format!("{RECORD_CANARY}-diverge-{index}"),
                "quantity": index
            }})
        })
        .collect();
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let uri = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks");

    // Skipping ahead past the next expected chunk is a mismatch.
    let ahead = harness
        .post_json(&uri, &claims, chunk_body(&chunks, 1))
        .await;
    assert_eq!(ahead.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(ahead).await["code"], "ingestion.chunk-mismatch");

    // Item bytes that do not hash to the announced digest are a mismatch.
    let mut swapped = chunk_body(&chunks, 0);
    swapped["items"][0]["data"]["label"] = json!(format!("{RECORD_CANARY}-swapped"));
    let mismatch = harness.post_json(&uri, &claims, swapped).await;
    assert_eq!(mismatch.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(mismatch).await["code"],
        "ingestion.chunk-mismatch"
    );

    // An item no chunk operation admits is an invalid request.
    let invalid = harness
        .post_json(
            &uri,
            &claims,
            json!({"chunkIndex": 0, "items": [{"operation":"upsert","data":{}}], "digest": zero_digest(), "prefixDigest": zero_digest()}),
        )
        .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    // The checkpoint has not moved under any refusal.
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(run["nextChunkIndex"], 0);
    assert_eq!(run["committedItems"], 0);
    assert_eq!(run["lastAttempt"]["outcome"], "chunkMismatch");

    // The exact chunk still commits after the refusals.
    let accepted = harness
        .post_json(&uri, &claims, chunk_body(&chunks, 0))
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);

    // Committing past the announced item total is a mismatch: the remaining
    // chunk may not carry more items than the run announced in total.
    let mut overrun = chunk_body(&chunks, 1);
    overrun["items"]
        .as_array_mut()
        .expect("items")
        .push(json!({"operation":"create", "data": {
            "jurisdiction": "zone-a", "label": format!("{RECORD_CANARY}-overrun"), "quantity": 9
        }}));
    overrun["digest"] = json!(chunk_digest(overrun["items"].as_array().expect("items")));
    let exceeded = harness.post_json(&uri, &claims, overrun).await;
    assert_eq!(exceeded.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(exceeded).await["code"],
        "ingestion.chunk-mismatch"
    );

    // Replaying a committed chunk index with different bytes is a mismatch.
    let mut divergent = chunk_body(&chunks, 0);
    divergent["items"][1]["data"]["label"] = json!(format!("{RECORD_CANARY}-rewritten"));
    divergent["digest"] = json!(chunk_digest(divergent["items"].as_array().expect("items")));
    let rewritten = harness.post_json(&uri, &claims, divergent).await;
    assert_eq!(rewritten.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(rewritten).await["code"],
        "ingestion.chunk-mismatch"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_access_is_creator_scoped_and_possession_grants_nothing() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let other = operator_claims(OTHER_PRINCIPAL, "zone-a");
    let items = announce_items("scoped", 1);
    let chunks = plan_chunks(&items, 1);
    let run_id = harness.create_run(&claims, &chunks).await;

    let foreign_read = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{}", run_id),
            &other,
        )
        .await;
    assert_eq!(foreign_read.status(), StatusCode::NOT_FOUND);

    let foreign_chunk = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &other,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(foreign_chunk.status(), StatusCode::NOT_FOUND);

    let foreign_receipt = harness
        .get_json(
            &format!(
                "/v1/records/widgets/ingestion-runs/{}/chunks/0/receipt",
                run_id
            ),
            &other,
        )
        .await;
    assert_eq!(foreign_receipt.status(), StatusCode::NOT_FOUND);

    let foreign_cancel = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{}/cancel", run_id),
            &other,
        )
        .await;
    assert_eq!(foreign_cancel.status(), StatusCode::NOT_FOUND);

    // Another principal still creates and lists their own runs.
    let own = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &other,
            harness.run_body(
                "create",
                &plan_chunks(&announce_items("scoped-other", 1), 1),
            ),
        )
        .await;
    assert_eq!(own.status(), StatusCode::CREATED);

    let listed = harness
        .get_json("/v1/records/widgets/ingestion-runs", &claims)
        .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed = body_json(listed).await;
    let runs = listed["runs"].as_array().expect("runs");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["runId"], run_id.as_str());
    assert_eq!(listed["hasMore"], false);

    // A caller whose profile only reads cannot create a run at all.
    let reader = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &reader_claims(),
            harness.run_body("create", &chunks),
        )
        .await;
    assert_ne!(reader.status(), StatusCode::CREATED);
}

/// A run records its creator under the issuer that verified the creator's
/// token. The same subject verified by another issuer neither reads, lists,
/// continues nor cancels it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_records_its_creator_under_the_issuer_that_verified_it() {
    const FIRST_ISSUER: &str = "https://first-issuer.example";
    const SECOND_ISSUER: &str = "https://second-issuer.example";
    let harness = IngestionHarness::create().await;
    let under_first = operator_claims(PRINCIPAL, "zone-a")
        .with_caller_issuer(FIRST_ISSUER)
        .expect("the issuer is bounded");
    let under_second = operator_claims(PRINCIPAL, "zone-a")
        .with_caller_issuer(SECOND_ISSUER)
        .expect("the issuer is bounded");
    let chunks = plan_chunks(&announce_items("issuer-scoped", 1), 1);
    let run_id = harness.create_run(&under_first, &chunks).await;
    let run_path = format!("/v1/records/widgets/ingestion-runs/{run_id}");

    let foreign_read = harness.get_json(&run_path, &under_second).await;
    assert_eq!(foreign_read.status(), StatusCode::NOT_FOUND);
    let foreign_chunk = harness
        .post_json(
            &format!("{run_path}/chunks"),
            &under_second,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(foreign_chunk.status(), StatusCode::NOT_FOUND);
    let foreign_cancel = harness
        .post_empty(&format!("{run_path}/cancel"), &under_second)
        .await;
    assert_eq!(foreign_cancel.status(), StatusCode::NOT_FOUND);
    let foreign_list = harness
        .get_json("/v1/records/widgets/ingestion-runs", &under_second)
        .await;
    assert_eq!(foreign_list.status(), StatusCode::OK);
    let foreign_list = body_json(foreign_list).await;
    assert_eq!(foreign_list["runs"].as_array().expect("runs").len(), 0);

    let own_read = harness.get_json(&run_path, &under_first).await;
    assert_eq!(own_read.status(), StatusCode::OK);
    let own_list = harness
        .get_json("/v1/records/widgets/ingestion-runs", &under_first)
        .await;
    let own_list = body_json(own_list).await;
    let runs = own_list["runs"].as_array().expect("runs");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["runId"], run_id.as_str());

    let second_chunks = plan_chunks(&announce_items("issuer-scoped-second", 1), 1);
    let second_run_id = harness.create_run(&under_second, &second_chunks).await;
    assert_ne!(run_id, second_run_id);

    let stored = harness
        .database
        .admin
        .query(
            "SELECT created_issuer, created_subject, created_principal_reference
               FROM registry_internal.registry_ingestion_runs
              ORDER BY created_issuer",
            &[],
        )
        .await
        .expect("administrator can inspect the runs");
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].get::<_, String>(0), FIRST_ISSUER);
    assert_eq!(stored[0].get::<_, String>(1), PRINCIPAL);
    assert_eq!(stored[1].get::<_, String>(0), SECOND_ISSUER);
    assert_eq!(stored[1].get::<_, String>(1), PRINCIPAL);
    let first_ref = stored[0].get::<_, String>(2);
    let second_ref = stored[1].get::<_, String>(2);
    assert_ne!(
        first_ref, second_ref,
        "same subject from two issuers must get distinct created_principal_reference"
    );

    let create_audit = harness
        .database
        .audit_records()
        .into_iter()
        .filter(|record| record["kind"] == "ingestionRun" && record["outcome"] == "created")
        .collect::<Vec<_>>();
    assert_eq!(create_audit.len(), 2);
    assert_eq!(create_audit[0]["principalReference"], first_ref);
    assert_eq!(create_audit[1]["principalReference"], second_ref);
}

/// Rotating `audit.hashKeyRef` changes the pseudonym later audit entries
/// carry and nothing about who owns a run: the creator still lists, reads,
/// continues, completes, and cancels the runs opened under the old key, and
/// another principal still finds none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_audit_key_rotation_keeps_every_run_with_its_verified_creator() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let other = operator_claims(OTHER_PRINCIPAL, "zone-a");
    let completing_chunks = plan_chunks(&announce_items("rotated-complete", 2), 1);
    let completing = harness.create_run(&claims, &completing_chunks).await;
    let first = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{completing}/chunks"),
            &claims,
            chunk_body(&completing_chunks, 0),
        )
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let cancelling_chunks = plan_chunks(&announce_items("rotated-cancel", 1), 1);
    let cancelling = harness.create_run(&claims, &cancelling_chunks).await;

    let rotated = harness
        .restart_with_audit_profile(
            AuditProfile::production_from_secret_bytes(vec![0x5a; 32].into())
                .expect("the rotated audit profile builds"),
        )
        .await;

    let listed = rotated
        .get_json("/v1/records/widgets/ingestion-runs", &claims)
        .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed = body_json(listed).await;
    let listed_ids = listed["runs"]
        .as_array()
        .expect("runs")
        .iter()
        .map(|run| run["runId"].as_str().expect("run id").to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        listed_ids,
        BTreeSet::from([completing.clone(), cancelling.clone()]),
        "the creator lists every run opened under the old audit key"
    );
    let read = rotated
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{completing}"),
            &claims,
        )
        .await;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(body_json(read).await["run"]["nextChunkIndex"], 1);
    let receipt = rotated
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{completing}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(receipt.status(), StatusCode::OK);
    let replayed = rotated
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{completing}/chunks"),
            &claims,
            chunk_body(&completing_chunks, 0),
        )
        .await;
    assert_eq!(replayed.status(), StatusCode::OK);
    assert_eq!(body_json(replayed).await["receipt"]["replayed"], true);

    // Another principal finds nothing, under the rotated key as before it.
    let foreign_list = rotated
        .get_json("/v1/records/widgets/ingestion-runs", &other)
        .await;
    assert_eq!(foreign_list.status(), StatusCode::OK);
    assert_eq!(body_json(foreign_list).await["runs"], json!([]));
    for run_id in [&completing, &cancelling] {
        let foreign_read = rotated
            .get_json(
                &format!("/v1/records/widgets/ingestion-runs/{run_id}"),
                &other,
            )
            .await;
        assert_eq!(foreign_read.status(), StatusCode::NOT_FOUND);
        let foreign_receipt = rotated
            .get_json(
                &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
                &other,
            )
            .await;
        assert_eq!(foreign_receipt.status(), StatusCode::NOT_FOUND);
        let foreign_cancel = rotated
            .post_empty(
                &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
                &other,
            )
            .await;
        assert_eq!(foreign_cancel.status(), StatusCode::NOT_FOUND);
    }
    let foreign_chunk = rotated
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{completing}/chunks"),
            &other,
            chunk_body(&completing_chunks, 1),
        )
        .await;
    assert_eq!(foreign_chunk.status(), StatusCode::NOT_FOUND);
    assert_eq!(durable_widget_count(&harness).await, 1);

    let completed = rotated
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{completing}/chunks"),
            &claims,
            chunk_body(&completing_chunks, 1),
        )
        .await;
    assert_eq!(completed.status(), StatusCode::OK);
    assert_eq!(body_json(completed).await["run"]["status"], "complete");
    let cancelled = rotated
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{cancelling}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(cancelled.status(), StatusCode::OK);
    assert_eq!(body_json(cancelled).await["run"]["status"], "cancelled");
    assert_eq!(durable_widget_count(&harness).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_creation_refuses_mismatched_profiles_bindings_and_algorithms() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("refused", 1);
    let chunks = plan_chunks(&items, 1);

    let mut mismatched = harness.run_body("create", &chunks);
    mismatched["profileId"] = json!("operator-minimal");
    let profile = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs?accessProfile=operator",
            &claims,
            mismatched,
        )
        .await;
    assert_eq!(profile.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(profile).await["code"],
        "ingestion.profile-mismatch"
    );

    let mut stale = harness.run_body("create", &chunks);
    stale["packageRevision"] = json!("package-ingestion-0");
    let refused = harness
        .post_json("/v1/records/widgets/ingestion-runs", &claims, stale)
        .await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);

    let mut algorithm = harness.run_body("create", &chunks);
    algorithm["chunkAlgorithmVersion"] = json!("future-algorithm-v9");
    let refused = harness
        .post_json("/v1/records/widgets/ingestion-runs", &claims, algorithm)
        .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);

    let refused = harness
        .post_json(
            "/v1/records/ledgers/ingestion-runs",
            &claims,
            harness.run_body("create", &chunks),
        )
        .await;
    // The ledger entity carries no batch surface, so no ingestion-run
    // resource exists for it at all.
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
}

/// A run only exists when its announced operation is one the selected
/// profile can execute to the end of every chunk, decided exactly as an
/// import binding is: a batch-and-patch profile cannot open a run
/// announcing create, an immutable entity cannot announce patch, and the
/// matching patch run is created.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_creation_refuses_an_operation_the_profile_cannot_execute() {
    let harness = IngestionHarness::from_registry(patch_only_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let fingerprint = harness.identity.schema_fingerprint.clone();

    // The profile grants batch and patch only, so a create run would linger
    // open while every chunk deterministically fails item authorization.
    let create_plan = plan_chunks(&announce_items("unexecutable-create", 1), 3);
    let refused = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &claims,
            run_body_under("create", &fingerprint, &create_plan, "patcher"),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refused).await["code"], "request.invalid");

    // The immutable entity grants create and batch, so the announced patch
    // is unexecutable there too.
    let patch_plan = plan_chunks(&announce_items("unexecutable-patch", 1), 3);
    let refused = harness
        .post_json(
            "/v1/records/assets/ingestion-runs",
            &claims,
            run_body_under("patch", &fingerprint, &patch_plan, "patcher"),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refused).await["code"], "request.invalid");

    // No run row was written for either refusal.
    let listed = harness
        .get_json("/v1/records/widgets/ingestion-runs", &claims)
        .await;
    assert_eq!(listed.status(), StatusCode::OK);
    assert_eq!(
        body_json(listed).await["runs"]
            .as_array()
            .expect("runs")
            .len(),
        0
    );

    // The positive control: the patch operation the profile can execute
    // against the mutable entity opens its run.
    let created = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &claims,
            run_body_under("patch", &fingerprint, &patch_plan, "patcher"),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(body_json(created).await["run"]["operation"], "patch");
}

/// The announced counts cross the wire as JSON numbers, so every downstream
/// consumer decodes them through a binary float at best and silently rounds
/// anything above the JavaScript safe-integer bound (2^53 - 1). Creation
/// refuses a count beyond the bound as request.invalid without writing a run
/// row, and the boundary neighbor stays a lawful announcement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_creation_refuses_counts_beyond_the_javascript_safe_integer() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("safe-integer", 1), 1);

    // An item count beyond the bound cannot be announced exactly, whatever
    // chunking the run claims; the matching chunk count keeps the run store's
    // own budget checks out of the answer.
    let mut over = harness.run_body("create", &chunks);
    over["itemCount"] = json!(9_007_199_254_740_992_i64);
    over["chunkCount"] = json!(9_007_199_254_740_992_i64);
    let refused = harness
        .post_json("/v1/records/widgets/ingestion-runs", &claims, over)
        .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refused).await["code"], "request.invalid");

    // The input length is the other announced size, and it is refused at the
    // same bound.
    let mut oversized = harness.run_body("create", &chunks);
    oversized["inputLength"] = json!(9_007_199_254_740_992_i64);
    let refused = harness
        .post_json("/v1/records/widgets/ingestion-runs", &claims, oversized)
        .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refused).await["code"], "request.invalid");

    // No run row was written for either refusal.
    let listed = harness
        .get_json("/v1/records/widgets/ingestion-runs", &claims)
        .await;
    assert_eq!(listed.status(), StatusCode::OK);
    assert_eq!(
        body_json(listed).await["runs"]
            .as_array()
            .expect("runs")
            .len(),
        0
    );

    // The boundary neighbor announces exactly, so it stays lawful: one item
    // per chunk is a completable budget, and the echo carries the count
    // undamaged.
    let mut boundary = harness.run_body("create", &chunks);
    boundary["itemCount"] = json!(9_007_199_254_740_991_i64);
    boundary["chunkCount"] = json!(9_007_199_254_740_991_i64);
    let created = harness
        .post_json("/v1/records/widgets/ingestion-runs", &claims, boundary)
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(
        body_json(created).await["run"]["itemCount"],
        9_007_199_254_740_991_i64,
        "the run echoes an exactly representable announced count"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn package_change_blocks_the_run_and_keeps_it_inspectable() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("blocked", 5);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;

    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    assert_eq!(durable_widget_count(&harness).await, 3);
    let original_receipt = body_json(committed).await["receipt"].clone();

    // A new active package revision must not reinterpret remaining source
    // bytes: the run is blocked, not silently re-bound.
    let changed = harness.restart_with_revision("package-ingestion-2").await;
    let blocked = changed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &claims,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(blocked.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(blocked).await["code"], "ingestion.run-blocked");

    let inspected = changed
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{}", run_id),
            &claims,
        )
        .await;
    assert_eq!(inspected.status(), StatusCode::OK);
    let run = body_json(inspected).await["run"].clone();
    assert_eq!(run["status"], "blocked");
    assert_eq!(run["blockedReason"], "activePackageChanged");
    assert_eq!(run["committedItems"], 3);
    assert_eq!(run["nextChunkIndex"], 1);

    // A committed chunk replays in any run status: the blocked binding
    // governs only chunks the checkpoint has not covered.
    let replayed = changed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replayed.status(), StatusCode::OK);
    let replay_body = body_json(replayed).await;
    assert_eq!(replay_body["receipt"]["replayed"], true);
    assert_eq!(replay_body["receipt"]["batch"], original_receipt["batch"]);
    assert_eq!(durable_widget_count(&harness).await, 3);

    // A blocked run refuses the next uncommitted chunk again, consistently.
    let refused = changed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &claims,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.run-blocked");

    // The blocking audit record carries the blocked state it wrote.
    let blocked_records = blocked_run_records(&harness);
    assert!(
        !blocked_records.is_empty(),
        "the blocked transition is audited"
    );
    for record in blocked_records {
        assert_eq!(record["status"], "blocked");
    }

    // The creator may still cancel a blocked run.
    let cancelled = changed
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{}/cancel", run_id),
            &claims,
        )
        .await;
    assert_eq!(cancelled.status(), StatusCode::OK);
    assert_eq!(body_json(cancelled).await["run"]["status"], "cancelled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_closes_the_run_and_preserves_the_committed_prefix() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("cancelled", 4);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;

    let cancelled = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{}/cancel", run_id),
            &claims,
        )
        .await;
    assert_eq!(cancelled.status(), StatusCode::OK);
    let run = body_json(cancelled).await["run"].clone();
    assert_eq!(run["status"], "cancelled");
    assert_eq!(run["committedItems"], 0);

    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.run-not-open");

    // Cancelling twice reports the already-closed state.
    let second = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{}/cancel", run_id),
            &claims,
        )
        .await;
    assert_eq!(second.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(second).await["code"], "ingestion.run-not-open");
}

/// A run creation refused after its ingestion request entry is answered in
/// the ingestion schema under the same correlation, and a chunk the batch
/// mutation refuses is answered by that mutation's own refusal; neither is
/// recorded a second time as a general refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_after_the_ingestion_request_is_answered_in_the_ingestion_schema() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("refused-after-request", 4);
    let chunks = plan_chunks(&items, 2);

    refuse_inserts(&harness, "registry_ingestion_runs").await;
    let before = harness.database.audit_entries().len();
    let refused = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &claims,
            harness.run_body("create", &chunks),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    allow_inserts(&harness, "registry_ingestion_runs").await;
    assert_answered_in_the_ingestion_schema(&harness.database.audit_entries()[before..], "create");

    let run_id = harness.create_run(&claims, &chunks).await;
    refuse_inserts(&harness, "registry_ingestion_run_chunks").await;
    let before = harness.database.audit_entries().len();
    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    allow_inserts(&harness, "registry_ingestion_run_chunks").await;
    let entries = &harness.database.audit_entries()[before..];
    assert_eq!(
        entries
            .iter()
            .map(|entry| (
                entry["schema"].as_str().expect("schema"),
                entry["phase"].as_str().expect("phase")
            ))
            .collect::<Vec<_>>(),
        [("breg-audit/v3", "request"), ("breg-audit/v3", "response")],
        "{entries:?}"
    );
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
}

/// A run transition whose commit returns an error may still have committed,
/// so its request entry is answered unfinished rather than refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transition_whose_commit_fails_is_answered_unfinished() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("unacknowledged-commit", 4);
    let chunks = plan_chunks(&items, 2);

    refuse_run_commits(&harness).await;
    let before = harness.database.audit_entries().len();
    let refused = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &claims,
            harness.run_body("create", &chunks),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    allow_run_commits(&harness).await;
    assert_unfinished_in_the_ingestion_schema(
        &harness.database.audit_entries()[before..],
        "create",
    );

    let run_id = harness.create_run(&claims, &chunks).await;
    refuse_run_commits(&harness).await;
    let before = harness.database.audit_entries().len();
    let refused = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    allow_run_commits(&harness).await;
    assert_unfinished_in_the_ingestion_schema(
        &harness.database.audit_entries()[before..],
        "cancel",
    );
    harness.database.assert_every_audit_request_answered_once();
}

/// A run transition that committed but whose response entry was not
/// accepted happened, so its request entry is answered unfinished and never
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committed_transition_without_its_response_entry_is_answered_unfinished() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let faulted = harness
        .restart(Some(MutationFaultPoint::AfterCommitBeforeResponseRelease))
        .await;

    let before = harness.database.audit_entries().len();
    let lost = faulted
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &claims,
            harness.run_body(
                "create",
                &plan_chunks(&announce_items("unanswered-create", 4), 2),
            ),
        )
        .await;
    assert_eq!(lost.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        stored_run_count(&harness).await,
        1,
        "the creation committed"
    );
    assert_unfinished_in_the_ingestion_schema(
        &harness.database.audit_entries()[before..],
        "create",
    );

    let run_id = harness
        .create_run(
            &claims,
            &plan_chunks(&announce_items("unanswered-cancel", 4), 2),
        )
        .await;
    let before = harness.database.audit_entries().len();
    let lost = faulted
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(lost.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        stored_run_status(&harness, &run_id).await.0,
        "cancelled",
        "the cancellation committed"
    );
    assert_unfinished_in_the_ingestion_schema(
        &harness.database.audit_entries()[before..],
        "cancel",
    );
    harness.database.assert_every_audit_request_answered_once();
}

const INGESTION_ISSUER: &str = "https://issuer.example.test";
const INGESTION_AUDIENCE: &str = "urn:ingestion";

fn authenticated_ingestion(
    harness: &IngestionHarness,
) -> (axum::Router, String, CallContextSigner) {
    let (key, _) = fixtures::ed25519_pair();
    let keys = JwksFetcher::new_static(
        serde_json::from_value(jwks_from_private_jwk(&key)).unwrap(),
        JwksFetcherConfig::defaults(),
    );
    let signer = CallContextSigner::from_private_jwk(
        "https://session.example.test",
        access_token_test_key(jsonwebtoken::Algorithm::ES256),
    )
    .unwrap();
    let jwks = serde_json::to_vec(&json!({"keys": [signer.public_jwk()]})).unwrap();
    let verifier = CallContextVerifier::from_jwks_bytes(signer.trust_domain(), &jwks).unwrap();
    let auth = RegistryAuthenticator::new(
        &harness.registry,
        oidc_verifier_config(
            INGESTION_ISSUER.to_owned(),
            vec![INGESTION_AUDIENCE.to_owned()],
        ),
        Arc::new(keys),
        AuthorityClaimConfig::new("registry_principal", Some("purpose".to_owned())),
    )
    .unwrap()
    .with_call_context_verifier(Some(verifier));
    let app = authenticated_router(harness.service.clone(), Arc::new(auth));
    let now = chrono::Utc::now().timestamp();
    let bearer = sign_ed25519_compact_jwt_with_key(
        &key,
        "JWT",
        key.kid.as_deref().unwrap(),
        json!({
            "iss": INGESTION_ISSUER, "aud": INGESTION_AUDIENCE, "sub": PRINCIPAL,
            "registry_principal": PRINCIPAL, "registry_actor_kind": "service",
            "scope": "records:write", "purpose": "case-management", "jurisdiction": "zone-a",
            "iat": now, "exp": now + 300
        }),
    );
    (app, bearer, signer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn breg_ingestion_request_entry_carries_call_context() {
    const RUNS: &str = "/v1/records/widgets/ingestion-runs";
    const SUBJECT: &str = "signed-in-ingestion-operator";
    const INGESTION: &str = "breg-ingestion-audit/v1";
    const REGULAR: &str = "breg-audit/v3";

    let harness = IngestionHarness::create().await;
    let (app, bearer, signer) = authenticated_ingestion(&harness);
    let authorization = format!("Bearer {bearer}");
    let digest = format!("sha256:{}", "a".repeat(64));
    let hasher = harness.audit_profile.key_hasher();
    let pseudonym = derive_principal_pseudonym(&hasher, INGESTION_ISSUER, SUBJECT).unwrap();
    let principal = hasher
        .audit_reference_hash(
            "breg-ingestion-principal-v1",
            &harness.identity.database_id,
            PRINCIPAL,
        )
        .unwrap();
    let subject_digest = hex_digest(SUBJECT.as_bytes());
    let exchange = async |method: Method,
                          uri: &str,
                          body: Option<Value>,
                          call_id: Option<&str>,
                          status: StatusCode| {
        let mut headers = vec![("authorization", authorization.as_str())];
        let mut forbidden = vec![
            PRINCIPAL,
            INGESTION_ISSUER,
            SUBJECT,
            &subject_digest,
            &bearer,
        ];
        let signed;
        if let Some(id) = call_id {
            let input = CallContextSigningInput {
                call_id: id.to_owned(),
                audience: INGESTION_AUDIENCE.to_owned(),
                call: CallContextCall::PersonFunction {
                    person: CallContextPerson {
                        sign_in_issuer: INGESTION_ISSUER.to_owned(),
                        subject: SUBJECT.to_owned(),
                        sign_in: "citizen".to_owned(),
                    },
                    function: CallContextFunction {
                        function: "import-widgets".to_owned(),
                        service: "portal".to_owned(),
                        declaration_digest: digest.clone(),
                    },
                    service_role: Some("operator".to_owned()),
                    acting_for: None,
                },
            };
            signed = signer.sign(&input, &bearer, 60).await.unwrap();
            headers.push((TXN_TOKEN_HEADER, signed.as_str()));
            forbidden.push(signed.as_str());
        }
        let bytes = match body {
            Some(body) => {
                headers.push(("content-type", "application/json"));
                serde_json::to_vec(&body).unwrap()
            }
            None => Vec::new(),
        };
        let before = harness.database.audit_entries().len();
        let response = send(&app, method, uri, None, &headers, bytes).await;
        assert_eq!(response.status(), status, "{uri}");
        let entries = harness.database.audit_entries().split_off(before);
        for entry in &entries {
            assert!(
                assert_json_absent_strings(entry, &forbidden).is_ok(),
                "raw identity or token in audit"
            );
            assert!(entry["record"].get("actingForReference").is_none());
            assert!(entry["record"].get("basis").is_none());
        }
        let request = entries.first().expect("audit request");
        assert_eq!(request["phase"], "request");
        if request["schema"] == INGESTION {
            assert_eq!(entries.len(), 2);
            assert_eq!(request["record"]["principalReference"], principal);
        }
        assert_eq!(entries[1]["schema"], request["schema"]);
        let expected = call_id.map(|id| {
            json!({
                "callerKind": "person", "via": "page", "callId": id, "signIn": "citizen",
                "principalPseudonym": pseudonym, "function": "import-widgets",
                "declarationDigest": digest, "serviceRole": "operator",
            })
        });
        assert!(
            request["record"].get("callContext") == expected.as_ref(),
            "unexpected request context for {uri}"
        );
        for entry in &entries[1..] {
            assert_eq!(entry["phase"], "response");
            assert_eq!(entry["correlation"], request["correlation"]);
            assert!(entry["record"].get("callContext").is_none());
        }
        (response, entries)
    };

    let plan = plan_chunks(&announce_items("context", 4), 2);
    let (created, entries) = exchange(
        Method::POST,
        RUNS,
        Some(harness.run_body("create", &plan)),
        Some("create"),
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(entries[0]["schema"], INGESTION);
    assert_eq!(entries[0]["record"]["transition"], "create");
    assert_eq!(entries[1]["record"]["outcome"], "created");
    let created = body_json(created).await;
    let run_id = created["run"]["runId"].as_str().unwrap();
    let chunks = format!("{RUNS}/{run_id}/chunks");

    // A fresh chunk opens the batch request. The run adds only a terminal entry.
    let (_, entries) = exchange(
        Method::POST,
        &chunks,
        Some(chunk_body(&plan, 0)),
        Some("submit"),
        StatusCode::OK,
    )
    .await;
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["schema"], REGULAR);
    assert_eq!(entries[2]["schema"], INGESTION);
    assert_eq!(entries[2]["record"]["outcome"], "committed");

    // A replay discloses a receipt without opening a second batch.
    let (_, entries) = exchange(
        Method::POST,
        &chunks,
        Some(chunk_body(&plan, 0)),
        Some("replay"),
        StatusCode::OK,
    )
    .await;
    assert_eq!(entries[0]["schema"], INGESTION);
    assert_eq!(entries[0]["record"]["transition"], "submitChunk");
    assert_eq!(entries[1]["record"]["kind"], "ingestionReceipt");

    let receipt = format!("{chunks}/0/receipt");
    let (_, entries) = exchange(Method::GET, &receipt, None, Some("recover"), StatusCode::OK).await;
    assert_eq!(entries[0]["schema"], INGESTION);
    assert_eq!(entries[0]["record"]["transition"], "chunkReceipt");
    assert_eq!(entries[1]["record"]["kind"], "ingestionReceipt");

    let (_, unsigned) = exchange(Method::GET, &receipt, None, None, StatusCode::OK).await;
    assert_eq!(unsigned[0]["schema"], INGESTION);
    assert_eq!(
        unsigned[0]["record"],
        json!({
            "kind": "ingestionRun", "phase": "attempt", "transition": "chunkReceipt",
            "packageRevision": harness.identity.package_digest, "entityId": "widget",
            "selectedAccessProfile": "operator", "principalReference": principal,
            "correlation": unsigned[0]["correlation"], "runId": run_id, "chunkIndex": 0,
        })
    );
    assert_eq!(unsigned[1]["record"]["kind"], "ingestionReceipt");

    refuse_run_commits(&harness).await;
    let (_, entries) = exchange(
        Method::POST,
        &format!("{RUNS}/{run_id}/cancel"),
        None,
        Some("cancel"),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    allow_run_commits(&harness).await;
    assert_eq!(entries[0]["schema"], INGESTION);
    assert_unfinished_in_the_ingestion_schema(&entries, "cancel");
}

fn assert_unfinished_in_the_ingestion_schema(entries: &[Value], transition: &str) {
    let ingestion = entries
        .iter()
        .filter(|entry| entry["record"]["transition"] == transition)
        .collect::<Vec<_>>();
    assert_eq!(ingestion.len(), 2, "{entries:?}");
    assert_eq!(ingestion[0]["phase"], "request");
    assert_eq!(ingestion[1]["phase"], "response");
    assert_eq!(
        ingestion[1]["record"]["outcome"], "unfinished",
        "{entries:?}"
    );
    assert_eq!(ingestion[0]["correlation"], ingestion[1]["correlation"]);
}

/// Refuse every commit that wrote a run row, after all its statements ran.
async fn refuse_run_commits(harness: &IngestionHarness) {
    harness
        .database
        .admin
        .batch_execute(
            "CREATE OR REPLACE FUNCTION public.test_refuse_run_commit() RETURNS trigger
               LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test refuses this commit'; END $$;
             GRANT EXECUTE ON FUNCTION public.test_refuse_run_commit() TO PUBLIC;
             CREATE CONSTRAINT TRIGGER test_refuse_run_commit
               AFTER INSERT OR UPDATE ON registry_internal.registry_ingestion_runs
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
               EXECUTE FUNCTION public.test_refuse_run_commit();",
        )
        .await
        .expect("administrator installs the commit refusal");
}

async fn allow_run_commits(harness: &IngestionHarness) {
    harness
        .database
        .admin
        .batch_execute(
            "DROP TRIGGER test_refuse_run_commit ON registry_internal.registry_ingestion_runs;
             DROP FUNCTION public.test_refuse_run_commit();",
        )
        .await
        .expect("administrator removes the commit refusal");
}

/// The refused call wrote one ingestion request entry and one response
/// entry answering it, both in the ingestion schema, and nothing else.
fn assert_answered_in_the_ingestion_schema(entries: &[Value], transition: &str) {
    let ingestion = entries
        .iter()
        .filter(|entry| entry["record"]["transition"] == transition)
        .collect::<Vec<_>>();
    assert_eq!(ingestion.len(), 2, "{entries:?}");
    for entry in &ingestion {
        assert_eq!(entry["schema"], "breg-ingestion-audit/v1");
    }
    assert_eq!(ingestion[0]["phase"], "request");
    assert_eq!(ingestion[1]["phase"], "response");
    assert_eq!(ingestion[1]["record"]["outcome"], "refused");
    assert_eq!(ingestion[0]["correlation"], ingestion[1]["correlation"]);
    assert!(
        entries
            .iter()
            .all(|entry| entry["correlation"] != ingestion[0]["correlation"]
                || entry["schema"] == "breg-ingestion-audit/v1"),
        "the refusal is not recorded again in another schema: {entries:?}"
    );
}

async fn refuse_inserts(harness: &IngestionHarness, table: &str) {
    harness
        .database
        .admin
        .batch_execute(&format!(
            "CREATE OR REPLACE FUNCTION public.test_refuse_insert() RETURNS trigger
               LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test refuses this insert'; END $$;
             GRANT EXECUTE ON FUNCTION public.test_refuse_insert() TO PUBLIC;
             CREATE TRIGGER test_refuse_insert BEFORE INSERT ON registry_internal.{table}
               FOR EACH ROW EXECUTE FUNCTION public.test_refuse_insert();"
        ))
        .await
        .expect("administrator installs the insert refusal");
}

async fn allow_inserts(harness: &IngestionHarness, table: &str) {
    harness
        .database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER test_refuse_insert ON registry_internal.{table};
             DROP FUNCTION public.test_refuse_insert();"
        ))
        .await
        .expect("administrator removes the insert refusal");
}

/// Cancellation is itself the run's last attempt, and it is not a chunk
/// attempt: the metadata renders the refused outcome with no chunk index,
/// so a cancelled run never reports an earlier chunk's index as its last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_run_renders_a_chunkless_refused_last_attempt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("cancel-attempt", 4), 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    let cancelled = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(cancelled.status(), StatusCode::OK);
    let run = body_json(cancelled).await["run"].clone();
    assert_eq!(run["status"], "cancelled");
    assert_eq!(run["lastAttempt"]["outcome"], "refused");
    assert_eq!(
        run["lastAttempt"]["chunkIndex"],
        Value::Null,
        "cancellation is not a chunk attempt"
    );

    // The stored metadata carries the same shape a later read renders.
    let read = harness.read_run(&claims, &run_id).await;
    assert_eq!(read["lastAttempt"]["outcome"], "refused");
    assert_eq!(
        read["lastAttempt"]["chunkIndex"],
        Value::Null,
        "the cancelled run keeps no last chunk index"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn erasing_record_history_erases_the_receipt_that_describes_it() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("erased", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;

    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let receipt = body_json(committed).await["receipt"].clone();
    let erased_record = receipt["batch"]["results"][0]["record"]["recordId"]
        .as_str()
        .expect("receipt carries a created record id")
        .to_owned();

    let before = harness
        .get_json(
            &format!(
                "/v1/records/widgets/ingestion-runs/{}/chunks/0/receipt",
                run_id
            ),
            &claims,
        )
        .await;
    assert_eq!(before.status(), StatusCode::OK);

    harness.erase_widget_history(&erased_record).await;

    // The receipt described erased history: recovery reports it gone instead
    // of replaying bytes the record history no longer backs.
    let before_recovery = harness.database.audit_entries().len();
    let after = harness
        .get_json(
            &format!(
                "/v1/records/widgets/ingestion-runs/{}/chunks/0/receipt",
                run_id
            ),
            &claims,
        )
        .await;
    assert_eq!(after.status(), StatusCode::GONE);
    assert_eq!(body_json(after).await["code"], "ingestion.receipt-erased");

    // The refused recovery still closes the request entry it opened before
    // reading the erased chunk, with a response entry under the same
    // correlation.
    let entries = harness.database.audit_entries();
    let new_entries = &entries[before_recovery..];
    let request = new_entries
        .iter()
        .find(|entry| {
            entry["schema"] == "breg-ingestion-audit/v1"
                && entry["phase"] == "request"
                && entry["record"]["transition"] == "chunkReceipt"
        })
        .expect("the recovery request entry is written before the erased chunk is read");
    let responses = new_entries
        .iter()
        .filter(|entry| {
            entry["phase"] == "response" && entry["correlation"] == request["correlation"]
        })
        .count();
    assert_eq!(
        responses, 1,
        "the erased-chunk refusal answers the request once"
    );

    let replay = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::GONE);
    assert_eq!(body_json(replay).await["code"], "ingestion.receipt-erased");
}

/// The recovery and the replay read the stored receipt inside the guarded
/// release transaction, so a record-history erasure that commits while the
/// release parks on the Registry lock answers `receipt_erased` instead of
/// serving values the erasure already retired: the receipt bytes are read
/// only after the exclusive lock frees, under the same transaction that
/// would write the disclosure record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erasure_committed_during_a_parked_recovery_refuses_the_release() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("erased-recovery-race", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let erased_record = body_json(committed).await["receipt"]["batch"]["results"][0]["record"]
        ["recordId"]
        .as_str()
        .expect("receipt carries a created record id")
        .to_owned();

    // Hold the erasure's own interlocks open across the recovery, the way the
    // erasure transaction does: the exclusive Registry lock plus the chunk
    // row the receipt scrub updates.
    harness
        .database
        .admin
        .execute("BEGIN", &[])
        .await
        .expect("administrator opens the erasure transaction");
    harness
        .database
        .admin
        .execute(
            "SELECT pg_advisory_xact_lock($1)",
            &[&harness.lock_key.get()],
        )
        .await
        .expect("administrator holds the Registry lock");
    let scrubbed = harness
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_ingestion_run_chunks AS chunk
                SET receipt = NULL,
                    erased_at = transaction_timestamp()
              WHERE chunk.run_id = $1
                AND chunk.chunk_index = 0
                AND chunk.erased_at IS NULL
                AND EXISTS (
                    SELECT 1
                      FROM registry_internal.registry_ingestion_run_chunk_records AS link
                     WHERE link.run_id = chunk.run_id
                       AND link.chunk_index = chunk.chunk_index
                       AND link.record_id = $2
                       AND link.record_revision <= $3
                )",
            &[
                &Uuid::parse_str(&run_id).expect("run id parses"),
                &Uuid::parse_str(&erased_record).expect("record id parses"),
                &1_i64,
            ],
        )
        .await
        .expect("administrator scrubs the receipt");
    assert_eq!(scrubbed, 1, "the held erasure scrubs the committed receipt");

    let recovered = {
        let app = harness.app.clone();
        let uri = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt");
        let claims = claims.clone();
        tokio::spawn(async move { get_json(&app, &uri, &claims).await })
    };
    assert_eq!(
        poll_waiting_registry_locks(&harness, 1, Duration::from_millis(1500)).await,
        1,
        "the recovery parks on the Registry lock before it reads the receipt"
    );

    harness
        .database
        .admin
        .execute("COMMIT", &[])
        .await
        .expect("administrator commits the erasure");
    let receipt = recovered.await.expect("the recovery completes");
    assert_eq!(receipt.status(), StatusCode::GONE);
    assert_eq!(body_json(receipt).await["code"], "ingestion.receipt-erased");
    assert!(
        receipt_disclosures(&harness, &run_id).await.is_empty(),
        "the erased receipt releases nothing and writes no disclosure record"
    );
    let stored = harness
        .database
        .admin
        .query_one(
            "SELECT receipt IS NULL AND erased_at IS NOT NULL
               FROM registry_internal.registry_ingestion_run_chunks
              WHERE run_id = $1 AND chunk_index = 0",
            &[&Uuid::parse_str(&run_id).expect("run id parses")],
        )
        .await
        .expect("the stored chunk row reads");
    assert!(stored.get::<_, bool>(0), "the erasure stays committed");
}

/// The exact-chunk replay reads the stored receipt inside the guarded release
/// transaction too, so an erasure that commits while the replay parks refuses
/// with `receipt_erased` instead of replaying the erased answer, and moves no
/// replayed attempt marker for a release it never made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erasure_committed_during_a_parked_replay_refuses_the_release() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("erased-replay-race", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let erased_record = body_json(committed).await["receipt"]["batch"]["results"][0]["record"]
        ["recordId"]
        .as_str()
        .expect("receipt carries a created record id")
        .to_owned();

    harness
        .database
        .admin
        .execute("BEGIN", &[])
        .await
        .expect("administrator opens the erasure transaction");
    harness
        .database
        .admin
        .execute(
            "SELECT pg_advisory_xact_lock($1)",
            &[&harness.lock_key.get()],
        )
        .await
        .expect("administrator holds the Registry lock");
    let scrubbed = harness
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_ingestion_run_chunks AS chunk
                SET receipt = NULL,
                    erased_at = transaction_timestamp()
              WHERE chunk.run_id = $1
                AND chunk.chunk_index = 0
                AND chunk.erased_at IS NULL
                AND EXISTS (
                    SELECT 1
                      FROM registry_internal.registry_ingestion_run_chunk_records AS link
                     WHERE link.run_id = chunk.run_id
                       AND link.chunk_index = chunk.chunk_index
                       AND link.record_id = $2
                       AND link.record_revision <= $3
                )",
            &[
                &Uuid::parse_str(&run_id).expect("run id parses"),
                &Uuid::parse_str(&erased_record).expect("record id parses"),
                &1_i64,
            ],
        )
        .await
        .expect("administrator scrubs the receipt");
    assert_eq!(scrubbed, 1, "the held erasure scrubs the committed receipt");

    let replayed = {
        let app = harness.app.clone();
        let uri = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks");
        let claims = claims.clone();
        let body = chunk_body(&chunks, 0);
        tokio::spawn(async move { post_json(&app, &uri, &claims, body).await })
    };
    assert_eq!(
        poll_waiting_registry_locks(&harness, 1, Duration::from_millis(1500)).await,
        1,
        "the replay parks on the Registry lock before it reads the receipt"
    );

    harness
        .database
        .admin
        .execute("COMMIT", &[])
        .await
        .expect("administrator commits the erasure");
    let replay = replayed.await.expect("the replay completes");
    assert_eq!(replay.status(), StatusCode::GONE);
    assert_eq!(body_json(replay).await["code"], "ingestion.receipt-erased");
    assert!(
        receipt_disclosures(&harness, &run_id).await.is_empty(),
        "the erased receipt releases nothing and writes no disclosure record"
    );
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(
        run["lastAttempt"]["outcome"], "committed",
        "the refused replay moves no attempt marker"
    );
    assert_eq!(durable_widget_count(&harness).await, 2);
}

/// The blocking transition verifies it changed the row: `mark_blocked`
/// updates only a run still stored open, so a cancellation that commits
/// while the submission parks on the run row leaves the run cancelled. The
/// arm then answers the stored status instead of writing a blocked audit
/// record and an attempt marker that misdescribe a cancelled run, and the
/// cancellation's refused marker survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancellation_committed_during_a_parked_block_answers_the_stored_status() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("cancel-block-race", 4);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // The successor revision makes the run binding mismatched, so the next
    // chunk submission takes the blocking transition. The submission rides
    // the current surface, so its refusal envelope is writable and the
    // answer carries the refusal itself.
    let successor = harness.restart_with_revision("package-ingestion-2").await;

    // Hold the run row across the submission the way a racing cancellation's
    // transaction does, then cancel the run underneath the parked block.
    harness
        .database
        .admin
        .execute("BEGIN", &[])
        .await
        .expect("administrator opens a locking transaction");
    let locked = harness
        .database
        .admin
        .query_opt(
            "SELECT run_id FROM registry_internal.registry_ingestion_runs
              WHERE run_id = $1 FOR UPDATE",
            &[&Uuid::parse_str(&run_id).expect("run id parses")],
        )
        .await
        .expect("administrator holds the run row lock");
    assert!(locked.is_some(), "the created run row is locked");

    let blocked = {
        let app = successor.app.clone();
        let uri = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks");
        let claims = claims.clone();
        let body = chunk_body(&chunks, 1);
        tokio::spawn(async move { post_json(&app, &uri, &claims, body).await })
    };
    assert_eq!(
        poll_waiting_runtime_locks(&harness, 1, Duration::from_millis(1500)).await,
        1,
        "the submission parks on the run row before it blocks anything"
    );

    let run_uuid = Uuid::parse_str(&run_id).expect("run id parses");
    let cancelled = harness
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_ingestion_runs
                SET status = 'cancelled',
                    blocked_reason = NULL,
                    last_attempt_outcome = 'refused',
                    last_attempt_chunk_index = NULL,
                    updated_at = transaction_timestamp()
              WHERE run_id = $1",
            &[&run_uuid],
        )
        .await
        .expect("administrator cancels the run");
    assert_eq!(cancelled, 1, "the parked submission holds no row lock yet");
    harness
        .database
        .admin
        .execute("COMMIT", &[])
        .await
        .expect("administrator commits the cancellation");

    let refused = blocked.await.expect("the submission completes");
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(refused).await["code"],
        "ingestion.run-not-open",
        "the stored status decides the answer, not the parked block"
    );
    let stored = harness
        .database
        .admin
        .query_one(
            "SELECT status, last_attempt_outcome, last_attempt_chunk_index
               FROM registry_internal.registry_ingestion_runs
              WHERE run_id = $1",
            &[&run_uuid],
        )
        .await
        .expect("administrator inspects the stored run");
    assert_eq!(stored.get::<_, String>(0), "cancelled");
    assert_eq!(
        stored.get::<_, Option<String>>(1).as_deref(),
        Some("refused"),
        "the cancellation's refused marker survives the parked block"
    );
    assert!(
        stored.get::<_, Option<i64>>(2).is_none(),
        "the cancelled run keeps its chunkless attempt marker"
    );
    let blocked_records = blocked_run_records(&harness)
        .into_iter()
        .filter(|record| record["runId"] == run_id.as_str())
        .collect::<Vec<_>>();
    assert!(
        blocked_records.is_empty(),
        "a cancelled run takes no blocked audit record"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_recovery_enforces_the_runs_profile() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("profiled", 1);
    let chunks = plan_chunks(&items, 1);

    // The run is created and driven under the non-default batch profile the
    // same principal also holds.
    let created = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs?accessProfile=operator-minimal",
            &claims,
            run_body_under(
                "create",
                &harness.identity.schema_fingerprint,
                &chunks,
                "operator-minimal",
            ),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let run_id = body_json(created).await["run"]["runId"]
        .as_str()
        .expect("run id")
        .to_owned();

    let committed = harness
        .post_json(
            &format!(
                "/v1/records/widgets/ingestion-runs/{run_id}/chunks?accessProfile=operator-minimal"
            ),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // Recovering the receipt projects record values, so it answers under the
    // run's own profile even for a caller granted another one.
    let mismatched = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(mismatched.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(mismatched).await["code"],
        "ingestion.profile-mismatch"
    );

    let recovered = harness
        .get_json(
            &format!(
                "/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt?accessProfile=operator-minimal"
            ),
            &claims,
        )
        .await;
    assert_eq!(recovered.status(), StatusCode::OK);
    assert_eq!(body_json(recovered).await["chunkIndex"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committed_chunk_replay_with_a_divergent_prefix_digest_is_a_mismatch() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("prefix-divergent", 4);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let uri = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks");

    let committed = harness
        .post_json(&uri, &claims, chunk_body(&chunks, 0))
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let original = body_json(committed).await["receipt"].clone();

    // The same items hash to the announced chunk digest, but the rolling
    // prefix names a different input: the submission is a divergent replay
    // and must not be answered with the retained receipt.
    let mut divergent = chunk_body(&chunks, 0);
    divergent["prefixDigest"] = json!("1".repeat(64));
    let refused = harness.post_json(&uri, &claims, divergent).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.chunk-mismatch");

    // The exact replay still returns the original receipt's batch answer.
    let replay = harness
        .post_json(&uri, &claims, chunk_body(&chunks, 0))
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(
        body_json(replay).await["receipt"]["batch"],
        original["batch"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_chunks_must_satisfy_the_announced_operation_totals_and_prefix() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");

    // A create run whose chunk carries a well-formed patch item: the item
    // parses for the batch route, but diverges from the announced operation.
    let patch_item = json!({
        "operation": "patch",
        "recordId": Uuid::new_v4().to_string(),
        "ifMatch": "\"breg-ingestion-terminal-proof\"",
        "patch": [{"op": "replace", "path": "/data/quantity", "value": 5}]
    });
    let patch_plan = plan_chunks(std::slice::from_ref(&patch_item), 3);
    let patch_run = harness.create_run(&claims, &patch_plan).await;
    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{patch_run}/chunks"),
            &claims,
            chunk_body(&patch_plan, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.chunk-mismatch");
    let run = harness.read_run(&claims, &patch_run).await;
    assert_eq!(run["nextChunkIndex"], 0, "the checkpoint does not move");

    // A run announcing four items whose final chunk totals fewer: the run
    // stays open instead of completing on an underrun.
    let items = announce_items("terminal", 4);
    let underrun = chunk_plan(&items, &[(0, 2), (2, 3)]);
    let run_id = harness.create_run(&claims, &underrun).await;
    let uri = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks");
    let first = harness
        .post_json(&uri, &claims, chunk_body(&underrun, 0))
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let short = harness
        .post_json(&uri, &claims, chunk_body(&underrun, 1))
        .await;
    assert_eq!(short.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(short).await["code"], "ingestion.chunk-mismatch");
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(run["status"], "open");
    assert_eq!(run["committedItems"], 2);
    assert_eq!(run["nextChunkIndex"], 1);

    // A terminal chunk that totals the announced items but binds a prefix
    // other than the whole-input digest is refused the same way.
    let complete = chunk_plan(&items, &[(0, 2), (2, 4)]);
    let mut wrong_prefix = chunk_body(&complete, 1);
    wrong_prefix["prefixDigest"] = json!("2".repeat(64));
    let refused = harness.post_json(&uri, &claims, wrong_prefix).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.chunk-mismatch");

    // The compliant terminal chunk completes the announced totals exactly.
    let final_chunk = harness
        .post_json(&uri, &claims, chunk_body(&complete, 1))
        .await;
    assert_eq!(final_chunk.status(), StatusCode::OK);
    assert_eq!(body_json(final_chunk).await["run"]["complete"], true);
    assert_eq!(durable_widget_count(&harness).await, 4);
}

/// A chunk digest binds the items as the caller submits them, so a field whose
/// API name differs from its field id must not break the binding: the digest
/// is verified at the ingestion boundary, and the field-id normalization the
/// mutation performs afterwards is not a different chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunk_digests_bind_the_submitted_api_names_not_the_field_ids() {
    let fixture = format!("{FIXTURE_HEAD}{FIXTURE_TAIL}")
        .replacen(
            concat!(
                r#"      {"id":"quantity","type":"int64","required":true,"classification":"public"}"#,
                "\n",
            ),
            concat!(
                r#"      {"id":"quantity","type":"int64","required":true,"classification":"public"},"#,
                "\n",
                r#"      {"id":"serial-number","apiName":"serialNumber","type":"string","maximumLength":64,"classification":"public"}"#,
                "\n",
            ),
            1,
        )
        .replace(
            r#""writableFields":["jurisdiction","label","quantity"]"#,
            r#""writableFields":["jurisdiction","label","quantity","serial-number"]"#,
        );
    let project = parse_project_json(fixture.as_bytes()).expect("the api-name fixture parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the api-name fixture compiles to trusted inventories"),
    );
    let harness = IngestionHarness::from_registry(registry).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");

    let items: Vec<Value> = (0..2)
        .map(|index| {
            json!({"operation":"create", "data": {
                "jurisdiction": "zone-a",
                "label": format!("api-name-{index}"),
                "quantity": index,
                "serialNumber": format!("SN-{index:04}")
            }})
        })
        .collect();
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;

    let submitted = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(submitted.status(), StatusCode::OK);
    let body = body_json(submitted).await;
    assert_eq!(body["run"]["status"], "complete");
    assert_eq!(body["receipt"]["digest"], chunks.digests[0]);
    assert_eq!(durable_widget_count(&harness).await, 2);
}

/// A caller who derives the server's chunk key may run the same items through
/// the ordinary batch route first, but that cached batch result can never
/// adopt a run chunk: the chunk still owes its own commit under the run lock,
/// with the run lifecycle the batch route never writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn caller_seeded_batch_keys_cannot_preseed_a_run_chunk() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("preseeded", 3);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;

    // The caller replays the exact derivation the run API uses, drives the
    // ordinary batch route with it, and the batch commits the same items.
    let key = chunk_idempotency_key(&run_id, &chunks.input_digest, 0, &chunks.digests[0]);
    let seeded = send(
        &harness.app,
        Method::POST,
        "/v1/records/widgets:batch",
        Some(claims.clone()),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", key.as_str()),
        ],
        serde_json::to_vec(&json!({"items": items})).expect("batch body"),
    )
    .await;
    assert_eq!(seeded.status(), StatusCode::OK);

    // The run chunk executes as its own mutation: the labels the seeded batch
    // already took make the commit fail visibly (the run surface reports a
    // refused chunk) instead of the checkpoint silently adopting the
    // caller-seeded batch answer.
    let submitted = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(submitted.status(), StatusCode::PRECONDITION_FAILED);
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(run["status"], "open");
    assert_eq!(run["nextChunkIndex"], 0);
    assert_eq!(run["committedItems"], 0);
}

/// Receipts answer only under the access context the run was bound to: the
/// same principal and profile id presenting different row-boundary claims, or
/// a different purpose, recovers nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_receipts_replay_only_under_the_bound_access_context() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let drifted = operator_claims(PRINCIPAL, "zone-b");
    let items = announce_items("context-bound", 5);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // The same principal and profile under a different row boundary recovers
    // neither the committed chunk's receipt nor the dedicated receipt read,
    // and cannot drive the next chunk either.
    let refused_replay = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &drifted,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(refused_replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(refused_replay).await["code"],
        "ingestion.profile-mismatch"
    );
    let refused_receipt = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &drifted,
        )
        .await;
    assert_eq!(refused_receipt.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(refused_receipt).await["code"],
        "ingestion.profile-mismatch"
    );
    let refused_fresh = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &drifted,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(refused_fresh.status(), StatusCode::FORBIDDEN);

    // Under the bound context the recovery still answers.
    let replayed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replayed.status(), StatusCode::OK);
    assert_eq!(body_json(replayed).await["receipt"]["replayed"], true);
}

/// The recovery answer renders the run the replay just touched, so its last
/// attempt says `replayed`, exactly like a fresh read would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_chunk_reports_the_replayed_attempt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("attempt-freshness", 5);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    let replayed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replayed.status(), StatusCode::OK);
    let run = body_json(replayed).await["run"].clone();
    assert_eq!(run["lastAttempt"]["outcome"], "replayed");
    assert_eq!(run["lastAttempt"]["chunkIndex"], 0);
}

/// A replay releases the retained batch answer a second time, so the journal
/// must carry a value-free disclosure record for it: an unaudited second
/// release is indistinguishable from a leak.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_chunk_discloses_an_audited_receipt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("replay-disclosure", 4);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    let replayed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replayed.status(), StatusCode::OK);
    assert_eq!(body_json(replayed).await["receipt"]["replayed"], true);

    let records = receipt_records(&harness);
    assert!(
        !records.is_empty(),
        "the replayed receipt is disclosed in the audit journal"
    );
    for record in &records {
        assert_eq!(record["runId"], run_id);
        assert_eq!(record["chunkIndex"], 0);
        assert!(record["principalReference"].is_string());
        assert!(
            record.get("correlation").is_some(),
            "the disclosure names the request that caused it"
        );
    }
}

/// Receipt recovery projects the same retained record values, so it owes the
/// same disclosure record the replay owes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_receipt_discloses_an_audited_receipt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("recovery-disclosure", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    let recovered = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(recovered.status(), StatusCode::OK);

    let records = receipt_records(&harness);
    assert!(
        !records.is_empty(),
        "the recovered receipt is disclosed in the audit journal"
    );
    for record in records {
        assert_eq!(record["runId"], run_id);
        assert_eq!(record["chunkIndex"], 0);
    }
}

/// Recovery appends its own request entry before it reads the run or the
/// stored chunk, and the disclosure entry it already owed the journal answers
/// that same request, under one shared correlation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunk_receipt_recovery_correlates_a_request_and_a_response_entry() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("receipt-request-entry", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let submitted = body_json(committed).await;
    assert_eq!(submitted.as_object().unwrap().len(), 2);
    assert_eq!(submitted["run"]["runId"], run_id);
    assert_eq!(submitted["receipt"]["chunkIndex"], 0);
    let before_recovery = harness.database.audit_entries().len();

    let recovered = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(recovered.status(), StatusCode::OK);

    let recovered = body_json(recovered).await;
    assert_eq!(recovered["chunkIndex"], 0);
    assert_eq!(recovered["batch"], submitted["receipt"]["batch"]);
    assert!(recovered["batch"].is_object());
    assert!(recovered.get("receipt").is_none());
    assert!(recovered.get("run").is_none());

    let entries = harness.database.audit_entries();
    let ingestion_entries = entries[before_recovery..]
        .iter()
        .filter(|entry| entry["schema"] == "breg-ingestion-audit/v1")
        .collect::<Vec<_>>();
    assert_eq!(
        ingestion_entries.len(),
        2,
        "recovery writes exactly its request entry and its disclosure entry"
    );
    assert_eq!(ingestion_entries[0]["phase"], "request");
    assert_eq!(ingestion_entries[0]["record"]["transition"], "chunkReceipt");
    assert_eq!(ingestion_entries[1]["phase"], "response");
    assert_eq!(ingestion_entries[1]["record"]["kind"], "ingestionReceipt");
    assert_eq!(
        ingestion_entries[0]["correlation"], ingestion_entries[1]["correlation"],
        "the disclosure entry answers the recovery's own request"
    );
}

/// HEAD on an ingestion-run read takes the concealed path of any method the
/// route does not accept: no run or receipt is read and nothing is journaled,
/// so a receipt is never released, or audited as released, to a HEAD.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn head_on_ingestion_run_reads_is_refused_without_a_journaled_read() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("receipt-head", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let receipt = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt");
    for uri in [
        "/v1/records/widgets/ingestion-runs".to_owned(),
        format!("/v1/records/widgets/ingestion-runs/{run_id}"),
        receipt.clone(),
    ] {
        let journal_before = harness.database.audit_entries().len();
        let unaccepted = send(
            &harness.app,
            Method::PUT,
            &uri,
            Some(claims.clone()),
            &[],
            Vec::new(),
        )
        .await;
        let head = send(
            &harness.app,
            Method::HEAD,
            &uri,
            Some(claims.clone()),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(head.status(), StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(
            head.status(),
            unaccepted.status(),
            "{uri} refuses HEAD as it refuses PUT"
        );
        let journal = harness.database.audit_entries();
        assert_eq!(
            journal.len(),
            journal_before,
            "{uri} refuses before any journaled read: {:#?}",
            &journal[journal_before..]
        );
    }
    let recovered = harness.get_json(&receipt, &claims).await;
    assert_eq!(
        recovered.status(),
        StatusCode::OK,
        "the same read is served to GET"
    );
}

/// Recovery of a chunk that was never committed still closes its own request
/// entry with a response entry: an audit outage is the only thing allowed to
/// leave a caller-visible refusal unanswered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunk_receipt_recovery_of_an_unknown_chunk_answers_its_request_entry() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("receipt-unknown-chunk", 4);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let before_recovery = harness.database.audit_entries().len();

    // Chunk 1 was never submitted, so no receipt exists to recover.
    let recovered = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/1/receipt"),
            &claims,
        )
        .await;
    assert_eq!(recovered.status(), StatusCode::NOT_FOUND);

    let entries = harness.database.audit_entries();
    let new_entries = &entries[before_recovery..];
    let request = new_entries
        .iter()
        .find(|entry| {
            entry["schema"] == "breg-ingestion-audit/v1"
                && entry["phase"] == "request"
                && entry["record"]["transition"] == "chunkReceipt"
        })
        .expect("the recovery request entry is written before the unknown chunk is read");
    let responses = new_entries
        .iter()
        .filter(|entry| {
            entry["phase"] == "response" && entry["correlation"] == request["correlation"]
        })
        .count();
    assert_eq!(
        responses, 1,
        "the unknown-chunk refusal answers the request once"
    );
}

/// An audit outage gates both release paths: once the writer refuses an
/// append, the process answers an outage instead of releasing the retained
/// answer unaudited, and a restarted process over a working destination
/// releases the receipt again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_audit_outage_gates_the_receipt_release() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("audit-outage", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // A destination that refuses every further append, as a full disk or an
    // unwritable audit file would.
    harness.database.audit_capture().fail_after(0);

    let replayed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replayed.status(), StatusCode::SERVICE_UNAVAILABLE);
    let recovered = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(recovered.status(), StatusCode::SERVICE_UNAVAILABLE);

    // A failed writer stays failed; a restarted process over a destination
    // that accepts appends again discloses and releases the same replay.
    harness.database.audit_capture().restore();
    let restarted = harness.restart(None).await;
    let replayed = restarted
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replayed.status(), StatusCode::OK);
    assert_eq!(body_json(replayed).await["receipt"]["replayed"], true);
}

/// Run creation appends its request entry before it opens the run: a writer
/// that refuses that entry answers an outage and leaves no run row, however
/// often the caller retries while the destination stays unavailable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_creation_opens_no_run_when_the_audit_writer_refuses_its_request_entry() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("audit-refused-create", 2), 2);

    harness.database.audit_capture().fail_after(0);
    for _ in 0..2 {
        let refused = harness
            .post_json(
                "/v1/records/widgets/ingestion-runs",
                &claims,
                harness.run_body("create", &chunks),
            )
            .await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    harness.database.audit_capture().restore();

    assert_eq!(stored_run_count(&harness).await, 0);
    assert!(
        harness.database.audit_entries().is_empty(),
        "a refused request entry leaves the destination empty"
    );
}

/// Run cancellation appends its request entry before it reads or closes the
/// run: a writer that refuses that entry answers an outage and leaves the run
/// open and resumable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_cancellation_closes_nothing_when_the_audit_writer_refuses_its_request_entry() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("audit-refused-cancel", 2), 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let accepted = harness.database.audit_entries().len();

    harness.database.audit_capture().fail_after(0);
    let refused = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    harness.database.audit_capture().restore();

    let (status, last_attempt) = stored_run_status(&harness, &run_id).await;
    assert_eq!(status, "open");
    assert_eq!(last_attempt, None);
    assert_eq!(harness.database.audit_entries().len(), accepted);
}

/// A package change blocks an open run only after the blocking submission's
/// request entry is accepted: a refused entry leaves the run open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_is_not_blocked_when_the_audit_writer_refuses_the_request_entry() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("audit-refused-block", 4), 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let changed = harness.restart_with_revision("package-ingestion-2").await;

    harness.database.audit_capture().fail_after(0);
    let refused = changed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    harness.database.audit_capture().restore();

    let (status, last_attempt) = stored_run_status(&harness, &run_id).await;
    assert_eq!(status, "open");
    assert_eq!(last_attempt, None);
}

/// A committed chunk's replay moves the run's attempt marker only after its
/// request entry is accepted: a refused entry leaves the marker where the
/// commit left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_moves_no_attempt_marker_when_the_audit_writer_refuses_the_request_entry() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("audit-refused-replay", 4), 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let before = stored_run_status(&harness, &run_id).await;

    harness.database.audit_capture().fail_after(0);
    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    harness.database.audit_capture().restore();

    assert_eq!(stored_run_status(&harness, &run_id).await, before);
}

/// Creation and cancellation each write one request entry before their
/// effect and one response entry after it, correlated by the request, and
/// neither entry carries the raw principal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_creation_and_cancellation_correlate_a_request_and_a_response_entry() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("audit-correlated", 2), 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let cancelled = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(cancelled.status(), StatusCode::OK);

    let entries = harness
        .database
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["schema"] == "breg-ingestion-audit/v1")
        .collect::<Vec<_>>();
    let shape = entries
        .iter()
        .map(|entry| {
            (
                entry["phase"].as_str().expect("phase").to_owned(),
                entry["record"]["transition"]
                    .as_str()
                    .or_else(|| entry["record"]["outcome"].as_str())
                    .expect("transition or outcome")
                    .to_owned(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        shape,
        [
            ("request".to_owned(), "create".to_owned()),
            ("response".to_owned(), "created".to_owned()),
            ("request".to_owned(), "cancel".to_owned()),
            ("response".to_owned(), "cancelled".to_owned()),
        ]
    );
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    assert_eq!(entries[2]["correlation"], entries[3]["correlation"]);
    assert_ne!(entries[0]["correlation"], entries[2]["correlation"]);
    assert_eq!(entries[2]["record"]["runId"], run_id);
    for entry in &entries {
        assert!(!entry.to_string().contains(PRINCIPAL));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timer_ingestion_stages_checkpoint_receipt_and_generations_atomically() {
    let harness = IngestionHarness::from_registry(Arc::new(timer_ingestion_registry())).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let plan = plan_chunks(&timer_ingestion_items("timer-ingestion", 2), 2);
    let created = harness
        .post_json(
            "/v1/records/services/ingestion-runs",
            &claims,
            harness.run_body("create", &plan),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let run_id = body_json(created).await["run"]["runId"]
        .as_str()
        .expect("timer ingestion run id")
        .to_owned();
    let before = timer_ingestion_counts(&harness).await;
    let first = harness
        .post_json(
            &format!("/v1/records/services/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&plan, 0),
        )
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let first = body_json(first).await;
    let first_batch = first["receipt"]["batch"].clone();
    assert_eq!(first["receipt"]["replayed"], false);
    let after = timer_ingestion_counts(&harness).await;
    assert_eq!(after.records, before.records + 2);
    assert_eq!(after.revisions, before.revisions + 2);
    assert_eq!(after.outbox, before.outbox + 2);
    assert_eq!(after.chunk_receipts, before.chunk_receipts + 1);
    assert_eq!(after.generations, before.generations + 2);
    assert_eq!(after.current_markers, before.current_markers + 2);
    let run = harness.read_run_for(&claims, "services", &run_id).await;
    assert_eq!(run["committedItems"], 2);
    assert_eq!(run["nextChunkIndex"], 1);

    let replay = harness
        .post_json(
            &format!("/v1/records/services/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&plan, 0),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    let replay = body_json(replay).await;
    assert_eq!(replay["receipt"]["batch"], first_batch);
    assert_eq!(replay["receipt"]["replayed"], true);
    assert_eq!(timer_ingestion_counts(&harness).await, after);

    let fault_plan = plan_chunks(&timer_ingestion_items("timer-ingestion-fault", 2), 2);
    let fault_run = harness
        .post_json(
            "/v1/records/services/ingestion-runs",
            &claims,
            harness.run_body("create", &fault_plan),
        )
        .await;
    assert_eq!(fault_run.status(), StatusCode::CREATED);
    let fault_run = body_json(fault_run).await["run"]["runId"]
        .as_str()
        .expect("fault run id")
        .to_owned();
    let before_fault = timer_ingestion_counts(&harness).await;
    let faulted = harness
        .restart(Some(MutationFaultPoint::BeforeCommit))
        .await;
    let refused = faulted
        .post_json(
            &format!("/v1/records/services/ingestion-runs/{fault_run}/chunks"),
            &claims,
            chunk_body(&fault_plan, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(timer_ingestion_counts(&harness).await, before_fault);
    let fault_run_state = harness.read_run_for(&claims, "services", &fault_run).await;
    assert_eq!(fault_run_state["committedItems"], 0);
    assert_eq!(fault_run_state["nextChunkIndex"], 0);

    let invalid_plan = plan_chunks(
        &[json!({"operation":"create","data":{
            "status":"scheduled",
            "activatesAt":"2100-05-01T00:00:00Z",
            "activationNotAfter":"2100-05-01T00:00:00Z",
            "activationRevision":"00000000-0000-4000-8000-000000000099",
            "paused":false,"description":"invalid ingestion timer","jurisdiction":"zone-a"
        }})],
        1,
    );
    let invalid_run = harness
        .post_json(
            "/v1/records/services/ingestion-runs",
            &claims,
            harness.run_body("create", &invalid_plan),
        )
        .await;
    assert_eq!(invalid_run.status(), StatusCode::CREATED);
    let invalid_run = body_json(invalid_run).await["run"]["runId"]
        .as_str()
        .expect("invalid run id")
        .to_owned();
    let before_invalid = timer_ingestion_counts(&harness).await;
    let invalid = harness
        .post_json(
            &format!("/v1/records/services/ingestion-runs/{invalid_run}/chunks"),
            &claims,
            chunk_body(&invalid_plan, 0),
        )
        .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let invalid = body_json(invalid).await;
    assert_eq!(invalid["code"], "request.invalid");
    assert_eq!(invalid["atField"], "activates-at");
    assert_eq!(invalid["notAfterField"], "activation-not-after");
    assert!(!invalid.to_string().contains("2100-05-01"));
    assert_eq!(timer_ingestion_counts(&harness).await, before_invalid);
    harness.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timer_import_rolls_back_authority_consumption_and_replay_consumes_once() {
    let harness =
        IngestionHarness::from_registry(Arc::new(timer_import_ingestion_registry())).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let plan = plan_chunks(&timer_ingestion_items("timer-import-authority", 2), 2);
    let authority = harness
        .import_operator()
        .open(ImportAuthorityOpenRequest {
            entity_id: "service",
            profile_id: "operator",
            max_items: 2,
            expires_in: DEFAULT_IMPORT_AUTHORITY_WINDOW,
            input_digests: std::slice::from_ref(&plan.input_digest),
            operator_reference: "timer-import-proof",
            reason: "prove atomic timer import consumption",
        })
        .await
        .expect("operator opens the exact timer import authority");
    assert_eq!(authority.status, ImportAuthorityStatus::Open);
    assert_eq!(authority.committed_items, 0);

    let created = harness
        .post_json(
            "/v1/records/services/ingestion-runs",
            &claims,
            harness.run_body("create", &plan),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let run_id = body_json(created).await["run"]["runId"]
        .as_str()
        .expect("timer import run id")
        .to_owned();
    let before_fault = timer_ingestion_counts(&harness).await;
    let faulted = harness
        .restart(Some(MutationFaultPoint::BeforeCommit))
        .await;
    let refused = faulted
        .post_json(
            &format!("/v1/records/services/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&plan, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(timer_ingestion_counts(&harness).await, before_fault);
    let rolled_back = harness.import_authority(authority.authority_id).await;
    assert_eq!(rolled_back.status, ImportAuthorityStatus::Open);
    assert_eq!(rolled_back.committed_items, 0);
    let rolled_back_run = harness.read_run_for(&claims, "services", &run_id).await;
    assert_eq!(rolled_back_run["committedItems"], 0);
    assert_eq!(rolled_back_run["nextChunkIndex"], 0);

    let first = harness
        .post_json(
            &format!("/v1/records/services/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&plan, 0),
        )
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let first = body_json(first).await;
    assert_eq!(first["receipt"]["replayed"], false);
    let first_batch = first["receipt"]["batch"].clone();
    let after = timer_ingestion_counts(&harness).await;
    assert_eq!(after.records, before_fault.records + 2);
    assert_eq!(after.revisions, before_fault.revisions + 2);
    assert_eq!(after.outbox, before_fault.outbox + 2);
    assert_eq!(after.chunk_receipts, before_fault.chunk_receipts + 1);
    assert_eq!(after.generations, before_fault.generations + 2);
    assert_eq!(after.current_markers, before_fault.current_markers + 2);
    let consumed = harness.import_authority(authority.authority_id).await;
    assert_eq!(consumed.status, ImportAuthorityStatus::Exhausted);
    assert_eq!(consumed.committed_items, 2);

    let replay = harness
        .post_json(
            &format!("/v1/records/services/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&plan, 0),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    let replay = body_json(replay).await;
    assert_eq!(replay["receipt"]["batch"], first_batch);
    assert_eq!(replay["receipt"]["replayed"], true);
    assert_eq!(timer_ingestion_counts(&harness).await, after);
    let replayed = harness.import_authority(authority.authority_id).await;
    assert_eq!(replayed.status, ImportAuthorityStatus::Exhausted);
    assert_eq!(replayed.committed_items, 2);
    harness.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timer_ingestion_takes_control_before_the_run_parent_lock() {
    let harness = IngestionHarness::from_registry(Arc::new(timer_ingestion_registry())).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let plan = plan_chunks(&timer_ingestion_items("timer-ingestion-lock-order", 1), 1);
    let created = harness
        .post_json(
            "/v1/records/services/ingestion-runs",
            &claims,
            harness.run_body("create", &plan),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let run_id = Uuid::parse_str(
        body_json(created).await["run"]["runId"]
            .as_str()
            .expect("timer ingestion run id"),
    )
    .expect("run id is canonical");
    let before = timer_ingestion_counts(&harness).await;

    let (mut blocker, blocker_task) = harness.database.connect_migration().await;
    let blocker = blocker.transaction().await.expect("pause blocker begins");
    blocker
        .execute(
            "SELECT pg_advisory_xact_lock(
                 pg_catalog.hashtextextended('breg/record-timer-control/v1', 0)
             )",
            &[],
        )
        .await
        .expect("test exclusively holds timer control lock");
    let blocker_pid: i32 = blocker
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("control holder has a backend")
        .get(0);

    let app = harness.app.clone();
    let request_claims = claims.clone();
    let uri = format!("/v1/records/services/ingestion-runs/{run_id}/chunks");
    let body = chunk_body(&plan, 0);
    let submission =
        tokio::spawn(async move { post_json(&app, &uri, &request_claims, body).await });
    let waiter_pid = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let waiting = blocker
                .query_opt(
                    "SELECT waiter.pid
                       FROM pg_catalog.pg_locks AS waiter
                       JOIN pg_catalog.pg_locks AS holder
                         ON holder.locktype=waiter.locktype
                        AND holder.database IS NOT DISTINCT FROM waiter.database
                        AND holder.classid IS NOT DISTINCT FROM waiter.classid
                        AND holder.objid IS NOT DISTINCT FROM waiter.objid
                        AND holder.objsubid IS NOT DISTINCT FROM waiter.objsubid
                      WHERE holder.pid=$1
                        AND holder.granted
                        AND waiter.locktype='advisory'
                        AND NOT waiter.granted
                        AND waiter.pid<>holder.pid
                      LIMIT 1",
                    &[&blocker_pid],
                )
                .await
                .expect("test observes exact advisory wait");
            if let Some(waiting) = waiting {
                break waiting.get::<_, i32>(0);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("ingestion writer waits on timer control");
    assert_ne!(waiter_pid, blocker_pid);
    let locked_run: Uuid = blocker
        .query_one(
            "SELECT run_id
               FROM registry_internal.registry_ingestion_runs
              WHERE run_id=$1
              FOR UPDATE NOWAIT",
            &[&run_id],
        )
        .await
        .expect("writer has not locked its ingestion parent before timer control")
        .get(0);
    assert_eq!(locked_run, run_id, "the exact run parent remained lockable");
    blocker
        .rollback()
        .await
        .expect("pause blocker releases control and parent");
    blocker_task.abort();

    let response = tokio::time::timeout(Duration::from_secs(3), submission)
        .await
        .expect("ingestion continues after pause releases")
        .expect("ingestion task joins");
    assert_eq!(response.status(), StatusCode::OK);
    let after = timer_ingestion_counts(&harness).await;
    assert_eq!(after.records, before.records + 1);
    assert_eq!(after.revisions, before.revisions + 1);
    assert_eq!(after.outbox, before.outbox + 1);
    assert_eq!(after.chunk_receipts, before.chunk_receipts + 1);
    assert_eq!(after.committed_items, before.committed_items + 1);
    assert_eq!(after.generations, before.generations + 1);
    assert_eq!(after.current_markers, before.current_markers + 1);
    let run = harness
        .read_run_for(&claims, "services", &run_id.to_string())
        .await;
    assert_eq!(run["committedItems"], 1);
    assert_eq!(run["nextChunkIndex"], 1);
    harness.database.cleanup().await;
}

fn timer_ingestion_registry() -> registry_breg::CompiledRegistry {
    timer_ingestion_registry_with_operations(&[
        "create",
        "get",
        "list",
        "patch",
        "tombstone",
        "batch",
    ])
}

fn timer_import_ingestion_registry() -> registry_breg::CompiledRegistry {
    timer_ingestion_registry_with_operations(&["import"])
}

fn timer_ingestion_registry_with_operations(
    operations: &[&str],
) -> registry_breg::CompiledRegistry {
    let mut source: Value = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/future-activation/registry.yaml"
        ))
        .expect("public timer example is valid YAML")
        .expect("public timer example is nonempty")
        .to_json_value();
    source["recordTypes"]["service"]["batch"] = json!({"maximumItems":3,"maximumBytes":8192});
    source["recordTypes"]["service"]["hooks"]
        .as_array_mut()
        .expect("timer fixture hooks are an array")
        .push(json!({
            "id":"service-created-v1",
            "phase":"after",
            "trigger":"created",
            "projection":["status","activates-at"]
        }));
    let renamed = source["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("service-editor")
        .expect("the future-activation example has a service-editor profile");
    source["accessProfiles"]["operator"] = renamed;
    source["accessProfiles"]["operator"]["requiredScopes"] = json!(["records:write"]);
    source["accessProfiles"]["operator"]["requiredPurposes"] = json!(["case-management"]);
    source["accessProfiles"]["operator"]["permissions"]["records"][0]["operations"] =
        json!(operations);
    let bytes = serde_json::to_vec(&source).expect("timer ingestion fixture serializes");
    let project = parse_project_json(&bytes).expect("timer ingestion fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("timer ingestion fixture compiles")
}

fn timer_ingestion_items(prefix: &str, count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| {
            json!({"operation":"create","data":{
                "status":"scheduled",
                "activatesAt":"2100-01-01T00:00:00Z",
                "activationNotAfter":"2100-01-02T00:00:00Z",
                "activationRevision":format!("00000000-0000-4000-8000-{:012}", index + 1),
                "paused":false,
                "description":format!("{prefix}-{index}"),
                "jurisdiction":"zone-a"
            }})
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TimerIngestionCounts {
    records: i64,
    revisions: i64,
    outbox: i64,
    chunk_receipts: i64,
    committed_items: i64,
    generations: i64,
    current_markers: i64,
}

async fn timer_ingestion_counts(harness: &IngestionHarness) -> TimerIngestionCounts {
    let table = &harness.registry.entities()["service"].physical_table;
    let row = harness
        .database
        .admin
        .query_one(
            &format!(
                "SELECT
                   (SELECT count(*) FROM registry_data.\"{table}\"),
                   (SELECT count(*) FROM registry_internal.registry_revisions),
                   (SELECT count(*) FROM registry_internal.registry_outbox),
                   (SELECT count(*) FROM registry_internal.registry_ingestion_run_chunks),
                   (SELECT coalesce(sum(committed_items),0)::bigint FROM registry_internal.registry_ingestion_runs),
                   (SELECT count(*) FROM registry_internal.registry_record_timer_generations),
                   (SELECT count(*) FROM registry_internal.registry_record_timer_current)"
            ),
            &[],
        )
        .await
        .expect("administrator inspects ingestion Record and timer state");
    TimerIngestionCounts {
        records: row.get(0),
        revisions: row.get(1),
        outbox: row.get(2),
        chunk_receipts: row.get(3),
        committed_items: row.get(4),
        generations: row.get(5),
        current_markers: row.get(6),
    }
}

/// A cancellation the service refuses after its request entry was accepted
/// still closes that request with a response entry under the same
/// correlation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_cancellation_answers_its_request_entry_with_a_response_entry() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let refused = harness
        .post_empty(
            &format!(
                "/v1/records/widgets/ingestion-runs/{}/cancel",
                Uuid::new_v4()
            ),
            &claims,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);

    let entries = harness.database.audit_entries();
    let request = entries
        .iter()
        .find(|entry| {
            entry["schema"] == "breg-ingestion-audit/v1"
                && entry["phase"] == "request"
                && entry["record"]["transition"] == "cancel"
        })
        .expect("the cancellation request entry is written");
    let responses = entries
        .iter()
        .filter(|entry| {
            entry["phase"] == "response" && entry["correlation"] == request["correlation"]
        })
        .count();
    assert_eq!(responses, 1, "the refusal answers the request once");
}

async fn stored_run_count(harness: &IngestionHarness) -> i64 {
    harness
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_ingestion_runs",
            &[],
        )
        .await
        .expect("administrator counts the stored runs")
        .get(0)
}

async fn stored_run_status(harness: &IngestionHarness, run_id: &str) -> (String, Option<String>) {
    let row = harness
        .database
        .admin
        .query_one(
            "SELECT status, last_attempt_outcome
               FROM registry_internal.registry_ingestion_runs
              WHERE run_id = $1",
            &[&Uuid::parse_str(run_id).expect("run id parses")],
        )
        .await
        .expect("administrator inspects the stored run");
    (row.get(0), row.get(1))
}

/// Two identical submissions that both pass the service preflight serialize
/// on the run row lock: the winner commits the chunk and the loser replays
/// the stored receipt inside the coordinator, under the lock. That row-lock
/// replay releases the retained record values a second time, so it owes the
/// journal the same disclosure record the service-level releases owe; an
/// unaudited second release is indistinguishable from a leak.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_lock_replay_discloses_an_audited_receipt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("row-lock-disclosure", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;

    // Hold the run row lock just long enough for both submissions to pass
    // their plain-SELECT preflight and queue inside the coordinator's
    // lock_run. The hold must stay under the mutation lock timeout, or the
    // waiters would fail out of the queue instead of racing on the lock.
    harness
        .database
        .admin
        .execute("BEGIN", &[])
        .await
        .expect("administrator opens a locking transaction");
    let locked = harness
        .database
        .admin
        .query_opt(
            "SELECT run_id FROM registry_internal.registry_ingestion_runs
              WHERE run_id = $1 FOR UPDATE",
            &[&Uuid::parse_str(&run_id).expect("run id parses")],
        )
        .await
        .expect("administrator holds the run row lock");
    assert!(locked.is_some(), "the created run row is locked");

    let uri = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks");
    let submission_b = {
        let app = harness.app.clone();
        let uri = uri.clone();
        let claims = claims.clone();
        let body = chunk_body(&chunks, 0);
        tokio::spawn(async move { post_json(&app, &uri, &claims, body).await })
    };
    assert_eq!(
        poll_waiting_runtime_locks(&harness, 1, Duration::from_secs(3)).await,
        1,
        "submission B parks on the run row lock"
    );

    let submission_a = {
        let app = harness.app.clone();
        let claims = claims.clone();
        let body = chunk_body(&chunks, 0);
        tokio::spawn(async move { post_json(&app, &uri, &claims, body).await })
    };
    assert_eq!(
        poll_waiting_runtime_locks(&harness, 2, Duration::from_millis(1500)).await,
        2,
        "submission A parks behind submission B on the run row lock"
    );

    // Release the row lock: the winner commits the chunk, and the loser
    // replays the stored receipt under the row lock.
    harness
        .database
        .admin
        .execute("COMMIT", &[])
        .await
        .expect("administrator releases the run row lock");
    let response_b = submission_b.await.expect("submission B completes");
    let response_a = submission_a.await.expect("submission A completes");
    assert_eq!(response_b.status(), StatusCode::OK);
    assert_eq!(response_a.status(), StatusCode::OK);
    let replayed_b = body_json(response_b).await["receipt"]["replayed"]
        .as_bool()
        .expect("submission B answers a receipt");
    let replayed_a = body_json(response_a).await["receipt"]["replayed"]
        .as_bool()
        .expect("submission A answers a receipt");
    assert_ne!(
        replayed_a, replayed_b,
        "one submission commits and the other replays under the row lock"
    );
    assert_eq!(
        durable_widget_count(&harness).await,
        2,
        "the raced chunk mutates exactly once"
    );

    let disclosures = receipt_disclosures(&harness, &run_id).await;
    assert_eq!(
        disclosures.len(),
        1,
        "the row-lock replay discloses exactly the one release it makes"
    );
    assert_eq!(disclosures[0]["chunkIndex"], 0);
    assert!(
        disclosures[0]
            .get("correlation")
            .is_some_and(Value::is_string),
        "the disclosure names the request that caused it"
    );
}

/// The retained-receipt releases take their durable identity gate inside the
/// transaction that writes the disclosure record, not in a separate earlier
/// read: while an activation holds the Registry lock exclusively, a replay
/// and a recovery park before serving, and both release once it frees.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_releases_serve_only_under_the_registry_lock() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("release-lock", 2);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // Hold the Registry lock exclusively, as an activation would while it
    // swaps the durable binding. The hold stays inside the 2-second lock
    // timeout the release transactions run under.
    harness
        .database
        .admin
        .execute("BEGIN", &[])
        .await
        .expect("administrator opens a locking transaction");
    harness
        .database
        .admin
        .execute(
            "SELECT pg_advisory_xact_lock($1)",
            &[&harness.lock_key.get()],
        )
        .await
        .expect("administrator holds the Registry lock");

    let uri = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks");
    let replay = {
        let app = harness.app.clone();
        let uri = uri.clone();
        let claims = claims.clone();
        let body = chunk_body(&chunks, 0);
        tokio::spawn(async move { post_json(&app, &uri, &claims, body).await })
    };
    let recovered = {
        let app = harness.app.clone();
        let uri = format!("{uri}/0/receipt");
        let claims = claims.clone();
        tokio::spawn(async move { get_json(&app, &uri, &claims).await })
    };
    assert_eq!(
        poll_waiting_registry_locks(&harness, 2, Duration::from_millis(1500)).await,
        2,
        "the replay and the recovery park on the Registry lock before serving"
    );

    // Release the lock: the identity checks succeed and both releases serve.
    harness
        .database
        .admin
        .execute("COMMIT", &[])
        .await
        .expect("administrator releases the Registry lock");
    let replayed = replay.await.expect("the replay completes");
    let receipt = recovered.await.expect("the recovery completes");
    assert_eq!(replayed.status(), StatusCode::OK);
    assert_eq!(body_json(replayed).await["receipt"]["replayed"], true);
    assert_eq!(receipt.status(), StatusCode::OK);
}

/// A chunk receipt over an encrypted field stores the sealed envelope exactly
/// as the batch route's idempotency cache does, and opens it at the same
/// release edge: the fresh answer carries the plaintext member, no envelope
/// marker reaches the caller, and the stored receipt bytes stay sealed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_receipt_opens_encrypted_members_and_stays_sealed_at_rest() {
    let harness =
        IngestionHarness::from_registry_with_encryption(encrypted_widget_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&encrypted_items("encrypted-fresh", 2), 2);
    let run_id = harness.create_run(&claims, &chunks).await;

    let submitted = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(submitted.status(), StatusCode::OK);
    let raw = body_bytes(submitted).await;
    assert!(
        !contains_envelope_marker(&raw),
        "the fresh receipt answer carries no sealed envelope"
    );
    let body: Value = serde_json::from_slice(&raw).expect("receipt answer is JSON");
    let results = body["receipt"]["batch"]["results"]
        .as_array()
        .expect("receipt results");
    assert_eq!(
        results[0]["record"]["domainData"]["serialNumber"],
        "SN-0000"
    );
    assert_eq!(
        results[1]["record"]["domainData"]["serialNumber"],
        "SN-0001"
    );

    assert_receipt_stays_sealed(&harness, &run_id).await;
}

/// Replays and the receipt recovery release the same stored bytes, so both
/// open the sealed members before the answer leaves while the receipt stays
/// sealed at rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replayed_and_recovered_receipts_open_encrypted_members() {
    let harness =
        IngestionHarness::from_registry_with_encryption(encrypted_widget_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&encrypted_items("encrypted-replay", 1), 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    let replay = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    let raw = body_bytes(replay).await;
    assert!(
        !contains_envelope_marker(&raw),
        "the replayed receipt answer carries no sealed envelope"
    );
    let body: Value = serde_json::from_slice(&raw).expect("replay answer is JSON");
    assert_eq!(body["receipt"]["replayed"], true);
    assert_eq!(
        body["receipt"]["batch"]["results"][0]["record"]["domainData"]["serialNumber"],
        "SN-0000"
    );

    let recovered = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(recovered.status(), StatusCode::OK);
    let raw = body_bytes(recovered).await;
    assert!(
        !contains_envelope_marker(&raw),
        "the recovered receipt answer carries no sealed envelope"
    );
    let body: Value = serde_json::from_slice(&raw).expect("recovery answer is JSON");
    assert_eq!(
        body["batch"]["results"][0]["record"]["domainData"]["serialNumber"],
        "SN-0000"
    );

    assert_receipt_stays_sealed(&harness, &run_id).await;
}

/// Without key state, no receipt release may answer sealed members: a fresh
/// submission, a replay, and a recovery all answer an outage, no envelope
/// reaches any caller, and the stored receipt stays sealed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_releases_fail_closed_without_key_state() {
    let harness =
        IngestionHarness::from_registry_with_encryption(encrypted_widget_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&encrypted_items("encrypted-closed", 2), 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    assert_eq!(durable_widget_count(&harness).await, 2);

    // A restarted process without key state can still admit the run surface,
    // but no receipt it holds may leave sealed.
    let closed = harness.restart_without_field_encryption().await;
    let replay = closed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!contains_envelope_marker(&body_bytes(replay).await));

    let recovered = closed
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(recovered.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!contains_envelope_marker(&body_bytes(recovered).await));

    // A fresh submission under the same process cannot even seal its items,
    // so it answers an outage and commits nothing.
    let fresh_chunks = plan_chunks(&encrypted_items("encrypted-closed-fresh", 1), 2);
    let created = closed
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &claims,
            harness.run_body("create", &fresh_chunks),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let fresh_run = body_json(created).await["run"]["runId"]
        .as_str()
        .expect("run id")
        .to_owned();
    let fresh = closed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{fresh_run}/chunks"),
            &claims,
            chunk_body(&fresh_chunks, 0),
        )
        .await;
    assert_eq!(fresh.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!contains_envelope_marker(&body_bytes(fresh).await));
    assert_eq!(
        durable_widget_count(&harness).await,
        2,
        "the refused fresh chunk commits nothing"
    );

    assert_receipt_stays_sealed(&harness, &run_id).await;
}

/// The binding a stale serving instance enforces is the one the database
/// holds active, not the retired identity the process started under: the
/// successor reports the run blocked, and the next chunk submission takes the
/// blocked transition durably even through the stale instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_instance_reports_and_blocks_runs_against_the_durable_binding() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("stale-instance", 4);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // The successor revision activates in the database while the original
    // process keeps serving its retired identity.
    let successor = harness.restart_with_revision("package-ingestion-2").await;

    let inspected = successor
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}"),
            &claims,
        )
        .await;
    assert_eq!(inspected.status(), StatusCode::OK);
    let run = body_json(inspected).await["run"].clone();
    assert_eq!(run["status"], "blocked");
    assert_eq!(run["blockedReason"], "activePackageChanged");

    // The stale instance takes the blocking transition and answers the
    // value-free blocked refusal once its audit response entry is accepted.
    // That entry goes to the audit writer, not the database, so it does not
    // depend on the identity the process started under.
    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.run-blocked");

    let after = successor
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}"),
            &claims,
        )
        .await;
    let after = body_json(after).await["run"].clone();
    assert_eq!(after["status"], "blocked");
    assert_eq!(after["blockedReason"], "activePackageChanged");
    assert_eq!(after["committedItems"], 2);
    assert_eq!(after["nextChunkIndex"], 1);

    let blocked_records = blocked_run_records(&harness);
    assert!(
        !blocked_records.is_empty(),
        "the stale instance wrote the blocked transition"
    );
}

/// The replay and recovery arms release a stored batch answer, so they owe
/// the same durable activation interlock ordinary protected reads owe: an
/// instance whose package a successor retired must refuse both releases with
/// an outage and write no disclosure record, while the current instance
/// still serves the retained receipt under the contract.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_instance_cannot_release_a_retained_receipt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("stale-receipt", 4);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // The successor revision activates in the database while the original
    // process keeps serving its retired identity.
    let successor = harness.restart_with_revision("package-ingestion-2").await;

    let replay = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(
        replay.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the stale instance cannot replay a retained receipt"
    );
    let recovered = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(
        recovered.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the stale instance cannot recover a retained receipt"
    );
    assert!(
        receipt_disclosures(&harness, &run_id).await.is_empty(),
        "the refused releases write no disclosure record"
    );

    // The current instance owes the caller the receipt either way: the
    // committed prefix and its receipts survive the package change.
    let current_replay = successor
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(current_replay.status(), StatusCode::OK);
    assert_eq!(body_json(current_replay).await["receipt"]["replayed"], true);
    let current_recovered = successor
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(current_recovered.status(), StatusCode::OK);
}

/// Cancellation permanently closes an otherwise resumable run, so it owes the
/// same durable activation interlock run creation and chunk submission owe:
/// an instance whose package a successor retired answers an outage and leaves
/// the run untouched, while the current instance can still cancel it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_instance_cannot_cancel_an_open_run() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("stale-cancel", 4);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // The successor revision activates in the database while the original
    // process keeps serving its retired identity.
    let successor = harness.restart_with_revision("package-ingestion-2").await;

    let cancelled = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(
        cancelled.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the stale instance cannot cancel a run"
    );

    // The run keeps its committed prefix and stays resumable: the stored row
    // is still open, and the successor can still cancel it.
    let stored = harness
        .database
        .admin
        .query_opt(
            "SELECT status, committed_items, next_chunk_index
               FROM registry_internal.registry_ingestion_runs
              WHERE run_id = $1",
            &[&Uuid::parse_str(&run_id).expect("run id parses")],
        )
        .await
        .expect("administrator inspects the stored run")
        .expect("the run row exists");
    assert_eq!(stored.get::<_, String>(0), "open");
    assert_eq!(stored.get::<_, i64>(1), 2);
    assert_eq!(stored.get::<_, i64>(2), 1);

    let successor_cancel = successor
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(successor_cancel.status(), StatusCode::OK);
    assert_eq!(
        body_json(successor_cancel).await["run"]["status"],
        "cancelled"
    );
}

/// A run read and a run listing answer only while the durable identity this
/// process serves is still active: a successor activation retires the
/// runtime, so the stale instance refuses both surfaces with an outage
/// instead of disclosing a run's binding, digests, counts, and progress,
/// while the successor reads and lists the run normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_instance_cannot_read_or_list_runs() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("stale-read", 4);
    let chunks = plan_chunks(&items, 2);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // The successor revision activates in the database while the original
    // process keeps serving its retired identity.
    let successor = harness.restart_with_revision("package-ingestion-2").await;

    let read = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}"),
            &claims,
        )
        .await;
    assert_eq!(
        read.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the stale instance cannot read a run"
    );
    assert_eq!(body_json(read).await["code"], "service.unavailable");
    let list = harness
        .get_json("/v1/records/widgets/ingestion-runs", &claims)
        .await;
    assert_eq!(
        list.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the stale instance cannot list runs"
    );
    assert_eq!(body_json(list).await["code"], "service.unavailable");

    // The current instance owes the caller the read and the listing either
    // way: the committed prefix survives the package change, and its runs
    // answer against the durable binding.
    let current = successor
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}"),
            &claims,
        )
        .await;
    assert_eq!(current.status(), StatusCode::OK);
    let run = body_json(current).await["run"].clone();
    assert_eq!(run["status"], "blocked");
    assert_eq!(run["blockedReason"], "activePackageChanged");
    assert_eq!(run["committedItems"], 2);
    let page = successor
        .get_json("/v1/records/widgets/ingestion-runs", &claims)
        .await;
    assert_eq!(page.status(), StatusCode::OK);
    let runs = body_json(page).await["runs"]
        .as_array()
        .expect("the listing carries runs")
        .clone();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["runId"], run_id.as_str());
    assert_eq!(runs[0]["status"], "blocked");
}

/// The published ingestion operations carry every problem response their
/// handlers can produce: a producible refusal outside the published contract
/// is invisible to generated clients and contract validators.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingestion_operations_publish_their_producible_problem_responses() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let openapi = harness.get_json("/openapi.json", &claims).await;
    assert_eq!(openapi.status(), StatusCode::OK);
    let paths = body_json(openapi).await["paths"].clone();

    let create = &paths["/v1/records/widgets/ingestion-runs"]["post"]["responses"];
    assert!(
        create["415"].is_object(),
        "create-run publishes its media-type refusal"
    );
    let submit = &paths["/v1/records/widgets/ingestion-runs/{run_id}/chunks"]["post"]["responses"];
    assert!(
        submit["415"].is_object(),
        "submit-chunk publishes its media-type refusal"
    );
    let cancel = &paths["/v1/records/widgets/ingestion-runs/{run_id}/cancel"]["post"]["responses"];
    assert!(
        cancel["403"]["content"]["application/problem+json"]["examples"]
            ["ingestion.profile-mismatch"]
            .is_object(),
        "cancel publishes its profile-mismatch refusal"
    );
    assert!(
        cancel["415"].is_object(),
        "cancel publishes its media-type refusal"
    );
}

/// The published chunk schema carries the compiled batch ceiling the runtime
/// enforces, so generated clients refuse oversized chunks before sending.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chunk_submission_schema_publishes_the_batch_maximum_items() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let openapi = harness.get_json("/openapi.json", &claims).await;
    assert_eq!(openapi.status(), StatusCode::OK);
    let schema = body_json(openapi).await["paths"]
        ["/v1/records/widgets/ingestion-runs/{run_id}/chunks"]["post"]["requestBody"]["content"]
        ["application/json"]["schema"]
        .clone();
    assert_eq!(schema["properties"]["items"]["minItems"], 1);
    assert_eq!(schema["properties"]["items"]["maxItems"], 3);
}

/// A drifted access context can neither drive nor terminate a run: cancel
/// owes the run the same profile and bound-context checks chunk submission
/// and receipt recovery owe it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_cancellation_requires_the_runs_bound_access_context() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let drifted = operator_claims(PRINCIPAL, "zone-b");
    let chunks = plan_chunks(&announce_items("cancel-bound", 3), 3);
    let run_id = harness.create_run(&claims, &chunks).await;

    let refused = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &drifted,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(refused).await["code"],
        "ingestion.profile-mismatch"
    );
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(run["status"], "open");

    let cancelled = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(cancelled.status(), StatusCode::OK);
    assert_eq!(body_json(cancelled).await["run"]["status"], "cancelled");
}

/// Reading a run owes the run the same bound-context admission every other
/// run surface applies: the same principal under a drifted context is refused
/// the run's metadata, and the creating context still reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_reading_requires_the_runs_bound_access_context() {
    let harness = IngestionHarness::create().await;
    let zone_a = operator_claims(PRINCIPAL, "zone-a");
    let zone_b = operator_claims(PRINCIPAL, "zone-b");
    let chunks = plan_chunks(&announce_items("read-bound", 2), 3);
    let run_id = harness.create_run(&zone_a, &chunks).await;

    let drifted = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}"),
            &zone_b,
        )
        .await;
    assert_eq!(drifted.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(drifted).await["code"],
        "ingestion.profile-mismatch"
    );

    let bound = harness.read_run(&zone_a, &run_id).await;
    assert_eq!(bound["status"], "open");
    assert_eq!(bound["runId"], run_id.as_str());
}

/// A run may be created only under the package the database still holds
/// active: a stale process whose compiled configuration a successor package
/// superseded cannot insert a run bound to the retired revision, because run
/// creation takes the same durable activation interlock ordinary mutations
/// take.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_process_cannot_create_a_run_under_a_retired_package() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("stale-create", 1), 3);

    // The database activates a successor revision while this process keeps
    // serving with its original compiled configuration.
    let _successor = harness.restart_with_revision("package-ingestion-2").await;
    let refused = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &claims,
            harness.run_body("create", &chunks),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);

    // No run row was written under the retired binding.
    let listed = harness
        .get_json("/v1/records/widgets/ingestion-runs", &claims)
        .await;
    assert_eq!(listed.status(), StatusCode::OK);
    assert_eq!(
        body_json(listed).await["runs"]
            .as_array()
            .expect("runs")
            .len(),
        0
    );
}

/// A syntactically valid submission the run refuses still owes the journal a
/// durable refusal envelope: divergent attempts on the run routes are audited
/// exactly like the refusals the ordinary mutation boundary audits, and an
/// audit outage gates the refusal answer instead of passing silently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_level_chunk_refusals_are_audited() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("audited-refusal", 5);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;

    // A well-formed submission at the wrong index is refused before the batch
    // coordinator, so only the boundary refusal audit can record it.
    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.chunk-mismatch");

    let rows = harness
        .database
        .audit_records()
        .into_iter()
        .filter(|record| {
            record["phase"] == "refusal" && record["operationId"] == "records.widget.batch"
        })
        .collect::<Vec<_>>();
    assert!(
        !rows.is_empty(),
        "the chunk refusal is audited like any mutation refusal"
    );
}

/// A committed chunk replays from the stored receipt whatever a successor
/// package does to the compiled batch limits: the replay comparison is
/// package-independent by design, so recovery of the committed prefix must
/// survive a package that lowers the ceilings the chunk was admitted under.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committed_chunk_replays_after_the_package_lowers_the_batch_limits() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("lowered-limits", 3);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    assert_eq!(durable_widget_count(&harness).await, 3);

    // A successor package with lower compiled batch limits activates; its
    // process serves the replay of a chunk the old ceiling admitted.
    let fixture = format!("{FIXTURE_HEAD}{FIXTURE_TAIL}").replace(
        r#""batch":{"maximumItems":3,"maximumBytes":8192}"#,
        r#""batch":{"maximumItems":1,"maximumBytes":1024}"#,
    );
    let project = parse_project_json(fixture.as_bytes()).expect("the lowered fixture parses");
    let lowered = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the lowered fixture compiles"),
    );
    let successor = harness.restart_with_registry(lowered).await;

    let replay = successor
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::OK);
    let replay_body = body_json(replay).await;
    assert_eq!(replay_body["receipt"]["replayed"], true);
    assert_eq!(durable_widget_count(&harness).await, 3);
}

/// The receipt links are indexed by the erased-record predicates the receipt
/// scrub probes, record id then record revision. Erasure runs inside the
/// record-history maintenance transaction while the registry's exclusive
/// maintenance lock is held, so the scrub must start from the matching links
/// and drive to the chunks they name, never probe every live chunk row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_links_are_indexed_by_the_erased_record_predicates() {
    let harness = IngestionHarness::create().await;
    let rows = harness
        .database
        .admin
        .query(
            "SELECT i.relname AS index_name,
                    array_agg(a.attname ORDER BY k.ord) AS columns
               FROM pg_index AS ix
               JOIN pg_class AS i ON i.oid = ix.indexrelid
               JOIN pg_class AS t ON t.oid = ix.indrelid
               JOIN pg_namespace AS n ON n.oid = t.relnamespace
               JOIN unnest(ix.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
               JOIN pg_attribute AS a
                 ON a.attrelid = t.oid AND a.attnum = k.attnum
              WHERE n.nspname = 'registry_internal'
                AND t.relname = 'registry_ingestion_run_chunk_records'
              GROUP BY i.relname",
            &[],
        )
        .await
        .expect("the link table's indexes are readable");
    let mut by_erased_record = Vec::new();
    for row in rows {
        let columns: Vec<String> = row.get("columns");
        if columns.len() >= 2 && columns[0] == "record_id" && columns[1] == "record_revision" {
            by_erased_record.push(row.get::<_, String>("index_name"));
        }
    }
    assert_eq!(
        by_erased_record.len(),
        1,
        "the install schema indexes the receipt links by the erased-record predicates, found {by_erased_record:?}"
    );
}

/// The runtime role inserts and reads receipt links but never rewrites them:
/// repointing a link could make a retained receipt outlive the history it
/// discloses or scrub an unrelated receipt, so the link table carries no
/// UPDATE authority at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runtime_role_cannot_rewrite_receipt_links() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("link-authority", 3), 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    let pool = harness
        .database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds");
    let client = pool
        .get_for_test()
        .await
        .expect("runtime connection is available");
    let refused = client
        .execute(
            "UPDATE registry_internal.registry_ingestion_run_chunk_records
                SET record_id = record_id",
            &[],
        )
        .await;
    assert!(
        refused.is_err(),
        "the runtime role holds no UPDATE authority on receipt links"
    );
}

/// The replay comparison binds the submitted items, not the caller-stated
/// digests: a body whose items do not hash to the announced digest is a
/// mismatch even at an already committed index, never a receipt loan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_digest_cannot_borrow_a_committed_receipt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items("forged-digest", 3);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    assert_eq!(durable_widget_count(&harness).await, 3);

    // The digest and prefix digest are copied from the committed chunk; the
    // items are not the items they announce.
    let mut forged = chunk_body(&chunks, 0);
    forged["items"] = json!([{"operation":"create", "data": {
        "jurisdiction": "zone-a",
        "label": "forged-digest-borrowed",
        "quantity": 9
    }}]);
    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            forged,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.chunk-mismatch");
    assert_eq!(durable_widget_count(&harness).await, 3);

    // The exact body still replays the retained receipt.
    let replayed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(replayed.status(), StatusCode::OK);
    assert_eq!(body_json(replayed).await["receipt"]["replayed"], true);
}

/// A terminal run stays terminal when the active package later changes: the
/// blocking transition belongs to open runs, and a stale next-chunk
/// submission answers run_not_open, never a blocked answer or a blocked
/// audit record for a run whose stored status never moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_run_whose_package_changed_answers_run_not_open() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&announce_items("terminal-binding", 5), 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let cancelled = harness
        .post_empty(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/cancel"),
            &claims,
        )
        .await;
    assert_eq!(cancelled.status(), StatusCode::OK);

    let changed = harness.restart_with_revision("package-ingestion-2").await;
    let stale = changed
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 1),
        )
        .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(stale).await["code"], "ingestion.run-not-open");
    let inspected = changed
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}"),
            &claims,
        )
        .await;
    assert_eq!(inspected.status(), StatusCode::OK);
    let run = body_json(inspected).await["run"].clone();
    assert_eq!(run["status"], "cancelled");
    assert_eq!(run["nextChunkIndex"], 1);
    assert_eq!(
        run["lastAttempt"]["outcome"], "refused",
        "cancellation's own attempt is the last one recorded"
    );
}

/// A field that violates its declared storage pattern is a deterministic
/// refusal, not an outage: the chunk answer matches the ordinary batch
/// contract's conflict shape instead of an unavailable problem.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pattern_violation_is_a_refused_chunk_not_an_outage() {
    let fixture = format!("{FIXTURE_HEAD}{FIXTURE_TAIL}").replacen(
        r#"{"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public"}"#,
        r#"{"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public","pattern":"^[a-z0-9-]+$"}"#,
        1,
    );
    let project = parse_project_json(fixture.as_bytes()).expect("the pattern fixture parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the pattern fixture compiles to trusted inventories"),
    );
    let harness = IngestionHarness::from_registry(registry).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    // The label violates the declared lowercase pattern at insert time.
    let items = vec![json!({"operation":"create", "data": {
        "jurisdiction": "zone-a",
        "label": "Pattern-Violation",
        "quantity": 1
    }})];
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;

    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(body_json(refused).await["code"], "precondition.failed");
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(run["status"], "open");
    assert_eq!(run["nextChunkIndex"], 0);
    assert_eq!(run["lastAttempt"]["outcome"], "refused");
    assert_eq!(durable_widget_count(&harness).await, 0);
}

/// A widget registry whose optional `note` is required from quantity 100 on.
/// `operator-minimal` writes the quantity without reading it, which a rule
/// that depends on the quantity does not allow, so the fixture drops it.
fn note_rule_registry() -> Arc<registry_breg::CompiledRegistry> {
    let mut source: Value = serde_json::from_str(&format!("{FIXTURE_HEAD}{FIXTURE_TAIL}"))
        .expect("the ingestion fixture is JSON");
    source["recordTypes"]["widget"]["fields"]
        .as_array_mut()
        .expect("widget fields are listed")
        .push(json!({
            "id":"note","type":"string","maximumLength":64,"classification":"public",
            "requiredWhen":{"field":"quantity","atLeast":100}
        }));
    let profiles = source["accessProfiles"]
        .as_object_mut()
        .expect("access profiles are named");
    profiles.remove("operator-minimal");
    let grant = &mut profiles["operator"]["permissions"]["records"][0];
    for list in ["readableFields", "writableFields"] {
        grant[list]
            .as_array_mut()
            .expect("the grant lists its fields")
            .push(json!("note"));
    }
    let project =
        parse_project_json(&serde_json::to_vec(&source).expect("the rule fixture serializes"))
            .expect("the rule fixture parses");
    Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the rule fixture compiles to trusted inventories"),
    )
}

/// One item that satisfies the `note` rule, then one that breaks it.
fn note_rule_items() -> Vec<Value> {
    [("rule-satisfied", 1), ("rule-broken-canary", 100)]
        .into_iter()
        .map(|(label, quantity)| {
            json!({"operation":"create","data":{
                "jurisdiction":"zone-a","label":label,"quantity":quantity
            }})
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_item_that_breaks_a_conditional_rule_refuses_the_whole_batch() {
    let harness = IngestionHarness::from_registry(note_rule_registry()).await;
    let response = send(
        &harness.app,
        Method::POST,
        "/v1/records/widgets:batch",
        Some(operator_claims(PRINCIPAL, "zone-a")),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "note-rule-batch"),
        ],
        serde_json::to_vec(&json!({"items": note_rule_items()})).expect("batch body"),
    )
    .await;
    let status = response.status();
    let problem = body_json(response).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["code"], "field.rule-failed", "{problem}");
    assert_eq!(problem["rule"], "required-when", "{problem}");
    assert_eq!(problem["fieldPath"], "/note", "{problem}");
    assert_eq!(
        problem["constraint"],
        json!({"recordType":"widget","constraintId":"note.required-when","field":"note"}),
        "{problem}"
    );
    assert!(
        !problem.to_string().contains("rule-broken-canary"),
        "{problem}"
    );
    assert_no_reference_batch_commit(&harness).await;
}

/// A run answers a broken rule with its generic refusal, which names neither
/// the rule nor the item, and the run stays open at the same chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chunk_item_that_breaks_a_conditional_rule_refuses_the_whole_chunk() {
    let harness = IngestionHarness::from_registry(note_rule_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&note_rule_items(), 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let response = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    let status = response.status();
    let problem = body_json(response).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    assert_eq!(problem["code"], "precondition.failed", "{problem}");
    for concealed in ["note", "required-when", "rule-broken-canary"] {
        assert!(!problem.to_string().contains(concealed), "{problem}");
    }
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(run["status"], "open", "{run}");
    assert_eq!(run["nextChunkIndex"], 0, "{run}");
    assert_eq!(run["committedItems"], 0, "{run}");
    assert_eq!(run["lastAttempt"]["outcome"], "refused", "{run}");
    assert_no_reference_batch_commit(&harness).await;
}

/// Ingestion consumes the batch mutation outcome behind its run protocol. An
/// item outside the run's bound row context therefore retains the run's
/// established generic 412 refusal instead of exposing the direct-route 403.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outside_boundary_ingestion_item_remains_a_value_free_precondition_refusal() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = vec![json!({"operation":"create", "data": {
        "jurisdiction": "zone-b",
        "label": "ingestion-boundary-canary",
        "quantity": 1
    }})];
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;

    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);
    let refused = body_json(refused).await;
    assert_eq!(refused["code"], "precondition.failed");
    assert_eq!(refused["detail"], "The mutation precondition failed.");
    assert_eq!(
        refused
            .as_object()
            .expect("problem is an object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        ["type", "title", "status", "detail", "code", "traceId"]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    for concealed in ["zone-b", "ingestion-boundary-canary"] {
        assert!(!refused.to_string().contains(concealed), "{refused}");
    }
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(run["status"], "open");
    assert_eq!(run["nextChunkIndex"], 0);
    assert_eq!(run["committedItems"], 0);
    assert_eq!(run["lastAttempt"]["outcome"], "refused");
    assert_eq!(durable_widget_count(&harness).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unavailable_ingestion_reference_is_a_value_free_precondition_refusal() {
    let mut source = widget_project_with_ledger_reference();
    source["accessProfiles"]["operator"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType":"ledger","operations":["reference"],
            "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
        }));
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let harness = IngestionHarness::from_registry(Arc::new(registry)).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let outside = harness.seed_ledger("zone-b", "ledger-canary").await;
    let inside = harness.seed_ledger("zone-a", "in-reach").await;

    let chunk_plan = |target: &str| {
        let items = [json!({"operation":"create","data":{
            "jurisdiction":"zone-a","label":"reference-canary","quantity":1,"ledger":target
        }})];
        plan_chunks(&items, 3)
    };
    for target in [Uuid::new_v4().to_string(), outside] {
        let chunks = chunk_plan(&target);
        let run_id = harness.create_run(&claims, &chunks).await;
        let refused = harness
            .post_json(
                &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
                &claims,
                chunk_body(&chunks, 0),
            )
            .await;
        assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);
        let problem = body_json(refused).await;
        assert_eq!(
            problem
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["type", "title", "status", "detail", "code", "traceId"])
        );
        assert_eq!(problem["code"], "precondition.failed");
        assert_eq!(problem["detail"], "The mutation precondition failed.");
        for concealed in [target.as_str(), "reference-canary", "ledger-canary"] {
            assert!(!problem.to_string().contains(concealed), "{problem}");
        }
        let run = harness.read_run(&claims, &run_id).await;
        assert_eq!(run["status"], "open");
        assert_eq!(run["nextChunkIndex"], 0);
        assert_eq!(run["committedItems"], 0);
        assert_eq!(run["lastAttempt"]["outcome"], "refused");
        assert_eq!(durable_widget_count(&harness).await, 0);
    }
    let chunks = chunk_plan(&inside);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    let committed = body_json(committed).await;
    assert_eq!(committed["run"]["committedItems"], 1);
    assert_eq!(durable_widget_count(&harness).await, 1);
    harness.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_batch_requires_the_reference_targets_reason_atomically() {
    let (harness, items) = reason_required_reference_batch().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let mut headers = vec![
        ("content-type", "application/json"),
        ("idempotency-key", "direct-reason-batch"),
    ];
    let body = serde_json::to_vec(&json!({"items":items})).unwrap();
    let response = send(
        &harness.app,
        Method::POST,
        "/v1/records/widgets:batch",
        Some(claims.clone()),
        &headers,
        body.clone(),
    )
    .await;
    let status = response.status();
    let problem = body_json(response).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "mutation.conflict");
    assert_no_reference_batch_commit(&harness).await;

    let reason = URL_SAFE_NO_PAD.encode("Link the authorized ledger");
    headers.push(("registry-access-reason", &reason));
    let response = send(
        &harness.app,
        Method::POST,
        "/v1/records/widgets:batch",
        Some(claims),
        &headers,
        body,
    )
    .await;
    let status = response.status();
    let committed = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert_eq!(committed["results"].as_array().unwrap().len(), 2);
    assert_eq!(durable_widget_count(&harness).await, 2);
    harness.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingestion_batch_requires_the_reference_targets_reason_atomically() {
    let (harness, items) = reason_required_reference_batch().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let path = format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks");
    let chunk = chunk_body(&chunks, 0);
    let response = harness.post_json(&path, &claims, chunk.clone()).await;
    let status = response.status();
    let problem = body_json(response).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    assert_eq!(problem["code"], "precondition.failed");
    assert_eq!(problem["detail"], "The mutation precondition failed.");
    let run = harness.read_run(&claims, &run_id).await;
    assert_eq!(run["status"], "open");
    assert_eq!(run["nextChunkIndex"], 0);
    assert_eq!(run["committedItems"], 0);
    assert_eq!(run["lastAttempt"]["outcome"], "refused");
    assert_no_reference_batch_commit(&harness).await;

    let reason = URL_SAFE_NO_PAD.encode("Link the authorized ledger");
    let response = send(
        &harness.app,
        Method::POST,
        &path,
        Some(claims),
        &[
            ("content-type", "application/json"),
            ("registry-access-reason", &reason),
        ],
        serde_json::to_vec(&chunk).unwrap(),
    )
    .await;
    let status = response.status();
    let committed = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert_eq!(committed["run"]["status"], "complete");
    assert_eq!(committed["run"]["nextChunkIndex"], 1);
    assert_eq!(committed["run"]["committedItems"], 2);
    assert_eq!(committed["receipt"]["replayed"], false);
    assert_eq!(durable_widget_count(&harness).await, 2);
    harness.database.cleanup().await;
}

/// Exercise a source Batch profile whose own reason requirement gates every
/// ingestion operation, independently of any reference-target grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_batch_requires_a_reason_on_each_ingestion_exchange() {
    async fn exchange(
        app: &axum::Router,
        claims: &VerifiedRequestClaims,
        method: Method,
        uri: &str,
        body: Option<Value>,
        status: StatusCode,
    ) -> Value {
        let mut headers = Vec::new();
        let body = body.map_or_else(Vec::new, |value| {
            headers.push(("content-type", "application/json"));
            serde_json::to_vec(&value).unwrap()
        });
        let refused = send(
            app,
            method.clone(),
            uri,
            Some(claims.clone()),
            &headers,
            body.clone(),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{method} {uri}");
        assert_eq!(
            body_json(refused).await["code"],
            "request.access-reason-required"
        );

        let reason = URL_SAFE_NO_PAD.encode("Verify the announced input 🧭");
        headers.push(("registry-access-reason", reason.as_str()));
        let allowed = send(
            app,
            method.clone(),
            uri,
            Some(claims.clone()),
            &headers,
            body,
        )
        .await;
        assert_eq!(allowed.status(), status, "{method} {uri}");
        body_json(allowed).await
    }

    let mut source: Value = serde_json::from_str(&format!("{FIXTURE_HEAD}{FIXTURE_TAIL}")).unwrap();
    source["accessProfiles"]["operator"]["requireAccessReason"] = json!(true);
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let harness = IngestionHarness::from_registry(Arc::new(registry)).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let runs = "/v1/records/widgets/ingestion-runs";
    let chunks = plan_chunks(&announce_items("source-reason", 5), 3);
    let created = exchange(
        &harness.app,
        &claims,
        Method::POST,
        runs,
        Some(run_body(
            "create",
            &harness.identity.schema_fingerprint,
            &chunks,
        )),
        StatusCode::CREATED,
    )
    .await;
    let run_id = created["run"]["runId"].as_str().unwrap();
    let listed = exchange(
        &harness.app,
        &claims,
        Method::GET,
        runs,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(listed["runs"][0]["runId"], run_id);
    let run = format!("{runs}/{run_id}");
    let read = exchange(
        &harness.app,
        &claims,
        Method::GET,
        &run,
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(read["run"]["nextChunkIndex"], 0);
    let chunk = format!("{run}/chunks");
    let submitted = exchange(
        &harness.app,
        &claims,
        Method::POST,
        &chunk,
        Some(chunk_body(&chunks, 0)),
        StatusCode::OK,
    )
    .await;
    assert_eq!(submitted["run"]["nextChunkIndex"], 1);

    // Read the bare receipt through the SDK while the run has a committed prefix.
    let http = ClientHttp::start(harness.app.clone(), claims.clone()).await;
    let reason = BRegAccessReason::new("Verify the announced input 🧭").unwrap();
    let typed_receipt = http
        .client
        .ingestion_chunk_receipt_with_access_reason(
            "widgets",
            Uuid::parse_str(run_id).unwrap(),
            0,
            "operator",
            Some(&reason),
        )
        .await
        .expect("the SDK accepts the committed receipt from the public endpoint")
        .value;
    assert_eq!(typed_receipt.chunk_index(), 0);
    assert_eq!(typed_receipt.digest(), chunks.digests[0]);
    assert!(typed_receipt.replayed());
    drop(http);
    let receipt = exchange(
        &harness.app,
        &claims,
        Method::GET,
        &format!("{chunk}/0/receipt"),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(receipt["chunkIndex"], 0);
    assert_eq!(receipt["digest"], submitted["receipt"]["digest"]);
    assert_eq!(receipt["batch"], submitted["receipt"]["batch"]);
    assert_eq!(receipt["replayed"], true);
    let cancelled = exchange(
        &harness.app,
        &claims,
        Method::POST,
        &format!("{run}/cancel"),
        None,
        StatusCode::OK,
    )
    .await;
    assert_eq!(cancelled["run"]["status"], "cancelled");
    assert_eq!(durable_widget_count(&harness).await, 3);

    let document = body_json(
        harness
            .get_json("/openapi.json?accessProfile=operator", &claims)
            .await,
    )
    .await;
    let paths = document["paths"].as_object().unwrap();
    let mut ingestion_operations = 0;
    for operation in paths
        .values()
        .flat_map(|methods| methods.as_object().unwrap().values())
    {
        if operation["x-registry-operation"]
            .as_str()
            .is_some_and(|marker| marker.starts_with("ingestion"))
        {
            let parameters = operation["parameters"].as_array().unwrap();
            let reason = parameters
                .iter()
                .find(|parameter| parameter["name"] == "Registry-Access-Reason")
                .unwrap();
            assert_eq!(reason["required"], true);
            ingestion_operations += 1;
        }
    }
    assert_eq!(ingestion_operations, 6);
    let parameters = paths["/v1/records/widgets:batch"]["post"]["parameters"]
        .as_array()
        .unwrap();
    let reason = parameters
        .iter()
        .find(|parameter| parameter["name"] == "Registry-Access-Reason")
        .unwrap();
    assert_eq!(reason["in"], "header");
    assert_eq!(reason["required"], false);
    assert_eq!(
        reason["schema"],
        json!({
            "type":"string", "minLength":1, "maxLength":684, "pattern":"^[A-Za-z0-9_-]+$"
        })
    );
    harness.database.cleanup().await;
}

/// Exercise both SDK transport paths against the same source-authorized Batch
/// and reason-required reference target through the PostGIS-backed HTTP router.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sdk_batch_and_ingestion_carry_the_references_required_reason() {
    let (harness, items) = reason_required_reference_batch().await;
    let http = ClientHttp::start(harness.app.clone(), operator_claims(PRINCIPAL, "zone-a")).await;
    let client = &http.client;
    let metadata = client
        .registry_contract(Some("operator"))
        .await
        .unwrap()
        .value;
    let binding = metadata.select_batch("widget", "operator").unwrap();
    let mut batch = BRegBatchBuilder::new(&binding);
    for item in &items {
        let mut data = item["data"].as_object().unwrap().clone();
        data.insert(
            "label".to_owned(),
            json!(format!("direct-{}", data["label"].as_str().unwrap())),
        );
        batch = batch
            .create(&BRegCreateRequest::new(data).unwrap())
            .unwrap();
    }
    let batch = batch.build().unwrap();
    let key = BRegIdempotencyKey::parse("sdk-direct-reason-batch").unwrap();

    let chunks = plan_chunks(&items, 3);
    let request = BRegIngestionRunRequest::builder()
        .operation(BRegBatchOperation::Create)
        .profile("operator")
        .unwrap()
        .package_revision(registry_breg::postgres::test_package_digest(
            PACKAGE_REVISION,
        ))
        .unwrap()
        .schema_fingerprint(&harness.identity.schema_fingerprint)
        .unwrap()
        .input_digest(&chunks.input_digest)
        .unwrap()
        .input_length(chunks.input_length as u64)
        .item_count(chunks.item_count as u64)
        .unwrap()
        .chunk_count(chunks.chunk_count as u64)
        .unwrap()
        .chunk_algorithm_version(BREG_INGESTION_CHUNK_ALGORITHM_VERSION)
        .unwrap()
        .build()
        .unwrap();
    let run = client
        .create_ingestion_run("widgets", &request)
        .await
        .unwrap()
        .value;
    let run_id = run.run_id();
    let chunk = BRegIngestionChunk::new(0, items, chunks.prefix_digests[0].as_str()).unwrap();

    assert!(matches!(
        client.batch_records(&binding, &batch, &key).await,
        Err(BaseRegistryClientError::Problem { status: 409, .. })
    ));
    assert!(matches!(
        client
            .submit_ingestion_chunk("widgets", run_id, &chunk, "operator")
            .await,
        Err(BaseRegistryClientError::Problem { status: 412, .. })
    ));
    assert_no_reference_batch_commit(&harness).await;

    let reason = BRegAccessReason::new("Link the authorized ledger").unwrap();
    let direct = client
        .batch_records_with_access_reason(&binding, &batch, &key, Some(&reason))
        .await
        .unwrap()
        .value;
    assert_eq!(direct.results().len(), 2);
    let submitted = client
        .submit_ingestion_chunk_with_access_reason(
            "widgets",
            run_id,
            &chunk,
            "operator",
            Some(&reason),
        )
        .await
        .unwrap()
        .value;
    assert!(submitted.run().complete());
    assert_eq!(submitted.receipt().batch().results().len(), 2);
    assert_eq!(durable_widget_count(&harness).await, 4);

    drop(http);
    harness.database.cleanup().await;
}

async fn reason_required_reference_batch() -> (IngestionHarness, Vec<Value>) {
    let project =
        parse_project_json(&serde_json::to_vec(&widget_project_with_ledger_reference()).unwrap())
            .expect("reference fixture parses");
    // The target's module grant owns the reason requirement. The widget's
    // Batch grant has no reason precondition of its own.
    let ledger = parse_module_json(
        &serde_json::to_vec(&json!({
            "apiVersion":"id.registrystack.org/formats/breg/module/v1",
            "kind":"BRegModule","id":"ledger-authority","version":"1",
            "extendRecordTypes":{"ledger":{"accessProfiles":{"operator":{
                "principalClaim":"registry_principal","requiredScopes":["records:write"],
                "requiredPurposes":["case-management","case-review"],
                "operations":["reference"],"requireAccessReason":true,
                "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }}}}
        }))
        .unwrap(),
    )
    .expect("ledger module parses");
    let registry = compile_project(&project, &[ledger], CompileProfile::Authoring)
        .expect("reason-required reference fixture compiles");
    let harness = IngestionHarness::from_registry(Arc::new(registry)).await;
    let target = harness.seed_ledger("zone-a", "in-reach").await;
    let mut items = announce_items("reason-batch", 2);
    // A reference-free first item must roll back if the second is refused.
    items[1]["data"]["ledger"] = json!(target);
    (harness, items)
}

async fn assert_no_reference_batch_commit(harness: &IngestionHarness) {
    assert_eq!(durable_widget_count(harness).await, 0);
    let durable = harness
        .database
        .admin
        .query_one(
            "SELECT
                (SELECT count(*) FROM registry_internal.registry_revisions WHERE entity_id = 'widget'),
                (SELECT count(*) FROM registry_internal.registry_idempotency),
                (SELECT count(*) FROM registry_internal.registry_ingestion_run_chunks)",
            &[],
        )
        .await
        .expect("durable mutation state is inspectable");
    assert_eq!(durable.get::<_, i64>(0), 0, "no widget revision");
    assert_eq!(durable.get::<_, i64>(1), 0, "no idempotency receipt");
    assert_eq!(durable.get::<_, i64>(2), 0, "no chunk receipt");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_runs_filters_by_status_and_input_digest() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let open_plan = plan_chunks(&announce_items("filter-open", 2), 3);
    let open_id = harness.create_run(&claims, &open_plan).await;
    let complete_plan = plan_chunks(&announce_items("filter-complete", 2), 3);
    let complete_id = harness.create_run(&claims, &complete_plan).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{complete_id}/chunks"),
            &claims,
            chunk_body(&complete_plan, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);
    assert_eq!(body_json(committed).await["run"]["complete"], true);

    let by_digest = harness
        .get_json(
            &format!(
                "/v1/records/widgets/ingestion-runs?inputDigest={}",
                complete_plan.input_digest
            ),
            &claims,
        )
        .await;
    assert_eq!(by_digest.status(), StatusCode::OK);
    let runs = body_json(by_digest).await["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["runId"], complete_id.as_str());

    let by_status = harness
        .get_json("/v1/records/widgets/ingestion-runs?status=open", &claims)
        .await;
    assert_eq!(by_status.status(), StatusCode::OK);
    let runs = body_json(by_status).await["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["runId"], open_id.as_str());

    let by_both = harness
        .get_json(
            &format!(
                "/v1/records/widgets/ingestion-runs?status=complete&inputDigest={}",
                complete_plan.input_digest
            ),
            &claims,
        )
        .await;
    assert_eq!(by_both.status(), StatusCode::OK);
    let runs = body_json(by_both).await["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["runId"], complete_id.as_str());

    // Values outside the closed filter vocabularies are invalid queries.
    for (invalid, field_path) in [
        ("status=pending", "status"),
        ("inputDigest=not-a-digest", "inputDigest"),
    ] {
        let refused = harness
            .get_json(
                &format!("/v1/records/widgets/ingestion-runs?{invalid}"),
                &claims,
            )
            .await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{invalid}");
        let problem = body_json(refused).await;
        assert_eq!(problem["code"], "query.invalid", "{invalid}: {problem}");
        assert_eq!(problem["fieldPath"], field_path, "{invalid}: {problem}");
    }
}

/// The status filter answers on the status a run document renders, not the
/// stored one: after a successor package retires a run's binding, the run is
/// blocked for writes, so listing by status=blocked must find it, listing by
/// status=open must skip it, and only a run that still matches the durable
/// binding answers under status=open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_runs_filters_by_the_effective_status_after_a_package_change() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let stranded_plan = plan_chunks(&announce_items("effective-blocked", 4), 2);
    let stranded_id = harness.create_run(&claims, &stranded_plan).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{stranded_id}/chunks"),
            &claims,
            chunk_body(&stranded_plan, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // The successor revision activates in the database and retires the
    // stored run's binding, which stays open in the table.
    let successor = harness.restart_with_revision("package-ingestion-2").await;

    // A run created under the successor binding stays open, so the filter is
    // proven to separate the two stored-open runs by their bindings. The
    // successor keeps the schema fingerprint and moves only the revision.
    let open_plan = plan_chunks(&announce_items("effective-open", 2), 3);
    let mut open_body = run_body_under(
        "create",
        &harness.identity.schema_fingerprint,
        &open_plan,
        "operator",
    );
    open_body["packageRevision"] = json!(registry_breg::postgres::test_package_digest(
        "package-ingestion-2"
    ));
    let created = successor
        .post_json("/v1/records/widgets/ingestion-runs", &claims, open_body)
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let open_id = body_json(created).await["run"]["runId"]
        .as_str()
        .expect("run id")
        .to_owned();

    let blocked = successor
        .get_json("/v1/records/widgets/ingestion-runs?status=blocked", &claims)
        .await;
    assert_eq!(blocked.status(), StatusCode::OK);
    let runs = body_json(blocked).await["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(runs.len(), 1, "only the stranded run renders blocked");
    assert_eq!(runs[0]["runId"], stranded_id.as_str());
    assert_eq!(runs[0]["status"], "blocked");

    let open = successor
        .get_json("/v1/records/widgets/ingestion-runs?status=open", &claims)
        .await;
    assert_eq!(open.status(), StatusCode::OK);
    let open_page = body_json(open).await;
    let runs = open_page["runs"].as_array().expect("runs");
    assert_eq!(runs.len(), 1, "a run the successor retired is not open");
    assert_eq!(runs[0]["runId"], open_id.as_str());

    let unfiltered = successor
        .get_json("/v1/records/widgets/ingestion-runs", &claims)
        .await;
    assert_eq!(unfiltered.status(), StatusCode::OK);
    let runs = body_json(unfiltered).await["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(runs.len(), 2);
    for run in &runs {
        let expected = if run["runId"] == stranded_id.as_str() {
            "blocked"
        } else {
            "open"
        };
        assert_eq!(run["status"], expected, "the unfiltered page renders both");
    }
}

/// The listing answers on the access context the caller presents, not the
/// principal alone: the same principal under changed row-boundary claims sees
/// none of the runs another context created, and a cursor naming another
/// context's run is refused rather than paging past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_runs_filters_by_the_callers_bound_access_context() {
    let harness = IngestionHarness::create().await;
    let zone_a = operator_claims(PRINCIPAL, "zone-a");
    let zone_b = operator_claims(PRINCIPAL, "zone-b");
    let plan = plan_chunks(&announce_items("context-listing", 2), 3);
    let run_id = harness.create_run(&zone_a, &plan).await;

    let same_context = harness
        .get_json("/v1/records/widgets/ingestion-runs", &zone_a)
        .await;
    assert_eq!(same_context.status(), StatusCode::OK);
    let runs = body_json(same_context).await["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert_eq!(runs.len(), 1, "the creating context lists its run");
    assert_eq!(runs[0]["runId"], run_id.as_str());

    let other_context = harness
        .get_json("/v1/records/widgets/ingestion-runs", &zone_b)
        .await;
    assert_eq!(other_context.status(), StatusCode::OK);
    let runs = body_json(other_context).await["runs"]
        .as_array()
        .expect("runs")
        .clone();
    assert!(
        runs.is_empty(),
        "a changed row-boundary context lists none of another context's runs"
    );

    let cross_context_cursor = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs?cursor={run_id}"),
            &zone_b,
        )
        .await;
    assert_eq!(
        cross_context_cursor.status(),
        StatusCode::BAD_REQUEST,
        "a cursor naming another context's run is refused"
    );
}

/// A run listing pages with `limit` and `cursor` and answers `nextCursor`; the
/// former `after` parameter is refused with a problem naming `cursor`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_runs_pages_by_cursor_and_refuses_after_naming_cursor() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let first = harness
        .create_run(&claims, &plan_chunks(&announce_items("cursor-a", 1), 3))
        .await;
    let second = harness
        .create_run(&claims, &plan_chunks(&announce_items("cursor-b", 1), 3))
        .await;

    let page = harness
        .get_json("/v1/records/widgets/ingestion-runs?limit=1", &claims)
        .await;
    assert_eq!(page.status(), StatusCode::OK);
    let page = body_json(page).await;
    assert_eq!(page["hasMore"], true, "{page}");
    assert!(page.get("nextAfter").is_none(), "{page}");
    let cursor = page["nextCursor"].as_str().expect("nextCursor").to_owned();
    let next = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs?limit=1&cursor={cursor}"),
            &claims,
        )
        .await;
    assert_eq!(next.status(), StatusCode::OK);
    let next = body_json(next).await;
    let mut listed = [
        page["runs"][0]["runId"].as_str().unwrap().to_owned(),
        next["runs"][0]["runId"].as_str().unwrap().to_owned(),
    ];
    listed.sort();
    let mut created = [first, second];
    created.sort();
    assert_eq!(listed, created);
    assert_eq!(next["hasMore"], false, "{next}");
    assert_eq!(next["nextCursor"], Value::Null, "{next}");

    let renamed = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs?after={cursor}"),
            &claims,
        )
        .await;
    assert_eq!(renamed.status(), StatusCode::BAD_REQUEST);
    let problem = body_json(renamed).await;
    assert_eq!(problem["code"], "query.invalid", "{problem}");
    assert_eq!(problem["fieldPath"], "query", "{problem}");
    assert!(
        problem["detail"].as_str().unwrap().contains("`cursor`"),
        "{problem}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingestion_list_query_refusals_follow_authority() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");

    for (query, field_path) in [
        ("limit=0", "limit"),
        ("cursor=not-a-uuid", "cursor"),
        ("status=unknown", "status"),
        ("malformed", "query"),
        ("after=00000000-0000-4000-8000-000000000001", "query"),
        ("limit=1&%61fter=%FF", "query"),
    ] {
        let response = harness
            .get_json(
                &format!("/v1/records/widgets/ingestion-runs?accessProfile=operator&{query}"),
                &claims,
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid", "{query}: {problem}");
        assert_eq!(problem["fieldPath"], field_path, "{query}: {problem}");
        if query.contains("after=") || query.contains("%61fter=") {
            let detail = problem["detail"].as_str().unwrap_or("");
            assert!(
                detail.contains("`cursor`") && detail.contains("`after`"),
                "{query}: {problem}"
            );
        }
    }

    let mut unknown_problems = Vec::new();
    for name in ["unknownCanary", "otherSecretName"] {
        let response = harness
            .get_json(
                &format!("/v1/records/widgets/ingestion-runs?accessProfile=operator&{name}=1"),
                &claims,
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let mut problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid", "{problem}");
        assert_eq!(problem["fieldPath"], "query", "{problem}");
        assert!(!problem.to_string().contains(name), "{problem}");
        problem.as_object_mut().unwrap().remove("traceId");
        unknown_problems.push(problem);
    }
    assert_eq!(unknown_problems[0], unknown_problems[1]);

    let mut concealed_problem: Option<Value> = None;
    for query in [
        "accessProfile=missing&limit=0",
        "accessProfile=missing&after=00000000-0000-4000-8000-000000000001",
        "accessProfile=Operator&limit=0",
        "accessProfile=operator&accessProfile=operator&limit=0",
    ] {
        let before = harness.database.audit_records().len();
        let response = harness
            .get_json(
                &format!("/v1/records/widgets/ingestion-runs?{query}"),
                &claims,
            )
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{query}");
        let mut problem = body_json(response).await;
        assert_eq!(
            problem["code"], "profile.not-authorized",
            "{query}: {problem}"
        );
        assert!(problem.get("fieldPath").is_none(), "{query}: {problem}");
        assert!(
            !problem["detail"]
                .as_str()
                .unwrap_or("")
                .contains("`cursor`"),
            "{query}: {problem}"
        );
        problem.as_object_mut().unwrap().remove("traceId");
        if let Some(expected) = &concealed_problem {
            assert_eq!(&problem, expected, "{query}");
        } else {
            concealed_problem = Some(problem);
        }
        let records = harness.database.audit_records();
        let refusals = records[before..]
            .iter()
            .filter(|record| record["phase"] == "refusal")
            .collect::<Vec<_>>();
        assert_eq!(refusals.len(), 1, "{query}: {:?}", &records[before..]);
        assert_eq!(refusals[0]["operationId"], "records.widget.batch");
        if query.starts_with("accessProfile=missing") {
            assert!(
                refusals[0].get("selectedAccessProfile").is_none(),
                "{query}: {:?}",
                refusals[0]
            );
        }
    }

    let unauthorized = reader_claims();
    for query in [
        "accessProfile=operator&limit=0",
        "accessProfile=operator&after=00000000-0000-4000-8000-000000000001",
        "after=00000000-0000-4000-8000-000000000001",
        "unknownCanary=1",
    ] {
        let before = harness.database.audit_records().len();
        let response = harness
            .get_json(
                &format!("/v1/records/widgets/ingestion-runs?{query}"),
                &unauthorized,
            )
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{query}");
        let mut problem = body_json(response).await;
        assert_eq!(
            problem["code"], "profile.not-authorized",
            "{query}: {problem}"
        );
        assert!(problem.get("fieldPath").is_none(), "{query}: {problem}");
        assert!(!problem.to_string().contains("unknownCanary"), "{problem}");
        assert!(
            !problem["detail"]
                .as_str()
                .unwrap_or("")
                .contains("`cursor`"),
            "{query}: {problem}"
        );
        problem.as_object_mut().unwrap().remove("traceId");
        assert_eq!(
            Some(&problem),
            concealed_problem.as_ref(),
            "unauthorized list refusals match bad-profile concealment: {query}"
        );
        let records = harness.database.audit_records();
        let refusals = records[before..]
            .iter()
            .filter(|record| record["phase"] == "refusal")
            .collect::<Vec<_>>();
        assert_eq!(refusals.len(), 1, "{query}: {:?}", &records[before..]);
        assert_eq!(refusals[0]["operationId"], "records.widget.batch");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn erasing_through_revision_one_keeps_the_revision_two_receipt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");

    // Revision 1 arrives through a create run; revision 2 of the same record
    // through a patch run, so each run's receipt describes one revision.
    let create_plan = plan_chunks(&announce_items("ranged", 1), 3);
    let create_run = harness.create_run(&claims, &create_plan).await;
    let created = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{create_run}/chunks"),
            &claims,
            chunk_body(&create_plan, 0),
        )
        .await;
    assert_eq!(created.status(), StatusCode::OK);
    let results = body_json(created).await["receipt"]["batch"]["results"].clone();
    let record_id = results[0]["record"]["recordId"]
        .as_str()
        .expect("record id")
        .to_owned();
    let etag = results[0]["etag"].as_str().expect("record etag").to_owned();
    assert_eq!(results[0]["record"]["revisionId"], "1");

    let patch_item = json!({
        "operation": "patch",
        "recordId": record_id,
        "ifMatch": etag,
        "patch": [{"op": "replace", "path": "/data/quantity", "value": 7}]
    });
    let patch_plan = plan_chunks(std::slice::from_ref(&patch_item), 3);
    let patch_run = harness.create_run_for(&claims, "patch", &patch_plan).await;
    let patched = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{patch_run}/chunks"),
            &claims,
            chunk_body(&patch_plan, 0),
        )
        .await;
    assert_eq!(patched.status(), StatusCode::OK);
    assert_eq!(
        body_json(patched).await["receipt"]["batch"]["results"][0]["record"]["revisionId"],
        "2"
    );

    harness.erase_widget_history(&record_id).await;

    // The receipt describing revision 1 answers erased; the receipt
    // describing the surviving revision 2 still recovers.
    let erased = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{create_run}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(erased.status(), StatusCode::GONE);
    assert_eq!(body_json(erased).await["code"], "ingestion.receipt-erased");

    let retained = harness
        .get_json(
            &format!("/v1/records/widgets/ingestion-runs/{patch_run}/chunks/0/receipt"),
            &claims,
        )
        .await;
    assert_eq!(retained.status(), StatusCode::OK);
    assert_eq!(
        body_json(retained).await["batch"]["results"][0]["record"]["revisionId"],
        "2"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_batch_replays_exact_bytes_until_its_record_history_is_erased() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let body = serde_json::to_vec(&json!({"items": announce_items("direct", 1)})).unwrap();
    let submit = || {
        send(
            &harness.app,
            Method::POST,
            "/v1/records/widgets:batch",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "direct-batch"),
            ],
            body.clone(),
        )
    };
    let first = submit().await;
    assert_eq!(first.status(), StatusCode::OK);
    let bytes = body_bytes(first).await;
    let batch: Value = serde_json::from_slice(&bytes).unwrap();
    let item = &batch["results"][0];
    assert_eq!(item["operation"], "create");
    assert_eq!(item["record"]["revisionId"], "1");
    assert!(item["record"]["domainData"].is_object());
    let id = item["record"]["recordId"].as_str().unwrap();
    assert!(item["etag"].as_str().unwrap().starts_with("\"breg-"));

    let replay = submit().await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(body_bytes(replay).await, bytes);

    harness.erase_widget_history(id).await;
    let erased = submit().await;
    assert_eq!(erased.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(erased).await["code"], "idempotency.key-reused");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_and_get_publish_the_same_nested_batch_receipt() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let plan = plan_chunks(&announce_items("receipt", 1), 3);
    let run = harness.create_run(&claims, &plan).await;
    let path = format!("/v1/records/widgets/ingestion-runs/{run}/chunks");

    let submit = harness
        .post_json(&path, &claims, chunk_body(&plan, 0))
        .await;
    assert_eq!(submit.status(), StatusCode::OK);
    let submit = body_json(submit).await;
    let receipt = &submit["receipt"];
    assert_eq!(receipt["chunkIndex"], 0);
    let result = &receipt["batch"]["results"][0];
    assert_eq!(result["operation"], "create");
    assert_eq!(result["record"]["revisionId"], "1");
    assert!(result["record"]["recordId"].is_string());
    assert!(result["record"]["domainData"].is_object());
    assert!(result["etag"].as_str().unwrap().starts_with("\"breg-"));
    assert_eq!(result.as_object().unwrap().len(), 3);

    let get = harness
        .get_json(&format!("{path}/0/receipt"), &claims)
        .await;
    assert_eq!(get.status(), StatusCode::OK);
    let get = body_json(get).await;
    assert_eq!(get["chunkIndex"], receipt["chunkIndex"]);
    assert_eq!(get["digest"], receipt["digest"]);
    assert_eq!(get["batch"], receipt["batch"]);
    assert!(get.get("receipt").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_reports_the_location_of_an_invalid_prefix_digest() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let plan = plan_chunks(&announce_items("receipt", 1), 3);
    let run = harness.create_run(&claims, &plan).await;
    let path = format!("/v1/records/widgets/ingestion-runs/{run}/chunks");
    let mut invalid = chunk_body(&plan, 0);
    invalid["prefixDigest"] = json!("unfinished");
    let response = harness.post_json(&path, &claims, invalid).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let problem = body_json(response).await;
    assert_eq!(problem["code"], "request.invalid");
    assert_eq!(problem["fieldPath"], "/prefixDigest");
    assert!(!problem.to_string().contains("unfinished"));

    // Ingestion writes reject caller Idempotency-Key headers with the fixed
    // header location and without echoing the value or mutating run state.
    let before_runs = stored_run_count(&harness).await;
    let before_audit = harness.database.audit_entries().len();
    let cancel_path = format!("/v1/records/widgets/ingestion-runs/{run}/cancel");
    let create_body = serde_json::to_vec(&harness.run_body("create", &plan)).expect("request JSON");
    let submit_body = serde_json::to_vec(&chunk_body(&plan, 0)).expect("request JSON");
    let key_cases = [
        (
            "create run",
            "/v1/records/widgets/ingestion-runs",
            "unexpected-create-key-canary",
            Some(create_body),
        ),
        (
            "submit chunk",
            path.as_str(),
            "unexpected-chunk-key-canary",
            Some(submit_body),
        ),
        (
            "cancel run",
            cancel_path.as_str(),
            "unexpected-cancel-key-canary",
            None,
        ),
    ];
    for (label, uri, canary, body) in key_cases {
        let mut headers = vec![("idempotency-key", canary)];
        let bytes = match body {
            Some(bytes) => {
                headers.push(("content-type", "application/json"));
                bytes
            }
            None => Vec::new(),
        };
        let response = send(
            &harness.app,
            Method::POST,
            uri,
            Some(claims.clone()),
            &headers,
            bytes,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "request.invalid", "{label}");
        assert_eq!(problem["detail"], "The request is invalid.", "{label}");
        assert_eq!(problem["fieldPath"], "Idempotency-Key", "{label}");
        assert!(
            !problem.to_string().contains(canary),
            "{label}: problem echoed header value"
        );
    }
    let audit_entries = harness.database.audit_entries();
    let audit_text =
        serde_json::to_string(&audit_entries[before_audit..]).expect("audit serializes");
    for canary in [
        "unexpected-create-key-canary",
        "unexpected-chunk-key-canary",
        "unexpected-cancel-key-canary",
    ] {
        assert!(!audit_text.contains(canary), "audit echoed header value");
    }
    assert_eq!(stored_run_count(&harness).await, before_runs);
    let state = harness.read_run(&claims, &run).await;
    assert_eq!(state["status"], "open");
    assert_eq!(state["nextChunkIndex"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_reports_safe_locations_for_invalid_items() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let mut invalid_quantity = announce_items("invalid-quantity", 1).remove(0);
    invalid_quantity["data"]["quantity"] = json!("invalid quantity");
    for (item, field_path) in [
        (invalid_quantity, "/items/0/data/quantity"),
        (json!({"operation": "create", "data": []}), "/items/0"),
    ] {
        let plan = plan_chunks(&[item], 3);
        let run = harness.create_run(&claims, &plan).await;
        let response = harness
            .post_json(
                &format!("/v1/records/widgets/ingestion-runs/{run}/chunks"),
                &claims,
                chunk_body(&plan, 0),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "request.invalid");
        assert_eq!(problem["fieldPath"], field_path);
        assert!(!problem.to_string().contains("invalid quantity"));
    }
}

/// Chunk admission preserves a completable item budget: after a chunk takes
/// its items, the remaining items must fit the remaining chunks, at least
/// one per chunk and at most their combined maximum capacity, so a run can
/// always be driven to complete. A chunk that strands the run in either
/// direction is refused as a chunk mismatch, and an exact fit completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunk_admission_preserves_a_completable_item_budget() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");

    // Forward strand: three items in two chunks. A first chunk that takes
    // all three strands the required second chunk without an item to place.
    let items = announce_items("budget-over", 3);
    let over = chunk_plan(&items, &[(0, 3), (3, 3)]);
    let over_id = harness.create_run(&claims, &over).await;
    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{over_id}/chunks"),
            &claims,
            chunk_body(&over, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.chunk-mismatch");
    let run = harness.read_run(&claims, &over_id).await;
    assert_eq!(run["nextChunkIndex"], 0, "the checkpoint does not move");
    assert_eq!(durable_widget_count(&harness).await, 0);

    // Inverse strand: five items in two chunks. A first chunk that takes one
    // leaves more than the single remaining chunk can hold.
    let items = announce_items("budget-under", 5);
    let under = chunk_plan(&items, &[(0, 1), (1, 5)]);
    let under_id = harness.create_run(&claims, &under).await;
    let refused = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{under_id}/chunks"),
            &claims,
            chunk_body(&under, 0),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.chunk-mismatch");
    let run = harness.read_run(&claims, &under_id).await;
    assert_eq!(run["nextChunkIndex"], 0, "the checkpoint does not move");

    // The inverse exact fit is accepted: two items now leave exactly the
    // remaining chunk's capacity, and the legal final chunk completes.
    let under_exact = chunk_plan(&items, &[(0, 2), (2, 5)]);
    let under_exact_id = harness.create_run(&claims, &under_exact).await;
    let uri = format!("/v1/records/widgets/ingestion-runs/{under_exact_id}/chunks");
    let first = harness
        .post_json(&uri, &claims, chunk_body(&under_exact, 0))
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let final_chunk = harness
        .post_json(&uri, &claims, chunk_body(&under_exact, 1))
        .await;
    assert_eq!(final_chunk.status(), StatusCode::OK);
    assert_eq!(body_json(final_chunk).await["run"]["complete"], true);
    assert_eq!(durable_widget_count(&harness).await, 5);

    // The forward exact fit is accepted: one item now leaves one for the
    // final chunk, and the run completes through it.
    let items = announce_items("budget-exact", 3);
    let over_exact = chunk_plan(&items, &[(0, 1), (1, 3)]);
    let over_exact_id = harness.create_run(&claims, &over_exact).await;
    let uri = format!("/v1/records/widgets/ingestion-runs/{over_exact_id}/chunks");
    let first = harness
        .post_json(&uri, &claims, chunk_body(&over_exact, 0))
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let final_chunk = harness
        .post_json(&uri, &claims, chunk_body(&over_exact, 1))
        .await;
    assert_eq!(final_chunk.status(), StatusCode::OK);
    assert_eq!(body_json(final_chunk).await["run"]["complete"], true);
    assert_eq!(durable_widget_count(&harness).await, 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_rows_and_audit_never_carry_source_values() {
    let harness = IngestionHarness::create().await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let items = announce_items(RECORD_CANARY, 3);
    let chunks = plan_chunks(&items, 3);
    let run_id = harness.create_run(&claims, &chunks).await;
    let committed = harness
        .post_json(
            &format!("/v1/records/widgets/ingestion-runs/{}/chunks", run_id),
            &claims,
            chunk_body(&chunks, 0),
        )
        .await;
    assert_eq!(committed.status(), StatusCode::OK);

    // The run row carries digests, counts, and its verified creator; the run
    // audit and the shared audit journal carry digests, counts, and hashed
    // references only, never the creator. The stored chunk receipt is the
    // replayable batch answer and holds the same profile-bound projection the
    // ordinary batch route returned, so it is out of scope for this sweep.
    for table in ["registry_ingestion_runs"] {
        let row = harness
            .database
            .admin
            .query_one(
                &format!(
                    "SELECT count(*) FROM (
                         SELECT scanned::text AS row_text
                           FROM registry_internal.{table} AS scanned
                     ) rows WHERE row_text LIKE '%' || $1 || '%'"
                ),
                &[&RECORD_CANARY],
            )
            .await
            .unwrap_or_else(|error| panic!("{table} must be scannable: {error}"));
        assert_eq!(row.get::<_, i64>(0), 0, "{table} carries no source canary");
    }

    let audit_text = harness
        .database
        .audit_entries()
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    for canary in [RECORD_CANARY, PRINCIPAL] {
        assert!(
            !audit_text.contains(canary),
            "no audit entry carries the canary"
        );
    }
}

struct IngestionHarness {
    database: TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    audit_profile: AuditProfile,
    field_encryption: Option<Arc<FieldEncryptionService>>,
    /// Held, never read: the activated service keeps its key in memory, and
    /// the secret file must outlive every restart that shares the service.
    #[allow(dead_code)]
    secrets_root: Option<tempfile::TempDir>,
    service: Arc<HttpService>,
    app: axum::Router,
}

impl IngestionHarness {
    async fn create() -> Self {
        Self::from_registry(Arc::new(compiled_registry())).await
    }

    async fn seed_ledger(&self, jurisdiction: &str, memo: &str) -> String {
        let target = Uuid::new_v4();
        let ledger = &self.registry.entities()["ledger"];
        self.database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_data.\"{}\" (record_id, active_package_revision, \"{}\", \"{}\")
                     VALUES ($1, $2, $3, $4)",
                    ledger.physical_table,
                    ledger.fields["jurisdiction"].physical_name,
                    ledger.fields["memo"].physical_name,
                ),
                &[&target, &self.identity.activation_id, &jurisdiction, &memo],
            )
            .await
            .expect("seed an active synthetic ledger");
        target.to_string()
    }

    /// Build the same harness around one caller-chosen compiled registry, so a
    /// test can pin authored shapes the shared fixture does not carry.
    async fn from_registry(registry: Arc<registry_breg::CompiledRegistry>) -> Self {
        Self::from_registry_with_secrets(registry, None).await
    }

    /// The same harness with local-file field-encryption key state activated,
    /// so chunks over the encrypted field seal at rest under the key this
    /// harness holds for every restart that keeps it.
    async fn from_registry_with_encryption(registry: Arc<registry_breg::CompiledRegistry>) -> Self {
        let secrets_root = tempfile::Builder::new()
            .prefix("breg-ingestion-field-dek-")
            .tempdir_in(
                std::env::temp_dir()
                    .canonicalize()
                    .expect("temporary parent canonicalizes"),
            )
            .expect("field-encryption secret root creates");
        write_secret(
            &secrets_root.path().join("field-dek"),
            BASE64.encode([0x71_u8; 32]).as_bytes(),
        );
        Self::from_registry_with_secrets(registry, Some(secrets_root)).await
    }

    async fn from_registry_with_secrets(
        registry: Arc<registry_breg::CompiledRegistry>,
        secrets_root: Option<tempfile::TempDir>,
    ) -> Self {
        let database = TestDatabase::create(8).await;
        database.provision_policy_roles(&registry).await;
        let (migration, migration_task) = database.connect_migration().await;
        install_compiled_schema(&migration, &registry, &database.runtime_role)
            .await
            .expect("migration installs the compiler-owned schema");
        let identity = initialize_compiled_registry_state_for_test(
            &migration,
            &database.runtime_role,
            &registry,
            RegistryStateTestIdentity {
                package_id: PACKAGE_ID,
                database_id: "ingestion-database",
                label: PACKAGE_REVISION,
            },
        )
        .await
        .expect("active package identity is initialized");
        let field_encryption = match &secrets_root {
            Some(root) => {
                let dek_ref = SecretReference::parse("secret:file/field-dek")
                    .expect("local-file key reference parses");
                let secrets = SecretResolver::new([SecretProvider::File], root.path())
                    .expect("local-file secret resolver builds");
                Some(Arc::new(
                    FieldEncryptionService::activate(
                        &FieldEncryptionProvider::LocalFile { dek_ref },
                        registry.registry_id(),
                        &identity.activation_id,
                        &secrets,
                        &migration,
                    )
                    .await
                    .expect("field-encryption key state activates"),
                ))
            }
            None => None,
        };
        migration_task.abort();
        let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
        let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into())
            .expect("test owns a keyed audit profile");
        let pool = database
            .runtime_config
            .build_pool()
            .expect("bounded runtime pool builds");
        let service = build_service(
            pool,
            registry.clone(),
            identity.clone(),
            lock_key,
            database.audit(audit_profile.clone()),
            None,
            field_encryption.clone(),
        );
        Self {
            database,
            registry,
            identity,
            lock_key,
            audit_profile,
            field_encryption,
            secrets_root,
            app: router(service.clone()),
            service,
        }
    }

    /// Rebuild the HTTP surface from the same database, as a restarted
    /// process would, optionally under an injected mutation fault.
    async fn restart(&self, fault: Option<MutationFaultPoint>) -> Surface {
        self.build_surface(
            self.registry.clone(),
            self.identity.clone(),
            fault,
            self.field_encryption.clone(),
        )
        .await
    }

    fn import_operator(&self) -> ImportAuthorityOperatorService {
        ImportAuthorityOperatorService::new_for_test(
            self.identity.clone(),
            ExpectedManagedCatalog::compiled(&self.registry),
            self.lock_key,
            self.database.migration_config.clone(),
            self.database.migration_role.clone(),
            self.database.runtime_role.clone(),
            self.database.audit(self.audit_profile.clone()),
            self.registry.clone(),
        )
    }

    async fn import_authority(&self, authority_id: Uuid) -> ImportAuthority {
        self.import_operator()
            .list()
            .await
            .expect("operator lists timer import authorities")
            .into_iter()
            .find(|authority| authority.authority_id == authority_id)
            .expect("the timer import authority remains observable")
    }

    /// Rebuild the HTTP surface from the same database under another audit
    /// hash key, as a restarted process after an `audit.hashKeyRef` rotation
    /// would.
    async fn restart_with_audit_profile(&self, audit_profile: AuditProfile) -> Surface {
        let pool = self
            .database
            .runtime_config
            .build_pool()
            .expect("bounded runtime pool builds");
        Surface {
            app: router(build_service(
                pool,
                self.registry.clone(),
                self.identity.clone(),
                self.lock_key,
                self.database.audit(audit_profile),
                None,
                self.field_encryption.clone(),
            )),
        }
    }

    /// Rebuild the HTTP surface without field-encryption key state, as a
    /// restarted process whose key material is unavailable would.
    async fn restart_without_field_encryption(&self) -> Surface {
        self.build_surface(self.registry.clone(), self.identity.clone(), None, None)
            .await
    }

    async fn build_surface(
        &self,
        registry: Arc<registry_breg::CompiledRegistry>,
        identity: registry_breg::postgres::ExpectedRegistryIdentity,
        fault: Option<MutationFaultPoint>,
        field_encryption: Option<Arc<FieldEncryptionService>>,
    ) -> Surface {
        let pool = self
            .database
            .runtime_config
            .build_pool()
            .expect("bounded runtime pool builds");
        Surface {
            app: router(build_service(
                pool,
                registry,
                identity,
                self.lock_key,
                self.database.audit(self.audit_profile.clone()),
                fault,
                field_encryption,
            )),
        }
    }

    async fn restart_with_revision(&self, package_revision: &str) -> Surface {
        self.restart_serving(self.registry.clone(), package_revision)
            .await
    }

    /// Rebuild the HTTP surface from a caller-chosen successor registry, as a
    /// restarted process under an activated successor package would.
    async fn restart_with_registry(
        &self,
        registry: Arc<registry_breg::CompiledRegistry>,
    ) -> Surface {
        self.restart_serving(registry, "package-ingestion-2").await
    }

    async fn restart_serving(
        &self,
        registry: Arc<registry_breg::CompiledRegistry>,
        label: &str,
    ) -> Surface {
        let successor = registry_breg::postgres::ExpectedRegistryIdentity {
            package_digest: registry_breg::postgres::test_package_digest(label),
            activation_id: registry_breg::postgres::test_activation_id(label),
            ..self.identity.clone()
        };
        let changed = self
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_state
                    SET active_package_digest = $1, schema_fingerprint = $2,
                        active_activation_id = $3::text::uuid
                  WHERE singleton",
                &[
                    &successor.package_digest,
                    &successor.schema_fingerprint,
                    &successor.activation_id,
                ],
            )
            .await
            .expect("successor revision activates");
        assert_eq!(changed, 1);
        self.build_surface(registry, successor, None, self.field_encryption.clone())
            .await
    }

    async fn post_empty(
        &self,
        uri: &str,
        claims: &VerifiedRequestClaims,
    ) -> axum::response::Response {
        post_empty(&self.app, uri, claims).await
    }

    fn run_body(&self, operation: &str, plan: &ChunkPlan) -> Value {
        run_body(operation, &self.identity.schema_fingerprint, plan)
    }

    async fn post_json(
        &self,
        uri: &str,
        claims: &VerifiedRequestClaims,
        body: Value,
    ) -> axum::response::Response {
        post_json(&self.app, uri, claims, body).await
    }

    async fn get_json(
        &self,
        uri: &str,
        claims: &VerifiedRequestClaims,
    ) -> axum::response::Response {
        get_json(&self.app, uri, claims).await
    }

    async fn create_run(&self, claims: &VerifiedRequestClaims, plan: &ChunkPlan) -> String {
        self.create_run_for(claims, "create", plan).await
    }

    async fn create_run_for(
        &self,
        claims: &VerifiedRequestClaims,
        operation: &str,
        plan: &ChunkPlan,
    ) -> String {
        let response = self
            .post_json(
                "/v1/records/widgets/ingestion-runs",
                claims,
                self.run_body(operation, plan),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        body_json(response).await["run"]["runId"]
            .as_str()
            .expect("run id")
            .to_owned()
    }

    async fn read_run(&self, claims: &VerifiedRequestClaims, run_id: &str) -> Value {
        self.read_run_for(claims, "widgets", run_id).await
    }

    async fn read_run_for(
        &self,
        claims: &VerifiedRequestClaims,
        route: &str,
        run_id: &str,
    ) -> Value {
        let response = self
            .get_json(
                &format!("/v1/records/{route}/ingestion-runs/{run_id}"),
                claims,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        body_json(response).await["run"].clone()
    }

    async fn erase_widget_history(&self, record_id: &str) {
        use registry_breg::history_erasure::{
            erase_record_history, HistoryErasureRequest, HistoryErasureTimeouts,
            RecordHistoryErasureTarget,
        };
        let (mut migration, migration_task) = self.database.connect_migration().await;
        let target = RecordHistoryErasureTarget::new(
            "widget",
            Uuid::parse_str(record_id).expect("record id parses"),
            1,
        );
        erase_record_history(
            &mut migration,
            HistoryErasureRequest {
                expected: &self.identity,
                migration_role: &self.database.migration_role,
                lock_key: self.lock_key,
                timeouts: HistoryErasureTimeouts::new(
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                )
                .expect("timeouts are bounded"),
                audit: &self.database.audit(self.audit_profile.clone()),
                operator_reference: "ingestion-erasure-operator",
                reason: "ingestion-receipt-erasure-proof",
                target,
            },
        )
        .await
        .expect("targeted erasure succeeds");
        migration_task.abort();
    }
}

fn build_service(
    pool: registry_breg::postgres::RuntimePool,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    profile: RegistryAudit,
    fault: Option<MutationFaultPoint>,
    field_encryption: Option<Arc<FieldEncryptionService>>,
) -> Arc<HttpService> {
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x53; 32]), Duration::from_secs(300))
            .expect("cursor key is valid"),
    );
    let records = Arc::new(PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        profile.clone(),
        cursors.clone(),
    ));
    let mutations = PostgresRecordMutationService::new(
        pool,
        registry.clone(),
        identity.clone(),
        "ingestion-instance",
        lock_key,
        Duration::from_secs(2),
        profile,
    );
    let mutations = match field_encryption {
        Some(service) => mutations.with_field_encryption(service),
        None => mutations,
    };
    let mutations = match fault {
        Some(fault) => mutations.with_fault_for_test(fault),
        None => mutations,
    };
    Arc::new(
        HttpService::new(
            registry,
            ReadRuntimeIdentity {
                package_revision: identity.activation_id,
                schema_fingerprint: identity.schema_fingerprint,
            },
            records,
            Arc::new(AlwaysReady),
            cursors,
        )
        .with_postgres_mutations(Arc::new(mutations)),
    )
}

/// A restarted HTTP surface over the same database, so a test can drive the
/// run through a process boundary with the same request helpers.
struct Surface {
    app: axum::Router,
}

impl Surface {
    async fn post_empty(
        &self,
        uri: &str,
        claims: &VerifiedRequestClaims,
    ) -> axum::response::Response {
        post_empty(&self.app, uri, claims).await
    }

    async fn post_json(
        &self,
        uri: &str,
        claims: &VerifiedRequestClaims,
        body: Value,
    ) -> axum::response::Response {
        post_json(&self.app, uri, claims, body).await
    }

    async fn get_json(
        &self,
        uri: &str,
        claims: &VerifiedRequestClaims,
    ) -> axum::response::Response {
        get_json(&self.app, uri, claims).await
    }
}

async fn post_json(
    app: &axum::Router,
    uri: &str,
    claims: &VerifiedRequestClaims,
    body: Value,
) -> axum::response::Response {
    send(
        app,
        Method::POST,
        uri,
        Some(claims.clone()),
        &[("content-type", "application/json")],
        serde_json::to_vec(&body).expect("request JSON"),
    )
    .await
}

async fn get_json(
    app: &axum::Router,
    uri: &str,
    claims: &VerifiedRequestClaims,
) -> axum::response::Response {
    send(app, Method::GET, uri, Some(claims.clone()), &[], Vec::new()).await
}

/// A body-less POST with no Content-Type, as the cancel route requires.
async fn post_empty(
    app: &axum::Router,
    uri: &str,
    claims: &VerifiedRequestClaims,
) -> axum::response::Response {
    send(
        app,
        Method::POST,
        uri,
        Some(claims.clone()),
        &[],
        Vec::new(),
    )
    .await
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn operator_claims(principal: &str, jurisdiction: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        principal,
        BTreeSet::from(["records:write".to_owned()]),
        Some("case-management".to_owned()),
        BTreeMap::from([(
            "jurisdiction".to_owned(),
            VerifiedClaimValue::direct_string(jurisdiction).expect("direct claim"),
        )]),
    )
    .expect("verified claims are bounded")
}

fn reader_claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "reader",
        BTreeSet::new(),
        Some("public-reading".to_owned()),
        BTreeMap::new(),
    )
    .expect("verified claims are bounded")
}

const FIXTURE_HEAD: &str = r#"{
  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
  "kind":"BRegProject",
  "project":{"id":"ingestion-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
  "datasets":{"test-dataset": {}},
  "recordTypes":{"widget": {"primaryDataset":"test-dataset","route":"widgets","mutationMode":"mutable","classification":"public",
    "batch":{"maximumItems":3,"maximumBytes":8192},
    "constraints":[{"type":"unique","fields":["label"]}],
    "fields":[
      {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
      {"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public"},
      {"id":"quantity","type":"int64","required":true,"classification":"public"}
    ],
    "hooks":[
      {"phase":"after","id":"widget-created","trigger":"created","projection":["label"]},
      {"phase":"after","id":"widget-patched","trigger":"patched","projection":["label","quantity"]}
    ]
  },"ledger": {"primaryDataset":"test-dataset","route":"ledgers","mutationMode":"create-only","classification":"public",
    "fields":[
      {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
      {"id":"memo","type":"string","maximumLength":128,"required":true,"classification":"public"}
    ]
  }},"#;

const FIXTURE_TAIL: &str = r#"
  "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
    "requiredPurposes":["case-management","case-review"],
    "permissions":{"records":[{
      "recordType":"widget","operations":["create","get","patch","batch"],
      "readableFields":["jurisdiction","label","quantity"],
      "writableFields":["jurisdiction","label","quantity"],
      "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
    }]}
  },"operator-minimal": {"principalClaim":"registry_principal","requiredScopes":["records:write"],
    "requiredPurposes":["case-management"],
    "permissions":{"records":[{
      "recordType":"widget","operations":["create","patch","batch"],
      "readableFields":["label"],
      "writableFields":["jurisdiction","label","quantity"],
      "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
    }]}
  },"reader": {"principalClaim":"registry_principal","requiredScopes":"unrestricted",
    "requiredPurposes":["public-reading"],
    "permissions":{"records":[{
      "recordType":"widget","operations":["get","list"],
      "readableFields":["label"],
      "rowBoundaries":"unrestricted"
    }]}
  }}
}"#;

fn compiled_registry() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(format!("{FIXTURE_HEAD}{FIXTURE_TAIL}").as_bytes())
        .expect("ingestion fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("ingestion fixture compiles to trusted inventories")
}

fn widget_project_with_ledger_reference() -> Value {
    let mut project: Value =
        serde_json::from_str(&format!("{FIXTURE_HEAD}{FIXTURE_TAIL}")).unwrap();
    project["recordTypes"]["widget"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"id":"ledger","type":"reference","target":"ledger","classification":"public"}),
        );
    project["accessProfiles"]["operator"]["permissions"]["records"][0]["writableFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("ledger"));
    project
}

fn compiled_registry_with_created_webhook() -> registry_breg::CompiledRegistry {
    let fixture = format!("{FIXTURE_HEAD}{FIXTURE_TAIL}").replacen(
        r#"{"phase":"after","id":"widget-created","trigger":"created","projection":["label"]}"#,
        r#"{"phase":"after","id":"widget-created","trigger":"created","projection":["label"],"handler":{"type":"url","destinationId":"widget-events"}}"#,
        1,
    );
    let project = parse_project_json(fixture.as_bytes()).expect("hook fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("hook fixture compiles to trusted inventories")
}

/// A widget registry carrying one restricted, encrypted field, so chunk
/// receipts hold sealed envelope members only key state can open.
fn encrypted_widget_registry() -> Arc<registry_breg::CompiledRegistry> {
    let fixture = format!("{FIXTURE_HEAD}{FIXTURE_TAIL}")
        .replacen(
            concat!(
                r#"      {"id":"quantity","type":"int64","required":true,"classification":"public"}"#,
                "\n",
            ),
            concat!(
                r#"      {"id":"quantity","type":"int64","required":true,"classification":"public"},"#,
                "\n",
                r#"      {"id":"serial-number","apiName":"serialNumber","type":"string","maximumLength":64,"classification":"restricted","encrypted":true}"#,
                "\n",
            ),
            1,
        )
        .replace(
            r#""readableFields":["jurisdiction","label","quantity"]"#,
            r#""readableFields":["jurisdiction","label","quantity","serial-number"]"#,
        )
        .replace(
            r#""writableFields":["jurisdiction","label","quantity"]"#,
            r#""writableFields":["jurisdiction","label","quantity","serial-number"]"#,
        );
    let project = parse_project_json(fixture.as_bytes()).expect("the encrypted fixture parses");
    Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the encrypted fixture compiles to trusted inventories"),
    )
}

/// A registry whose only profile grants batch and patch, over a mutable
/// entity and an immutable one, so run creation must decide the announced
/// operation the import binding would. The compiler refuses patch
/// permissions on create-only entities, so the immutable entity grants
/// create and batch and the announced patch is unexecutable either way.
fn patch_only_registry() -> Arc<registry_breg::CompiledRegistry> {
    let project = r#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"ingestion-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"widget": {"primaryDataset":"test-dataset","route":"widgets","mutationMode":"mutable","classification":"public",
        "batch":{"maximumItems":3,"maximumBytes":8192},
        "fields":[
          {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
          {"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public"},
          {"id":"quantity","type":"int64","required":true,"classification":"public"}
        ]
      },"asset": {"primaryDataset":"test-dataset","route":"assets","mutationMode":"create-only","classification":"public",
        "batch":{"maximumItems":3,"maximumBytes":8192},
        "fields":[
          {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
          {"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public"}
        ]
      }},
      "accessProfiles":{"patcher": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
        "requiredPurposes":["case-management"],
        "permissions":{
          "records":[
            {
              "recordType":"widget","operations":["patch","batch"],
              "readableFields":["jurisdiction","label","quantity"],
              "writableFields":["jurisdiction","label","quantity"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            },
            {
              "recordType":"asset","operations":["create","batch"],
              "readableFields":["jurisdiction","label"],
              "writableFields":["jurisdiction","label"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }
          ]
        }
      }}
    }"#;
    let project = parse_project_json(project.as_bytes()).expect("the patch-only fixture parses");
    Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the patch-only fixture compiles to trusted inventories"),
    )
}

/// The client-side chunk plan over the full item array, derived exactly the
/// way the durable-run client contract derives it: greedy fixed-size chunks
/// of canonical items, each chunk bound to its digest, and prefix digests
/// over the raw source input through the end of each chunk.
struct ChunkPlan {
    items: Vec<Value>,
    starts: Vec<usize>,
    ends: Vec<usize>,
    digests: Vec<String>,
    prefix_digests: Vec<String>,
    input_digest: String,
    input_length: i64,
    item_count: i64,
    chunk_count: i64,
}

fn announce_items(label_prefix: &str, count: i64) -> Vec<Value> {
    (0..count)
        .map(|index| {
            json!({"operation":"create", "data": {
                "jurisdiction": "zone-a",
                "label": format!("{label_prefix}-{index}"),
                "quantity": index
            }})
        })
        .collect()
}

/// Items over the encrypted fixture, so every receipt the run stores carries
/// one sealed serial-number envelope per created record.
fn encrypted_items(label_prefix: &str, count: i64) -> Vec<Value> {
    (0..count)
        .map(|index| {
            json!({"operation":"create", "data": {
                "jurisdiction": "zone-a",
                "label": format!("{label_prefix}-{index}"),
                "quantity": index,
                "serialNumber": format!("SN-{index:04}")
            }})
        })
        .collect()
}

/// The sealed-envelope member tag an opened answer must never carry.
const ENVELOPE_MARKER: &[u8] = b"__bregEncryptedV1";

fn contains_envelope_marker(bytes: &[u8]) -> bool {
    bytes
        .windows(ENVELOPE_MARKER.len())
        .any(|window| window == ENVELOPE_MARKER)
}

/// Assert one stored chunk receipt keeps its serial-number member sealed: the
/// envelope marker is present and no plaintext serial survives at rest.
async fn assert_receipt_stays_sealed(harness: &IngestionHarness, run_id: &str) {
    let row = harness
        .database
        .admin
        .query_one(
            "SELECT position('__bregEncryptedV1' in convert_from(receipt, 'UTF8')) > 0,
                    position('SN-0000' in convert_from(receipt, 'UTF8')) = 0
               FROM registry_internal.registry_ingestion_run_chunks
              WHERE run_id = $1 AND chunk_index = 0 AND erased_at IS NULL",
            &[&Uuid::parse_str(run_id).expect("run id parses")],
        )
        .await
        .expect("the stored chunk receipt reads");
    assert!(
        row.get::<_, bool>(0),
        "the stored receipt keeps the sealed envelope"
    );
    assert!(
        row.get::<_, bool>(1),
        "the stored receipt carries no plaintext serial"
    );
}

fn write_secret(path: &std::path::Path, value: &[u8]) {
    std::fs::write(path, value).expect("test secret writes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("test secret permissions set");
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in Sha256::digest(bytes) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn zero_digest() -> String {
    "0".repeat(64)
}

/// The server-derived idempotency key one chunk submission uses, derived here
/// the way a caller can: from public run facts alone.
fn chunk_idempotency_key(
    run_id: &str,
    input_digest: &str,
    chunk_index: u64,
    digest: &str,
) -> String {
    let binding = registry_platform_canonical_json::canonicalize_json(&json!({
        "domain": "registry-data-import-chunk-v1",
        "importId": run_id,
        "inputDigest": input_digest,
        "chunkIndex": chunk_index,
        "chunkDigest": digest,
    }))
    .expect("chunk key binding canonicalizes");
    format!("breg-data-v1-{}", hex_digest(&binding))
}

fn chunk_digest(items: &[Value]) -> String {
    let canonical = registry_platform_canonical_json::canonicalize_json(&json!({ "items": items }))
        .expect("canonical JSON derives");
    hex_digest(&canonical)
}

fn plan_chunks(items: &[Value], maximum_per_chunk: usize) -> ChunkPlan {
    assert!(!items.is_empty(), "a run announces at least one item");
    let mut bounds = Vec::new();
    let mut start = 0;
    while start < items.len() {
        let end = (start + maximum_per_chunk).min(items.len());
        bounds.push((start, end));
        start = end;
    }
    chunk_plan(items, &bounds)
}

/// One plan over an explicit partition of the items, so a test can announce
/// the whole input while submitting a chunk partition the run must refuse.
/// The announced digests bind one canonical JSON line per item: the raw
/// source input the client contract chunks, whose full-input digest the
/// terminal chunk's prefix digest must equal.
fn chunk_plan(items: &[Value], bounds: &[(usize, usize)]) -> ChunkPlan {
    assert!(!items.is_empty(), "a run announces at least one item");
    assert!(!bounds.is_empty(), "a plan carries at least one chunk");
    let lines: Vec<Vec<u8>> = items
        .iter()
        .map(|item| {
            let mut line = registry_platform_canonical_json::canonicalize_json(item)
                .expect("canonical JSON derives");
            line.push(b'\n');
            line
        })
        .collect();
    let mut raw_input = Vec::new();
    for line in &lines {
        raw_input.extend_from_slice(line);
    }
    let mut starts = Vec::new();
    let mut ends = Vec::new();
    let mut digests = Vec::new();
    let mut prefix_digests = Vec::new();
    for &(start, end) in bounds {
        let chunk = &items[start..end];
        let mut raw_prefix = Vec::new();
        for line in &lines[..end] {
            raw_prefix.extend_from_slice(line);
        }
        starts.push(start);
        ends.push(end);
        digests.push(chunk_digest(chunk));
        prefix_digests.push(hex_digest(&raw_prefix));
    }
    ChunkPlan {
        items: items.to_vec(),
        starts,
        ends,
        digests,
        prefix_digests,
        input_digest: hex_digest(&raw_input),
        input_length: raw_input.len() as i64,
        item_count: items.len() as i64,
        chunk_count: bounds.len() as i64,
    }
}

fn chunk_body(plan: &ChunkPlan, index: usize) -> Value {
    json!({
        "chunkIndex": index,
        "items": plan.items[plan.starts[index]..plan.ends[index]],
        "digest": plan.digests[index],
        "prefixDigest": plan.prefix_digests[index],
    })
}

fn run_body(operation: &str, schema_fingerprint: &str, plan: &ChunkPlan) -> Value {
    run_body_under(operation, schema_fingerprint, plan, "operator")
}

fn run_body_under(
    operation: &str,
    schema_fingerprint: &str,
    plan: &ChunkPlan,
    profile_id: &str,
) -> Value {
    json!({
        "operation": operation,
        "profileId": profile_id,
        "packageRevision": registry_breg::postgres::test_package_digest(PACKAGE_REVISION),
        "schemaFingerprint": schema_fingerprint,
        "inputDigest": plan.input_digest,
        "inputLength": plan.input_length,
        "itemCount": plan.item_count,
        "chunkCount": plan.chunk_count,
        "chunkAlgorithmVersion": "greedy-canonical-http-batch-v1",
    })
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    claims: Option<VerifiedRequestClaims>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body))
        .expect("request");
    for (name, value) in headers {
        request.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    if let Some(claims) = claims {
        request.extensions_mut().insert(claims);
    }
    let mut app = app.clone();
    app.call(request).await.expect("response")
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .expect("response body");
    serde_json::from_slice(&bytes).expect("JSON response")
}

async fn body_bytes(response: axum::response::Response) -> Vec<u8> {
    to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .expect("response body")
        .to_vec()
}

async fn durable_widget_count(harness: &IngestionHarness) -> i64 {
    let table = &harness.registry.entities()["widget"].physical_table;
    let row = harness
        .database
        .admin
        .query_one(
            &format!("SELECT count(*) FROM registry_data.\"{table}\""),
            &[],
        )
        .await
        .expect("widget rows are readable");
    row.get(0)
}

/// Poll until `expected` sessions queue on the run row lock the
/// administrator's open transaction holds, and report the last count so a
/// timeout fails the test instead of passing vacuously. The count walks the
/// lock manager rather than `pg_stat_activity`, which a pipelined runtime
/// session in a lock wait does not reliably report: the first waiter parks on
/// the holder's transaction id, and a second waiter on the same row parks on
/// the tuple lock instead, so the count is the waits on the holder's own
/// transaction id (this query runs inside that holding transaction) plus the
/// tuple waits inside this database, which only the runtime sessions of this
/// test can hold while the administrator's locks stay granted.
async fn poll_waiting_runtime_locks(
    harness: &IngestionHarness,
    expected: i64,
    deadline: Duration,
) -> i64 {
    let started = std::time::Instant::now();
    let mut parked;
    loop {
        parked = harness
            .database
            .admin
            .query_one(
                "SELECT count(*)
                   FROM pg_locks AS locks
                  WHERE NOT locks.granted
                    AND (
                      (locks.locktype = 'transactionid'
                       AND locks.transactionid::text =
                           pg_current_xact_id_if_assigned()::text)
                      OR
                      (locks.locktype = 'tuple'
                       AND locks.database::text =
                           (SELECT oid::text FROM pg_database
                             WHERE datname = current_database()))
                    )",
                &[],
            )
            .await
            .expect("administrator inspects waiting locks")
            .get(0);
        if parked >= expected || started.elapsed() >= deadline {
            return parked;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Poll until `expected` runtime sessions wait on the Registry advisory lock,
/// in the same spirit as `poll_waiting_runtime_locks`: the count walks the
/// lock manager, and a miss past the deadline fails the test instead of
/// passing vacuously.
async fn poll_waiting_registry_locks(
    harness: &IngestionHarness,
    expected: i64,
    deadline: Duration,
) -> i64 {
    let started = std::time::Instant::now();
    let mut parked;
    loop {
        parked = harness
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM pg_locks
                  WHERE NOT granted AND locktype = 'advisory'
                    AND database = (SELECT oid FROM pg_database
                                     WHERE datname = current_database())",
                &[],
            )
            .await
            .expect("administrator inspects waiting Registry locks")
            .get(0);
        if parked >= expected || started.elapsed() >= deadline {
            return parked;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The parsed disclosure records the audit destination holds for one run.
async fn receipt_disclosures(harness: &IngestionHarness, run_id: &str) -> Vec<Value> {
    receipt_records(harness)
        .into_iter()
        .filter(|record| record["runId"] == run_id)
        .collect()
}

/// Every receipt disclosure record the audit destination holds.
fn receipt_records(harness: &IngestionHarness) -> Vec<Value> {
    harness
        .database
        .audit_records()
        .into_iter()
        .filter(|record| record["kind"] == "ingestionReceipt")
        .collect()
}

/// Every blocked run transition record the audit destination holds.
fn blocked_run_records(harness: &IngestionHarness) -> Vec<Value> {
    harness
        .database
        .audit_records()
        .into_iter()
        .filter(|record| record["kind"] == "ingestionRun" && record["outcome"] == "blocked")
        .collect()
}

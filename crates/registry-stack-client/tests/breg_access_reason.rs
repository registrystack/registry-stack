// SPDX-License-Identifier: Apache-2.0

use registry_stack_client::breg::{
    BRegAccessReason, BRegBatchBinding, BRegBatchBuilder, BRegBatchOperation, BRegCreateRequest,
    BRegIdempotencyKey, BRegIngestionChunk, BRegIngestionRunListQuery, BRegIngestionRunRequest,
    BaseRegistryClient, BaseRegistryClientError, BREG_INGESTION_CHUNK_ALGORITHM_VERSION,
};

// Compile a facade-only consumer. The live service checks own the HTTP exchanges.
async fn exercise_calls(
    client: &BaseRegistryClient,
    binding: &BRegBatchBinding,
) -> Result<(), BaseRegistryClientError> {
    let reason = BRegAccessReason::new("Review imported entries")?;
    let create = BRegCreateRequest::new(serde_json::Map::new()).unwrap();
    let batch = BRegBatchBuilder::new(binding)
        .create(&create)
        .unwrap()
        .build()
        .unwrap();
    let key = BRegIdempotencyKey::parse("reason-facade").unwrap();
    client
        .batch_records_with_access_reason(binding, &batch, &key, Some(&reason))
        .await?;

    let input_digest = "a".repeat(64);
    let request = BRegIngestionRunRequest::builder()
        .operation(BRegBatchOperation::Create)
        .profile("operator")
        .unwrap()
        .package_revision("revision-1")
        .unwrap()
        .schema_fingerprint("fingerprint-1")
        .unwrap()
        .input_digest(&input_digest)
        .unwrap()
        .input_length(100)
        .item_count(2)
        .unwrap()
        .chunk_count(2)
        .unwrap()
        .chunk_algorithm_version(BREG_INGESTION_CHUNK_ALGORITHM_VERSION)
        .unwrap()
        .build()
        .unwrap();
    let run = client
        .create_ingestion_run_with_access_reason("entries", &request, Some(&reason))
        .await?
        .value;
    let run_id = run.run_id();
    let query = BRegIngestionRunListQuery::default()
        .access_profile("operator")
        .unwrap();
    client
        .list_ingestion_runs_with_access_reason("entries", &query, Some(&reason))
        .await?;
    client
        .read_ingestion_run_with_access_reason("entries", run_id, Some("operator"), Some(&reason))
        .await?;
    let chunk = BRegIngestionChunk::new(
        0,
        vec![serde_json::json!({"operation":"create","data":{}})],
        "b".repeat(64),
    )
    .unwrap();
    client
        .submit_ingestion_chunk_with_access_reason(
            "entries",
            run_id,
            &chunk,
            "operator",
            Some(&reason),
        )
        .await?;
    client
        .ingestion_chunk_receipt_with_access_reason("entries", run_id, 0, "operator", Some(&reason))
        .await?;
    client
        .cancel_ingestion_run_with_access_reason("entries", run_id, Some("operator"), Some(&reason))
        .await?;
    Ok(())
}

#[test]
fn the_curated_facade_supports_all_reason_aware_calls() {
    let _consumer = exercise_calls;
}

// SPDX-License-Identifier: Apache-2.0

//! Structural contracts of the published ingestion-run surface.
//!
//! The OpenAPI catalogue each ingestion operation publishes is held to the
//! single maintained mapping the builder consumes
//! (`IngestionApiOperation::problem_codes`), so a producible refusal outside
//! the published contract, or a published entry no route can answer with,
//! fails here instead of reaching generated clients.

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedClaimValue,
    VerifiedRequestClaims,
};
use registry_breg::compiler::{compile_project, CompileProfile, IngestionApiOperation};
use registry_breg::contract::parse_project_json;
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    PostgresRecordMutationService, PostgresRecordReadService, RegistryLockKey,
    RegistryStateTestIdentity,
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::Service as _;
use zeroize::Zeroizing;

const PRINCIPAL: &str = "ingestion-contract-principal";
const PACKAGE_ID: &str = "ingestion-contract-registry";
const PACKAGE_REVISION: &str = "package-ingestion-contract-1";

/// Every ingestion operation publishes exactly the problem responses the
/// maintained mapping names, each example under the status the problem
/// catalogue registers the code under, and the published operations are
/// exactly the mapping's six: a producible refusal outside the published
/// contract is invisible to generated clients and contract validators, and a
/// published entry no route can answer with is a contract lie.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingestion_operations_publish_exactly_their_producible_problem_codes() {
    let harness = ContractHarness::create(compiled_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let response = harness.get_json("/openapi.json", &claims).await;
    assert_eq!(response.status(), StatusCode::OK);
    let document = body_json(response).await;
    let paths = document["paths"].as_object().expect("paths are objects");

    // marker -> (problem code -> the status its example is published under)
    let mut published: BTreeMap<String, BTreeMap<String, u16>> = BTreeMap::new();
    for (_, methods) in paths {
        for (_, operation) in methods.as_object().expect("path entries are objects") {
            let Some(marker) = operation["x-registry-operation"].as_str() else {
                continue;
            };
            if !marker.starts_with("ingestion") {
                continue;
            }
            let entry = published.entry(marker.to_owned()).or_default();
            for (status, answer) in operation["responses"]
                .as_object()
                .expect("responses are objects")
            {
                let Some(examples) =
                    answer["content"]["application/problem+json"]["examples"].as_object()
                else {
                    // The success answer, which carries no problem examples.
                    continue;
                };
                let status: u16 = status.parse().expect("a response status is a number");
                for (code, example) in examples {
                    assert_eq!(
                        example["value"]["status"], status,
                        "{marker} publishes {code} under the status the example itself carries"
                    );
                    entry.insert(code.clone(), status);
                }
            }
        }
    }

    let expected_markers: BTreeSet<&str> = IngestionApiOperation::ALL
        .iter()
        .map(|operation| operation.openapi_marker())
        .collect();
    assert_eq!(
        published
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        expected_markers,
        "the published ingestion operations are exactly the maintained mapping's"
    );

    for operation in IngestionApiOperation::ALL {
        let expected: BTreeMap<&str, u16> = operation
            .problem_codes()
            .iter()
            .map(|code| (code.code(), code.status()))
            .collect();
        let published_codes = &published[operation.openapi_marker()];
        assert_eq!(
            published_codes
                .iter()
                .map(|(code, status)| (code.as_str(), *status))
                .collect::<BTreeMap<_, _>>(),
            expected,
            "{} publishes exactly its producible problem codes",
            operation.openapi_marker()
        );
    }
}

/// The run read answers 403 `ingestion.profile-mismatch` when the run's
/// selected profile or bound claim context no longer matches the caller, so
/// the published read-run entry must carry that response: a producible
/// refusal outside the published contract is invisible to generated clients
/// and contract validators.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_run_publishes_the_profile_mismatch_response() {
    let harness = ContractHarness::create(compiled_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let response = harness.get_json("/openapi.json", &claims).await;
    assert_eq!(response.status(), StatusCode::OK);
    let document = body_json(response).await;
    let operation = &document["paths"]["/v1/records/widgets/ingestion-runs/{run_id}"]["get"];
    assert_eq!(
        operation["x-registry-operation"], "ingestionReadRun",
        "the published read-run entry is the operation under test"
    );
    let example = &operation["responses"]["403"]["content"]["application/problem+json"]["examples"]
        ["ingestion.profile-mismatch"];
    assert_eq!(
        example["value"]["code"], "ingestion.profile-mismatch",
        "the read-run operation publishes the profile-mismatch refusal it can answer with"
    );
    assert_eq!(example["value"]["status"], 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingestion_and_selected_metadata_publish_the_same_patch_paths() {
    let harness = ContractHarness::create(compiled_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let response = harness
        .get_json("/openapi.json?accessProfile=operator", &claims)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let document = body_json(response).await;
    let items = &document["paths"]["/v1/records/widgets/ingestion-runs/{run_id}/chunks"]["post"]
        ["requestBody"]["content"]["application/json"]["schema"]["properties"]["items"]["items"]
        ["oneOf"];
    let patch = items
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["properties"]["operation"]["const"] == "patch")
        .expect("selected operator can submit patch items");
    let ingestion_patch = &patch["properties"]["patch"];
    let direct = &document["paths"]["/v1/records/widgets/{record_id}"]["patch"]["requestBody"]
        ["content"]["application/json-patch+json"]["schema"];
    assert_eq!(direct, ingestion_patch);
    let response = harness
        .get_json("/v1/registry?accessProfile=operator", &claims)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let metadata = body_json(response).await;
    let operations = metadata["operations"]
        .as_array()
        .expect("metadata operations");
    let operation = |suffix: &str| {
        let id = format!("records.widget.{suffix}");
        operations
            .iter()
            .find(|operation| operation["id"] == id.as_str())
            .expect("selected operation is visible")
    };
    let expected_patch = json!(["label", "payload", "quantity"]);
    assert_eq!(
        [
            &operation("patch")["patchWritableFields"],
            &operation("batch")["patchWritableFields"]
        ],
        [&expected_patch, &expected_patch],
    );
    let expected_create = json!(["jurisdiction", "label", "payload", "quantity"]);
    for suffix in ["create", "batch"] {
        assert_eq!(operation(suffix)["createWritableFields"], expected_create);
    }
    for suffix in ["get", "create"] {
        assert_eq!(operation(suffix)["patchWritableFields"], json!([]));
    }
    assert_eq!(operation("patch")["createWritableFields"], json!([]));
    assert!(operation("patch")["readableFields"]
        .as_array()
        .unwrap()
        .contains(&json!("jurisdiction")));
    let request = &operations
        .iter()
        .find(|operation| operation["id"] == "records.widget.patch")
        .expect("selected operator can patch directly")["request"];
    assert_eq!(&request["schema"], ingestion_patch);
    assert_eq!(
        request["patchOperations"],
        json!(["add", "replace", "remove", "test"])
    );
    let branches = ingestion_patch["items"]["oneOf"]
        .as_array()
        .expect("patch operation branches");
    for branch in branches {
        let operation = branch["properties"]["op"]["const"].as_str().unwrap();
        let paths = branch["properties"]["path"]["enum"].as_array().unwrap();
        assert_eq!(
            paths.contains(&json!("/data/jurisdiction")),
            operation == "test",
            "{operation}"
        );
    }
    let remove = branches
        .iter()
        .find(|branch| branch["properties"]["op"]["const"] == "remove")
        .expect("payload can be removed");
    assert_eq!(
        remove["properties"]["path"]["enum"],
        json!(["/data/payload"])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sdk_preflight_uses_effective_writes_from_live_generated_scope_metadata() {
    use registry_breg_client::{
        BRegBatchBuilder, BRegBatchError, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
        BRegPatchRequest, BRegRecordFormat, BaseRegistryClient, BaseRegistryClientConfig,
        StaticToken,
    };

    let harness = ContractHarness::create(compiled_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let app = harness.app.layer(axum::Extension(claims));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(
            format!("http://{address}").parse().unwrap(),
        )
        .with_token_provider(Arc::new(StaticToken::new("test-bearer").unwrap())),
    )
    .unwrap();
    let metadata = client
        .registry_contract(Some("operator"))
        .await
        .unwrap()
        .value;
    let BRegDirectWrite::Create(create) = metadata
        .select_direct_write("records.widget.create", "operator")
        .unwrap()
    else {
        panic!("direct Create is selected");
    };
    let BRegDirectWrite::Patch(patch) = metadata
        .select_direct_write("records.widget.patch", "operator")
        .unwrap()
    else {
        panic!("direct Patch is selected");
    };
    let batch = metadata.select_batch("widget", "operator").unwrap();
    let created = client
        .create_record(
            &create,
            &BRegCreateRequest::new(serde_json::Map::from_iter([
                ("jurisdiction".to_owned(), json!("zone-a")),
                ("label".to_owned(), json!("metadata-scope")),
                ("quantity".to_owned(), json!(1)),
            ]))
            .unwrap(),
            &BRegIdempotencyKey::parse("metadata-scope-create").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let id = created.value.data.record_id.parse().unwrap();
    let etag = created
        .metadata
        .etag()
        .expect("Create supplies its strong ETag");

    let write = BRegPatchRequest::builder()
        .replace("jurisdiction", json!("zone-a"))
        .unwrap()
        .build()
        .unwrap();
    let batch_error = BRegBatchBuilder::new(&batch).patch(id, etag, &write).err();
    let direct_error = client
        .patch_record(
            &patch,
            id,
            etag,
            &write,
            &BRegIdempotencyKey::parse("metadata-scope-immutable").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap_err();
    assert_eq!(
        (
            matches!(batch_error, Some(BRegBatchError::ItemContractMismatch)),
            direct_error.kind(),
            direct_error.status()
        ),
        (true, "invalid-request", None),
        "both preflights refuse the write before HTTP",
    );

    let test_and_write = BRegPatchRequest::builder()
        .test("jurisdiction", json!("zone-a"))
        .unwrap()
        .replace("label", json!("metadata-scope-updated"))
        .unwrap()
        .build()
        .unwrap();
    assert!(BRegBatchBuilder::new(&batch)
        .patch(id, etag, &test_and_write)
        .is_ok());
    let updated = client
        .patch_record(
            &patch,
            id,
            etag,
            &test_and_write,
            &BRegIdempotencyKey::parse("metadata-scope-test-and-write").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    assert_eq!(updated.value.data.domain_data["jurisdiction"], "zone-a");
    assert_eq!(
        updated.value.data.domain_data["label"],
        "metadata-scope-updated"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immutable_generated_scope_reports_direct_and_batch_patch_paths() {
    let harness = ContractHarness::create(compiled_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let app = harness.app.layer(axum::Extension(claims));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let widgets = format!(
        "http://{}/v1/records/widgets",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let widget = |label: &str| json!({"jurisdiction":"zone-a", "label":label, "quantity":1});
    let created = client
        .post(&widgets)
        .header("idempotency-key", "scope-create")
        .json(&json!({"data":widget("scope-original")}))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let etag = created.headers()["etag"].to_str().unwrap().to_owned();
    let seed = created.json::<Value>().await.unwrap();
    let id = seed["data"]["recordId"].as_str().unwrap();
    let record = format!("{widgets}/{id}");

    // Keep the scope inside the row boundary. Testing it is allowed, writing it is not.
    let patch = |path: &str, value: &str| {
        json!([
            {"op":"test", "path":"/data/jurisdiction", "value":"zone-a"},
            {"op":"replace", "path":path, "value":value}
        ])
    };
    let refused = patch("/data/jurisdiction", "zone-a");
    let direct = client
        .patch(&record)
        .header("content-type", "application/json-patch+json")
        .header("idempotency-key", "scope-direct")
        .header("if-match", &etag)
        .json(&refused);
    let batch = |key: &str, operations: &Value| {
        client
            .post(format!("{widgets}:batch"))
            .header("idempotency-key", key)
            .json(&json!({"items":[
                {"operation":"create", "data":widget("scope-first-item")},
                {"operation":"patch", "recordId":id, "ifMatch":etag, "patch":operations}
            ]}))
    };
    let mut paths = Vec::new();
    for request in [direct, batch("scope-batch", &refused)] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let problem = response.json::<Value>().await.unwrap();
        let wire = problem.to_string();
        for raw in [
            "jurisdiction",
            "zone-a",
            "scope-first-item",
            "scope-original",
            "scope-direct",
            "scope-batch",
            "registrationCode",
            PRINCIPAL,
            id,
            etag.trim_matches('"'),
        ] {
            assert!(!wire.contains(raw), "problem disclosed request data");
        }
        assert_eq!(problem["code"], "request.invalid");
        paths.push(problem["fieldPath"].clone());

        let read = client.get(&record).send().await.unwrap();
        assert_eq!(read.status(), StatusCode::OK);
        assert_eq!(read.headers()["etag"].to_str().unwrap(), etag);
        assert_eq!(read.json::<Value>().await.unwrap()["data"], seed["data"]);
    }

    // Reusing the unique first label also proves the refused batch did not insert it.
    let control = batch("scope-control", &patch("/data/label", "scope-updated"))
        .send()
        .await
        .unwrap();
    assert_eq!(control.status(), StatusCode::OK);
    let result = control.json::<Value>().await.unwrap();
    let updated = &result["results"][1]["record"]["domainData"];
    assert_eq!(updated["jurisdiction"], "zone-a");
    assert_eq!(updated["label"], "scope-updated");
    server.abort();
    assert_eq!(paths, [json!("/1/path"), json!("/items/1/patch/1/path")]);
}

/// The run creation document publishes the count range the service enforces.
/// The run store admits only a positive announced source size, so a schema
/// that admitted zero would advertise a request the service always answers
/// request.invalid, and every announced count crosses the wire as a JSON
/// number, so a schema that admitted a value beyond the JavaScript-safe
/// integer range would advertise counts a downstream client silently rounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_run_schema_publishes_the_enforced_count_range() {
    let harness = ContractHarness::create(compiled_registry()).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let response = harness.get_json("/openapi.json", &claims).await;
    assert_eq!(response.status(), StatusCode::OK);
    let document = body_json(response).await;
    let schema = &document["paths"]["/v1/records/widgets/ingestion-runs"]["post"]["requestBody"]
        ["content"]["application/json"]["schema"];
    let range = json!({
        "type": "integer",
        "minimum": 1,
        "maximum": 9_007_199_254_740_991_u64
    });
    assert_eq!(
        schema["properties"]["inputLength"], range,
        "the published input length is the enforced positive, exactly representable range"
    );
    // The sibling announcement counts carry the same enforced range.
    assert_eq!(schema["properties"]["itemCount"], range);
    assert_eq!(schema["properties"]["chunkCount"], range);
}

/// The static compiled OpenAPI document and the live runtime `/openapi.json`
/// share one ingestion emitter: for the single batch-granted `operator`
/// profile in this contract fixture, their ingestion paths, operations,
/// security, responses, and component schemas match apart from the
/// static `x-registry-accessProfiles` list vs the caller-selected
/// `x-registry-accessProfile`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn static_compiled_openapi_matches_runtime_ingestion_contract() {
    let registry = compiled_registry();
    let static_document: Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get("generated/openapi.json")
            .expect("compiled OpenAPI artifact")
            .bytes,
    )
    .expect("compiled OpenAPI JSON");
    let harness = ContractHarness::create(registry).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");
    let response = harness.get_json("/openapi.json", &claims).await;
    assert_eq!(response.status(), StatusCode::OK);
    let runtime_document = body_json(response).await;

    let static_ingestion: BTreeMap<String, Value> = static_document["paths"]
        .as_object()
        .expect("static paths")
        .iter()
        .filter(|(path, _)| path.contains("/ingestion-runs"))
        .map(|(path, item)| (path.clone(), item.clone()))
        .collect();
    let runtime_ingestion: BTreeMap<String, Value> = runtime_document["paths"]
        .as_object()
        .expect("runtime paths")
        .iter()
        .filter(|(path, _)| path.contains("/ingestion-runs"))
        .map(|(path, item)| {
            let methods = item
                .as_object()
                .expect("runtime path item")
                .iter()
                .map(|(method, op)| {
                    let mut op = op.clone();
                    let map = op.as_object_mut().expect("operation object");
                    let profile = map
                        .remove("x-registry-accessProfile")
                        .expect("runtime x-registry-accessProfile");
                    map.insert("x-registry-accessProfiles".to_owned(), json!([profile]));
                    (method.clone(), op)
                })
                .collect();
            (path.clone(), Value::Object(methods))
        })
        .collect();

    assert_eq!(static_ingestion.len(), 5);
    assert_eq!(static_ingestion, runtime_ingestion);
    let static_schemas = static_document["components"]["schemas"]
        .as_object()
        .expect("static components.schemas");
    let runtime_schemas = runtime_document["components"]["schemas"]
        .as_object()
        .expect("runtime components.schemas");
    for schema_id in [
        "IngestionRun",
        "IngestionChunkReceipt",
        "widget-batch-input",
    ] {
        let static_schema = static_schemas
            .get(schema_id)
            .unwrap_or_else(|| panic!("static OpenAPI missing expected schema {schema_id}"));
        let runtime_schema = runtime_schemas
            .get(schema_id)
            .unwrap_or_else(|| panic!("runtime OpenAPI missing expected schema {schema_id}"));
        assert_eq!(
            static_schema, runtime_schema,
            "static and runtime schema {schema_id} match"
        );
    }
}

/// The catalogue's concealed-404 entries are producible on the operations
/// without a run-scoped path: an authenticated caller the compiled batch
/// route does not authorize, here one missing the row-boundary claim, is
/// concealed on run creation and run listing exactly as it is on the
/// run-scoped operations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_callers_are_concealed_on_run_creation_and_listing() {
    let harness = ContractHarness::create(compiled_registry()).await;
    let unbounded = unbounded_operator_claims(PRINCIPAL);

    let created = harness
        .post_json(
            "/v1/records/widgets/ingestion-runs",
            &unbounded,
            json!({"announce": "never-read"}),
        )
        .await;
    assert_eq!(created.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(created).await["code"],
        "profile.not-authorized",
        "run creation refuses a caller the batch route does not authorize"
    );

    let listed = harness
        .get_json("/v1/records/widgets/ingestion-runs", &unbounded)
        .await;
    assert_eq!(listed.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(listed).await["code"],
        "profile.not-authorized",
        "run listing refuses a caller the batch route does not authorize"
    );
}

/// A chunk whose canonical batch body is exactly the batch byte ceiling is the
/// largest a planner may lawfully produce, and its request envelope carries
/// that body plus the envelope's own members. The transport reader must admit
/// the envelope (the service still enforces the run's own stored bounds) and
/// must keep refusing beyond the reserved envelope allowance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunk_envelopes_within_the_request_ceiling_reach_the_service() {
    let batch_ceiling = registry_breg::compiler::MAX_BATCH_BYTES;
    let harness = ContractHarness::create(fixture_registry(batch_ceiling)).await;
    let claims = operator_claims(PRINCIPAL, "zone-a");

    // One item whose canonical batch body is exactly the batch byte ceiling.
    let item = |padding: usize| {
        json!({
            "operation": "create",
            "data": {
                "jurisdiction": "zone-a",
                "label": "ceiling-probe",
                "quantity": 1,
                "payload": "x".repeat(padding)
            }
        })
    };
    let canonical = |padding: usize| {
        registry_platform_canonical_json::canonicalize_json(&json!({"items":[item(padding)]}))
            .expect("canonical batch body derives")
    };
    let padding = batch_ceiling as usize - canonical(0).len();
    assert_eq!(canonical(padding).len(), batch_ceiling as usize);

    // The raw source input the run announces: one canonical JSON line.
    let mut line = registry_platform_canonical_json::canonicalize_json(&item(padding))
        .expect("canonical item derives");
    line.push(b'\n');
    let input_digest = hex_digest(&line);
    let run = json!({
        "operation": "create",
        "profileId": "operator",
        "packageRevision": registry_breg::postgres::test_package_digest(PACKAGE_REVISION),
        "schemaFingerprint": harness.schema_fingerprint,
        "inputDigest": input_digest,
        "inputLength": line.len(),
        "itemCount": 1,
        "chunkCount": 1,
        "chunkAlgorithmVersion": "greedy-canonical-http-batch-v1",
    });
    let created = harness
        .post_json("/v1/records/widgets/ingestion-runs", &claims, run)
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let run_id = body_json(created).await["run"]["runId"]
        .as_str()
        .expect("run id")
        .to_owned();

    // The envelope: the same items plus the index and the two digests. Its
    // length sits between the batch ceiling and the reserved request ceiling.
    let chunk_digest = hex_digest(&canonical(padding));
    let envelope = |padding: usize| {
        serde_json::to_vec(&json!({
            "chunkIndex": 0,
            "items": [item(padding)],
            "digest": chunk_digest,
            "prefixDigest": input_digest,
        }))
        .expect("chunk envelope encodes")
    };
    let request_ceiling =
        usize::try_from(registry_breg::compiler::INGESTION_CHUNK_REQUEST_CEILING).unwrap();
    assert!(envelope(padding).len() > batch_ceiling as usize);
    assert!(envelope(padding).len() <= request_ceiling);
    let submitted = send(
        &harness.app,
        Method::POST,
        &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
        Some(claims.clone()),
        &[("content-type", "application/json")],
        envelope(padding),
    )
    .await;
    assert_eq!(
        submitted.status(),
        StatusCode::OK,
        "a chunk at the batch byte ceiling reaches the service past its envelope"
    );
    assert_eq!(
        body_json(submitted).await["run"]["status"],
        "complete",
        "the terminal chunk completes the run"
    );

    // One envelope byte beyond the request ceiling is refused before parsing,
    // so the allowance stays bounded.
    let overhead = envelope(0).len() - canonical(0).len();
    let beyond_padding = request_ceiling + 1 - overhead - canonical(0).len();
    let oversized = send(
        &harness.app,
        Method::POST,
        &format!("/v1/records/widgets/ingestion-runs/{run_id}/chunks"),
        Some(claims),
        &[("content-type", "application/json")],
        envelope(beyond_padding),
    )
    .await;
    assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(oversized).await["code"],
        "request.invalid",
        "an envelope beyond the request ceiling is refused before parsing"
    );
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

struct ContractHarness {
    app: axum::Router,
    schema_fingerprint: String,
}

impl ContractHarness {
    async fn create(registry: Arc<registry_breg::CompiledRegistry>) -> Self {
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
                database_id: "ingestion-contract-database",
                label: PACKAGE_REVISION,
            },
        )
        .await
        .expect("active package identity is initialized");
        migration_task.abort();
        let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
        let audit_profile = registry_breg::audit::test_support::capturing(
            AuditProfile::production_from_secret_bytes(vec![0x2d; 32].into())
                .expect("test owns a keyed audit profile"),
        )
        .0;
        let pool = database
            .runtime_config
            .build_pool()
            .expect("bounded runtime pool builds");
        let schema_fingerprint = identity.schema_fingerprint.clone();
        let app = build_router(pool, registry, identity, lock_key, audit_profile);
        Self {
            app,
            schema_fingerprint,
        }
    }

    async fn post_json(
        &self,
        uri: &str,
        claims: &VerifiedRequestClaims,
        body: Value,
    ) -> axum::response::Response {
        send(
            &self.app,
            Method::POST,
            uri,
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&body).expect("request JSON"),
        )
        .await
    }

    async fn get_json(
        &self,
        uri: &str,
        claims: &VerifiedRequestClaims,
    ) -> axum::response::Response {
        send(
            &self.app,
            Method::GET,
            uri,
            Some(claims.clone()),
            &[],
            Vec::new(),
        )
        .await
    }
}

fn build_router(
    pool: registry_breg::postgres::RuntimePool,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    profile: registry_breg::audit::RegistryAudit,
) -> axum::Router {
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x21; 32]), Duration::from_secs(300))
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
        "ingestion-contract-instance",
        lock_key,
        Duration::from_secs(2),
        profile,
    );
    router(Arc::new(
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
    ))
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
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
    // Generous beside the request ceilings: a chunk receipt echoes the batch
    // results of a ceiling-sized item, so the answer is larger than its ask.
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("response body");
    serde_json::from_slice(&bytes).expect("JSON response")
}

fn operator_claims(principal: &str, jurisdiction: &str) -> VerifiedRequestClaims {
    claims_with(
        principal,
        BTreeMap::from([(
            "jurisdiction".to_owned(),
            VerifiedClaimValue::direct_string(jurisdiction).expect("direct claim"),
        )]),
    )
}

/// An authenticated operator carrying no row-boundary claim, so the compiled
/// batch route refuses admission and the handlers answer concealed.
fn unbounded_operator_claims(principal: &str) -> VerifiedRequestClaims {
    claims_with(principal, BTreeMap::new())
}

fn claims_with(
    principal: &str,
    claims: BTreeMap<String, VerifiedClaimValue>,
) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        principal,
        BTreeSet::from(["records:write".to_owned()]),
        Some("case-management".to_owned()),
        claims,
    )
    .expect("verified claims are bounded")
}

/// The compact batch-driven fixture the contract tests build their surface
/// from: one entity whose batch route the operator profile drives, with the
/// label-only reader the concealment proofs stay outside. The batch byte bound
/// is a parameter so one variant can sit at the protocol's highest.
fn fixture_registry(batch_maximum_bytes: u32) -> Arc<registry_breg::CompiledRegistry> {
    let fixture = json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "ingestion-contract-registry", "version": "1", "defaultLanguage": "en",
            "canonicalBaseIri": "https://contract.example.test"
        },
        "recordTypes": {"widget": { "primaryDataset": "test-dataset", "route": "widgets",
            "mutationMode": "mutable", "classification": "public",
            "batch": {"maximumItems": 3, "maximumBytes": batch_maximum_bytes},
            "constraints": [{"type": "unique", "fields": ["label"]}],
            "fields": [
                {"id": "jurisdiction", "type": "string", "maximumLength": 32,
                 "required": true, "classification": "public"},
                {"id": "label", "type": "string", "maximumLength": 128,
                 "required": true, "classification": "public"},
                {"id": "quantity", "type": "int64", "required": true,
                 "classification": "public"},
                {"id": "registration-code", "type": "string", "maximumLength": 24,
                 "classification": "public", "generate": {
                     "type": "sequence", "prefix": "REG-", "minimumDigits": 6,
                     "scope": ["jurisdiction"]
                 }},
                {"id": "payload", "type": "text", "maximumLength": 3_000_000,
                 "required": false, "classification": "public"}
            ]
        }},
        "accessProfiles": {
            "operator": { "default": true, "principalClaim": "registry_principal", "requiredScopes": ["records:write"],
                "requiredPurposes": ["case-management"],
                "permissions": {"records": [{
                    "recordType": "widget", "operations": ["create", "get", "patch", "batch"],
                    "readableFields": ["jurisdiction", "label", "quantity", "payload"],
                    "writableFields": ["jurisdiction", "label", "quantity", "payload"],
                    "rowBoundaries": [
                        {"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}
                    ]
                }]}
            },
            "label-reader": { "principalClaim": "registry_principal", "requiredScopes": "unrestricted",
                "permissions": {"records": [{
                    "recordType": "widget", "operations": ["get", "list"],
                    "readableFields": ["label"],
                    "rowBoundaries": "unrestricted"
                }]}
            }
        }
    });
    let project = parse_project_json(&serde_json::to_vec(&fixture).expect("fixture JSON encodes"))
        .expect("contract fixture parses");
    Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("contract fixture compiles to trusted inventories"),
    )
}

fn compiled_registry() -> Arc<registry_breg::CompiledRegistry> {
    fixture_registry(8192)
}

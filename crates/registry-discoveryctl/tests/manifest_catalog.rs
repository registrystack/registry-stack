// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::header::{HeaderMap, ACCEPT, CONTENT_TYPE};
use axum::routing::get;
use axum::{Json, Router};
use registry_discovery::{load_index, router, Directory, DiscoveryService, INDEX_FILE};
use registry_discovery_profile::MEDIA_TYPE;
use registry_discoveryctl::{package_project, BuildError};
use registry_manifest_core::{
    compile_manifest, render_catalog_with_operations, MetadataManifest, OpenApiSelection,
    METADATA_API_VERSION, METADATA_KIND,
};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SERVICE: &str = "https://data.example.test/services/registry-api";
const EVIDENCE: &str =
    include_str!("../../../products/discovery/fixtures/descriptions/v1/evidence.jsonld");
const DEVELOPMENT: DeclaredPosture = DeclaredPosture {
    posture: Posture::Development,
    source: PostureSource::Flag,
};

// Rendered by registry-manifest render
// products/manifest/profiles/example-multi-dataset/fixtures/metadata.yaml --artifact-format catalog.
const MANIFEST: &str = include_str!("../../../products/discovery/fixtures/manifest-catalog.json");

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

async fn read(base: &str, path: &str, query: &[(&str, &str)]) -> Value {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("{base}{path}"))
        .query(query)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

fn checked_index(bytes: &[u8]) -> Value {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../products/discovery/schemas/index.schema.json"
    ))
    .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let document = serde_json::from_slice(bytes).unwrap();
    assert!(validator.is_valid(&document));
    document
}

#[tokio::test]
async fn rendered_manifest_operations_preserve_source_bytes_without_calling_advertised_urls() {
    const FORMAT: FormatSpec<'static> = FormatSpec {
        kind: METADATA_KIND,
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &[ApiVersion::current(METADATA_API_VERSION)],
            retired_api_versions: &[],
        },
        removed_keys: &[],
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let provider = serve(Router::new().fallback(move || async move {
        counter.fetch_add(1, Ordering::SeqCst);
        axum::http::StatusCode::NOT_FOUND
    }))
    .await;
    let fixture = include_str!(
        "../../../products/manifest/profiles/example-multi-dataset/fixtures/metadata.yaml"
    )
    .replace("https://api.example.test", &provider);
    let manifest = Reader::new("metadata.yaml")
        .decode::<MetadataManifest>(fixture.as_bytes(), &Expect::one(&FORMAT))
        .unwrap()
        .value;
    let compiled = compile_manifest(&manifest).unwrap();
    let source = serde_json::to_vec_pretty(&json!({
        "openapi": "3.1.0",
        "servers": [{"url": format!("{provider}/other")}],
        "paths": {
            "/records/{id}": {"get": {
                "operationId": "lookup", "summary": "Read a public record",
                "parameters": [{"$ref": format!("{provider}/parameters.json")}],
                "responses": {"200": {"description": "response-canary"}}
            }},
            "/archive": {"post": {"operationId": "notSelected"}}
        }
    }))
    .unwrap();
    let catalog = render_catalog_with_operations(
        &compiled,
        [OpenApiSelection {
            service_id: "registry-api",
            openapi: &source,
            operation_ids: &["lookup"],
        }],
    )
    .unwrap();
    let bytes = serde_json::to_vec_pretty(&catalog).unwrap();
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
    let origin = serve(Router::new().route(
        "/catalog.json",
        get(|| async move { ([(CONTENT_TYPE, "application/json")], bytes) }),
    ))
    .await;
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("mappings")).unwrap();
    fs::write(
        root.path().join("origins.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  registry:
    catalogUrl: {origin}/catalog.json
    profile: registry-manifest-catalog/v1
"
        ),
    )
    .unwrap();
    let output = root.path().join("package");
    package_project(root.path(), &output, DEVELOPMENT, None)
        .await
        .unwrap();
    let path = output.join(INDEX_FILE);
    let index = fs::read_to_string(&path).unwrap();
    for omitted in [
        "notSelected",
        "response-canary",
        "parameters.json",
        "/other",
    ] {
        assert!(!index.contains(omitted));
    }
    let directory = Directory::new(load_index(&path).unwrap(), 10, 10).unwrap();
    let service = DiscoveryService::new(directory, 65_536).unwrap();
    let base = serve(router(Arc::new(service), 65_536, Duration::from_secs(5)).unwrap()).await;
    let public = read(&base, "/v1/catalog", &[("serviceId", SERVICE)]).await;
    let record = &public["items"][0];
    assert_eq!(record["endpointUrl"], format!("{provider}/v1"));
    assert_eq!(
        record["endpointDescription"],
        format!("{provider}/openapi.json")
    );
    let id = record["recordId"].as_str().unwrap();
    let operations = read(&base, "/v1/operations", &[("recordId", id)]).await;
    assert_eq!(operations["recordId"], id);
    assert_eq!(operations["originContentDigest"], digest);
    assert_eq!(
        operations["openapiDigest"],
        format!("sha256:{}", hex::encode(Sha256::digest(&source)))
    );
    assert_eq!(
        operations["items"],
        json!([{
            "operationId": "lookup", "method": "GET", "path": "/records/{id}", "summary": "Read a public record"
        }])
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn mixed_catalog_keeps_manifest_records_origin_scoped_and_out_of_evidence() {
    let origins = serve(
        Router::new()
            .route(
                "/evidence",
                get(|| async { ([(CONTENT_TYPE, MEDIA_TYPE)], EVIDENCE) }),
            )
            .route(
                "/first",
                get(|headers: HeaderMap| async move {
                    assert_eq!(headers[ACCEPT], "application/json");
                    ([(CONTENT_TYPE, "application/json")], MANIFEST)
                }),
            )
            .route(
                "/second",
                get(|| async { ([(CONTENT_TYPE, "application/json")], MANIFEST) }),
            )
            .route(
                "/invalid",
                get(|| async {
                    let mut invalid: Value = serde_json::from_str(MANIFEST).unwrap();
                    invalid["data_services"][0]["iri"] = Value::Null;
                    Json(invalid)
                }),
            ),
    )
    .await;
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let output = root.join("package");
    fs::create_dir(root.join("mappings")).unwrap();
    let config = format!(
        "apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  evidence:
    catalogUrl: {origins}/evidence
    profile: registry-discovery-v1
  first:
    catalogUrl: {origins}/first
    profile: registry-manifest-catalog/v1
  second:
    catalogUrl: {origins}/second
    profile: registry-manifest-catalog/v1
"
    );
    fs::write(root.join("origins.yaml"), &config).unwrap();
    package_project(root, &output, DEVELOPMENT, None)
        .await
        .unwrap();
    let index = output.join(INDEX_FILE);
    let bytes = fs::read(&index).unwrap();
    let check = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_discoveryctl"))
            .args(["check", "--posture", "development", "--index"])
            .arg(&index)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let report: Value = serde_json::from_str(&check(&["--format", "json"])).unwrap();
    assert_eq!(report["index"]["services"], 3);
    assert!(check(&[]).contains("origins=3 services=3 mappings=0"));
    let document = checked_index(&bytes);
    assert!(document.get("operationSets").is_none());
    assert!(document["origins"][0].get("manifest").is_none());
    for omitted in ["beneficial-ownership", "downloads.example.test"] {
        assert!(MANIFEST.contains(omitted));
        assert!(!std::str::from_utf8(&bytes).unwrap().contains(omitted));
    }
    let directory = Directory::new(load_index(&index).unwrap(), 10, 10).unwrap();
    let service = DiscoveryService::new(directory, 65_536).unwrap();
    let base = serve(router(Arc::new(service), 65_536, Duration::from_secs(5)).unwrap()).await;

    let evidence = read(&base, "/v1/services", &[]).await;
    assert_eq!(evidence["items"].as_array().unwrap().len(), 1);
    assert_eq!(evidence["items"][0]["serviceKind"], "evidence");
    let catalog = read(&base, "/v1/catalog", &[]).await;
    let items = catalog["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert!(items.contains(&evidence["items"][0]));
    assert!(catalog["catalogRevision"].is_string());

    let filtered = read(&base, "/v1/catalog", &[("serviceId", SERVICE)]).await;
    assert_eq!(filtered["catalogRevision"], catalog["catalogRevision"]);
    let records = filtered["items"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert_ne!(records[0]["recordId"], records[1]["recordId"]);
    let digest = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(MANIFEST.as_bytes()))
    );
    let participants = read(&base, "/v1/participants", &[]).await;
    assert_eq!(participants["catalogRevision"], catalog["catalogRevision"]);
    assert_eq!(participants["builtAt"], document["builtAt"]);
    assert_eq!(catalog["builtAt"], document["builtAt"]);
    assert_eq!(participants["items"].as_array().unwrap().len(), 2);
    for origin in ["first", "second"] {
        let record = records
            .iter()
            .find(|item| item["originId"] == origin)
            .unwrap();
        assert!(items.contains(record));
        assert!(record["originFetchedAt"].is_string());
        let id = record["recordId"].as_str().unwrap();
        assert_eq!(
            *record,
            json!({
                "serviceKind": "data-service", "recordId": id, "serviceId": SERVICE,
                "title": "Registry API", "description": "API serving both master datasets.",
                "publisher": "Example Registry Authority",
                "participantId": "https://data.example.test",
                "endpointUrl": "https://api.example.test/v1",
                "endpointDescription": "https://api.example.test/openapi.json",
                "conformsTo": [],
                "originId": origin, "originUrl": format!("{origins}/{origin}"),
                "originContentDigest": digest, "originFetchedAt": record["originFetchedAt"]
            })
        );
        let exact = read(&base, "/v1/catalog", &[("recordId", id)]).await;
        assert_eq!(exact["items"], json!([record]));
        let participant = participants["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["originId"] == origin)
            .unwrap();
        assert_eq!(participant["publisher"], record["publisher"]);
        assert_eq!(participant["participantId"], record["participantId"]);
        assert_eq!(participant["originContentDigest"], digest);
        assert_eq!(participant["originFetchedAt"], record["originFetchedAt"]);
        assert_eq!(participant["originUrl"], record["originUrl"]);
        assert_eq!(participant["serviceCount"], 1);
        let operations = read(&base, "/v1/operations", &[("recordId", id)]).await;
        assert_eq!(operations["builtAt"], document["builtAt"]);
        assert!(operations.get("openapiDigest").is_none());
        assert_eq!(operations["items"], json!([]));
    }

    let export = read(&base, "/v1/catalog.jsonld", &[("serviceId", SERVICE)]).await;
    assert_eq!(export["dcat:version"], catalog["catalogRevision"]);
    for (i, row) in records.iter().enumerate() {
        let api = &export["dcat:service"][i];
        let record = &export["dcat:record"][i];
        assert_eq!(api["dct:identifier"], SERVICE);
        assert_eq!(record["dct:source"]["@id"], row["originUrl"]);
        assert_eq!(api["dcat:endpointURL"]["@id"], row["endpointUrl"]);
        assert_eq!(record["dct:identifier"], row["recordId"]);
        assert_eq!(record["foaf:primaryTopic"]["@id"], api["@id"]);
    }
    assert_ne!(
        export["dcat:service"][0]["@id"],
        export["dcat:service"][1]["@id"]
    );
    let sums = fs::read(output.join("SHA256SUMS")).unwrap();
    fs::write(
        root.join("origins.yaml"),
        config.replace("/second", "/invalid"),
    )
    .unwrap();
    let result = package_project(root, &output, DEVELOPMENT, None).await;
    assert!(matches!(result, Err(BuildError::Description)), "{result:?}");
    assert_eq!(fs::read(index).unwrap(), bytes);
    assert_eq!(fs::read(output.join("SHA256SUMS")).unwrap(), sums);
}

#[tokio::test]
async fn manifest_operations_are_bound_to_the_selected_record_and_empty_origins_survive() {
    let mut catalog: Value = serde_json::from_str(MANIFEST).unwrap();
    let mut empty = catalog.clone();
    empty.as_object_mut().unwrap().remove("data_services");
    let openapi_digest = format!("sha256:{}", "3".repeat(64));
    let service = &mut catalog["data_services"][0];
    service["openapi_digest"] = json!(openapi_digest);
    service["operations"] = json!([
        {"operation_id": "lookup", "method": "GET", "path": "/events/{id}", "summary": "Read an event"},
        {"operation_id": "count", "method": "HEAD", "path": "/events"}
    ]);
    // Operation IDs belong to a service. Another endpoint can use the same ID.
    let mut other = service.clone();
    other["id"] = json!("other");
    other["iri"] = json!("https://data.example.test/services/other");
    other["endpoint_url"] = json!("https://api.example.test/v2");
    other["openapi_digest"] = json!(format!("sha256:{}", "6".repeat(64)));
    other["operations"] = json!([{"operation_id": "lookup", "method": "POST", "path": "/other"}]);
    catalog["data_services"].as_array_mut().unwrap().push(other);
    let mut invalid = catalog.clone();
    invalid["data_services"][0]["operations"][0]["method"] = json!("bad");
    // Insignificant whitespace still belongs to the exact publication digest.
    let mut published = serde_json::to_vec(&catalog).unwrap();
    published.resize(registry_discovery_profile::MAX_DESCRIPTION_BYTES, b' ');
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&published)));
    let origins = serve(
        Router::new()
            .route("/empty", get(|| async move { Json(empty) }))
            .route(
                "/published",
                get(|| async move { ([(CONTENT_TYPE, "application/json")], published) }),
            )
            .route("/invalid", get(|| async move { Json(invalid) }))
            .route(
                "/oversized",
                get(|| async {
                    (
                        [(CONTENT_TYPE, "application/json")],
                        " ".repeat(registry_discovery_profile::MAX_DESCRIPTION_BYTES + 1),
                    )
                }),
            ),
    )
    .await;
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    let output = root.join("package");
    fs::create_dir(root.join("mappings")).unwrap();
    let config = format!(
        "apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  empty:
    catalogUrl: {origins}/empty
    profile: registry-manifest-catalog/v1
  published:
    catalogUrl: {origins}/published
    profile: registry-manifest-catalog/v1
"
    );
    fs::write(root.join("origins.yaml"), &config).unwrap();
    package_project(root, &output, DEVELOPMENT, None)
        .await
        .unwrap();
    let index = output.join(INDEX_FILE);
    let bytes = fs::read(&index).unwrap();
    let document = checked_index(&bytes);
    assert_eq!(
        document["origins"][0]["manifest"]["participantId"],
        "https://data.example.test"
    );
    let sets = document["operationSets"].as_array().unwrap();
    assert_eq!(sets.len(), 2);
    assert!(sets[0]["recordId"].as_str().unwrap() < sets[1]["recordId"].as_str().unwrap());
    let directory = Directory::new(load_index(&index).unwrap(), 10, 10).unwrap();
    let service = DiscoveryService::new(directory, 65_536).unwrap();
    let base = serve(router(Arc::new(service), 65_536, Duration::from_secs(5)).unwrap()).await;
    let participants = read(&base, "/v1/participants", &[]).await;
    let rows = participants["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let empty = rows.iter().find(|row| row["originId"] == "empty").unwrap();
    assert_eq!(empty["serviceCount"], 0);
    assert_eq!(empty["publisher"], "Example Registry Authority");
    assert_eq!(
        empty["originFetchedAt"],
        document["origins"][0]["fetchedAt"]
    );
    let participant_id = empty["participantId"].as_str().unwrap();
    let query = [
        ("participantId", participant_id),
        ("originId", "published"),
        ("serviceId", SERVICE),
    ];
    let catalog = read(&base, "/v1/catalog", &query).await;
    assert_eq!(catalog["catalogRevision"], participants["catalogRevision"]);
    assert_eq!(catalog["builtAt"], document["builtAt"]);
    assert_eq!(catalog["items"].as_array().unwrap().len(), 1);
    let record = &catalog["items"][0];
    assert_eq!(record["originContentDigest"], digest);
    let id = record["recordId"].as_str().unwrap();
    let operations = read(&base, "/v1/operations", &[("recordId", id)]).await;
    assert_eq!(
        operations,
        json!({
            "builtAt": document["builtAt"],
            "catalogRevision": catalog["catalogRevision"], "recordId": id, "serviceId": SERVICE,
            "originContentDigest": digest, "openapiDigest": openapi_digest,
            "items": [
                {"operationId": "count", "method": "HEAD", "path": "/events"},
                {"operationId": "lookup", "method": "GET", "path": "/events/{id}", "summary": "Read an event"}
            ]
        })
    );
    let export = read(&base, "/v1/catalog.jsonld", &query).await;
    assert!(!export.to_string().contains("lookup"));
    let checksums = fs::read(output.join("SHA256SUMS")).unwrap();
    for path in ["/invalid", "/oversized"] {
        fs::write(
            root.join("origins.yaml"),
            config.replace("/published", path),
        )
        .unwrap();
        let error = package_project(root, &output, DEVELOPMENT, None)
            .await
            .unwrap_err();
        assert!(matches!(
            (path, error),
            ("/invalid", BuildError::Description) | ("/oversized", BuildError::Fetch)
        ));
        assert_eq!(fs::read(&index).unwrap(), bytes);
        assert_eq!(fs::read(output.join("SHA256SUMS")).unwrap(), checksums);
    }
}

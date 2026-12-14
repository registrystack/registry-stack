// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::http::header::{HeaderMap, ACCEPT, CONTENT_TYPE};
use axum::routing::get;
use axum::{Json, Router};
use registry_discovery::{load_index, router, Directory, DiscoveryService, INDEX_FILE};
use registry_discovery_profile::MEDIA_TYPE;
use registry_discoveryctl::{package_project, BuildError};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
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
    let schema: Value = serde_json::from_str(include_str!(
        "../../../products/discovery/schemas/index.schema.json"
    ))
    .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(validator.is_valid(&document));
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

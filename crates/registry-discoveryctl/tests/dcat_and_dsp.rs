// SPDX-License-Identifier: Apache-2.0
//! End-to-end integration tests for public DCAT 3 JSON-LD and Eclipse DSP 2025-1
//! catalog consumption, approved OpenAPI contract extraction, and dataset lookup.

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path as AxumPath, Query};
use axum::http::header::{CONTENT_TYPE, LINK, LOCATION};
use axum::http::{HeaderMap, Response, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use registry_discovery::{
    parse_index, DataServiceKind, Directory, OriginKind, DSP_CONFORMS_TO, INDEX_FILE,
};
use registry_discoveryctl::{fetch_dsp_dataset, package_project_at, BuildError, DspOriginConfig};
use registry_manifest_core::{compile_manifest, render_base_dcat, MetadataManifest};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use serde_json::{json, Value};
use tempfile::TempDir;
use time::macros::datetime;

const DEVELOPMENT: DeclaredPosture = DeclaredPosture {
    posture: Posture::Development,
    source: PostureSource::Flag,
};

const DSP_CONTEXT: &str = "https://w3id.org/dspace/2025/1/context.jsonld";

async fn serve(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("loopback listener");
    let address = listener.local_addr().expect("listener address");
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("test server");
    });
    (format!("http://{address}"), task)
}

fn project_dir(origins_yaml: &str) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join("origins.yaml"), origins_yaml).expect("origins.yaml");
    fs::create_dir(dir.path().join("mappings")).expect("mappings dir");
    dir
}

fn json_response(status: StatusCode, content_type: &'static str, body: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .body(Body::from(serde_json::to_vec(&body).expect("json body")))
        .expect("response")
}

fn version_response(path: &str, version: &str) -> Value {
    json!({
        "protocolVersions": [{
            "version": version,
            "path": path,
            "binding": "HTTPS"
        }]
    })
}

fn sample_offer(id: &str) -> Value {
    json!({
        "@id": id,
        "@type": "Offer",
        "permission": [{
            "action": "use"
        }]
    })
}

fn sample_openapi(server_url: &str, include_operation_id: bool, summary: &str) -> Value {
    let mut op = json!({
        "summary": summary,
        "responses": {
            "200": { "description": "ok" }
        }
    });
    if include_operation_id {
        op["operationId"] = json!("getRecord");
    }
    json!({
        "openapi": "3.1.0",
        "info": { "title": "Public API", "version": "1.0.0" },
        "servers": [{ "url": server_url }],
        "paths": {
            "/records/{id}": {
                "get": op
            }
        }
    })
}

#[tokio::test]
async fn dcat_independent_catalog_without_manifest_participant_id_or_description() {
    let main_catalog = json!({
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/",
            "foaf": "http://xmlns.com/foaf/0.1/"
        },
        "@id": "https://portal.example/catalog",
        "@type": "dcat:Catalog",
        "dct:title": {"@value": "Portail Public", "@language": "fr"},
        "dct:publisher": {
            "@id": "https://portal.example/org",
            "@type": "foaf:Agent",
            "foaf:name": {"@value": "Agence Publique", "@language": "fr"}
        },
        "dcat:service": [{
            "@id": "https://portal.example/services/civil",
            "@type": "dcat:DataService",
            "dct:title": {"@value": "Registre Civil", "@language": "fr"},
            "dcat:endpointURL": {"@id": "https://portal.example/api"},
            "dct:conformsTo": [{"@id": "https://portal.example/profiles/v1"}],
            "dcat:servesDataset": [{
                "@id": "https://portal.example/datasets/births",
                "@type": "dcat:Dataset",
                "dct:title": {"@value": "Naissances", "@language": "fr"}
            }]
        }]
    });
    let empty_catalog = json!({
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/",
            "foaf": "http://xmlns.com/foaf/0.1/"
        },
        "@id": "https://empty.example/catalog",
        "@type": "dcat:Catalog",
        "dct:title": "Empty Portal",
        "dct:publisher": {
            "@type": "foaf:Agent",
            "foaf:name": "Empty Office"
        }
    });
    let app =
        Router::new()
            .route(
                "/main.jsonld",
                get(move || {
                    let body = main_catalog.clone();
                    async move {
                        json_response(StatusCode::OK, "application/ld+json; charset=utf-8", body)
                    }
                }),
            )
            .route(
                "/empty.jsonld",
                get(move || {
                    let body = empty_catalog.clone();
                    async move { json_response(StatusCode::OK, "application/json", body) }
                }),
            );
    let (base, server) = serve(app).await;
    let project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  empty-dcat:
    catalogUrl: {base}/empty.jsonld
    profile: dcat-jsonld
  main-dcat:
    catalogUrl: {base}/main.jsonld
    profile: dcat-jsonld
"#
    ));
    let output = project.path().join("package");
    let packaged = package_project_at(
        project.path(),
        &output,
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("independent DCAT packages");
    server.abort();

    let index = parse_index(&fs::read(output.join(INDEX_FILE)).unwrap()).unwrap();
    assert_eq!(index, packaged.index);
    assert_eq!(index.origins.len(), 2);
    assert_eq!(index.data_services.len(), 1);
    let svc = &index.data_services[0];
    assert_eq!(svc.service_kind, DataServiceKind::DataService);
    assert_eq!(svc.title, "Registre Civil");
    assert_eq!(svc.title_language.as_deref(), Some("fr"));
    assert_eq!(svc.description, None);
    assert_eq!(svc.participant_id, None);
    assert_eq!(svc.publisher.as_deref(), Some("Agence Publique"));
    assert_eq!(svc.publisher_language.as_deref(), Some("fr"));
    assert_eq!(svc.serves_datasets.len(), 1);
    assert_eq!(
        svc.serves_datasets[0].id,
        "https://portal.example/datasets/births"
    );

    let directory = Directory::new(index, 100, 10).unwrap();
    let participants = directory.participants("").unwrap();
    assert_eq!(participants.items.len(), 2);
    assert_eq!(participants.items[0].origin_id, "empty-dcat");
    assert_eq!(participants.items[0].source_kind, OriginKind::Dcat);
    assert_eq!(participants.items[0].service_count, 0);
    assert_eq!(participants.items[0].participant_id, None);
    // Absent participantId never matches a participantId filter.
    assert!(directory
        .participants("participantId=Agence")
        .unwrap()
        .items
        .is_empty());
    assert!(directory
        .search_catalog("participantId=urn:any")
        .unwrap()
        .items
        .is_empty());

    let exported = serde_json::to_value(directory.search_catalog("").unwrap().to_dcat()).unwrap();
    let graph = exported["@graph"].as_array().unwrap();
    assert_eq!(graph.len(), 2);
    assert_eq!(graph[0]["@type"], "dcat:Catalog");
    assert!(graph[0]["dcat:record"][0]["dct:source"]
        .get("prov:wasAttributedTo")
        .is_none());
    assert_eq!(
        graph[1]["@graph"][0]["@id"],
        "https://portal.example/services/civil"
    );
    assert_eq!(
        graph[1]["@graph"][0]["dct:title"],
        json!({"@value": "Registre Civil", "@language": "fr"})
    );
}

#[tokio::test]
async fn dcat_equivalent_serializations_produce_identical_catalog_revision() {
    let compact = json!({
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/"
        },
        "@id": "https://equiv.example/catalog",
        "@type": "dcat:Catalog",
        "dcat:service": [{
            "@id": "https://equiv.example/service/1",
            "@type": "dcat:DataService",
            "dct:title": "Equiv Service",
            "dcat:endpointURL": {"@id": "https://equiv.example/api"}
        }]
    });
    let expanded_graph = json!({
        "@graph": [
            {
                "@id": "https://equiv.example/catalog",
                "@type": ["http://www.w3.org/ns/dcat#Catalog"],
                "http://www.w3.org/ns/dcat#service": [{"@id": "https://equiv.example/service/1"}]
            },
            {
                "@id": "https://equiv.example/service/1",
                "@type": ["http://www.w3.org/ns/dcat#DataService"],
                "http://purl.org/dc/terms/title": [{"@value": "Equiv Service"}],
                "http://www.w3.org/ns/dcat#endpointURL": [{"@id": "https://equiv.example/api"}]
            }
        ]
    });
    let variant = Arc::new(AtomicUsize::new(0));
    let variant_for_route = Arc::clone(&variant);
    let app = Router::new().route(
        "/catalog.jsonld",
        get(move || {
            let body = if variant_for_route.load(Ordering::SeqCst) == 0 {
                compact.clone()
            } else {
                expanded_graph.clone()
            };
            async move { json_response(StatusCode::OK, "application/ld+json", body) }
        }),
    );
    let (base, server) = serve(app).await;

    let mut revisions = Vec::new();
    let mut digests = Vec::new();
    for which in [0usize, 1] {
        variant.store(which, Ordering::SeqCst);
        let project = project_dir(&format!(
            r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  equiv:
    catalogUrl: {base}/catalog.jsonld
    profile: dcat-jsonld
"#
        ));
        let pkg = package_project_at(
            project.path(),
            &project.path().join("pkg"),
            DEVELOPMENT,
            None,
            datetime!(2026-08-14 00:00:00 UTC),
        )
        .await
        .expect("equivalent DCAT packages");
        revisions.push(pkg.index.catalog_revision);
        digests.push(pkg.index.origins[0].content_digest.clone());
    }
    server.abort();
    assert_ne!(digests[0], digests[1]);
    assert_eq!(revisions[0], revisions[1]);
}

#[tokio::test]
async fn dcat_manifest_rendered_catalog_packages_cleanly_through_standards_consumer() {
    let manifest: MetadataManifest = serde_json::from_value(json!({
        "apiVersion": "id.registrystack.org/formats/manifest/metadata/v1",
        "kind": "ManifestMetadata",
        "catalog": {
            "id": "civil-cat",
            "title": "Civil Catalog",
            "publisher": { "name": "Civil Registry Authority" },
            "baseUrl": "https://civil.example.org"
        },
        "datasets": [{
            "id": "births",
            "title": "Births"
        }],
        "codelists": [],
        "dataServices": [{
            "id": "lookup-api",
            "title": "Civil Lookup API",
            "endpointUrl": "https://civil.example.org/api",
            "conformsTo": "https://civil.example.org/profiles/lookup-v1",
            "servesDatasets": ["births"]
        }]
    }))
    .expect("manifest parses");
    let compiled = compile_manifest(&manifest).expect("manifest compiles");
    let rendered = render_base_dcat(&compiled);

    let app = Router::new().route(
        "/metadata/dcat.jsonld",
        get(move || {
            let body = rendered.clone();
            async move { json_response(StatusCode::OK, "application/ld+json", body) }
        }),
    );
    let (base, server) = serve(app).await;
    let project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  manifest-dcat:
    catalogUrl: {base}/metadata/dcat.jsonld
    profile: dcat-jsonld
"#
    ));
    let pkg = package_project_at(
        project.path(),
        &project.path().join("pkg"),
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("Manifest-rendered DCAT packages cleanly");
    server.abort();

    assert_eq!(pkg.index.data_services.len(), 1);
    let svc = &pkg.index.data_services[0];
    assert_eq!(svc.title, "Civil Lookup API");
    assert_eq!(svc.description, None);
    assert_eq!(svc.participant_id, None);
    assert_eq!(svc.publisher.as_deref(), Some("Civil Registry Authority"));
    assert_eq!(
        svc.endpoint_url.as_deref(),
        Some("https://civil.example.org/api")
    );
    assert_eq!(svc.serves_datasets.len(), 1);
}

#[test]
fn evidence_dcat_excerpt_matches_the_public_signed_operation() {
    let products = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products");
    let original =
        fs::read(products.join("evidence/generated/registry-evidence.openapi.json")).unwrap();
    let selected = registry_manifest_core::openapi::select_public_openapi(
        &original,
        &["createEvidence"],
        Some("https://evidence.example.org"),
    )
    .unwrap();
    let file =
        products.join("discovery/examples/evidence-dcat/public/create-evidence.openapi.json");
    let excerpt: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    assert_eq!(excerpt["openapi"], selected["openapi"]);
    assert_eq!(excerpt["servers"], selected["servers"]);
    assert_eq!(
        excerpt["components"]["securitySchemes"],
        selected["components"]["securitySchemes"]
    );
    let operation = &selected["paths"]["/v1/evidence"]["post"];
    let advertised = &excerpt["paths"]["/v1/evidence"]["post"];
    assert_eq!(advertised["operationId"], operation["operationId"]);
    assert_eq!(advertised["security"], operation["security"]);
    assert_eq!(
        advertised["requestBody"]["required"],
        operation["requestBody"]["required"]
    );
    assert_eq!(
        operation["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/EvidenceRequest"
    );
    assert_eq!(
        operation["responses"]["200"]["content"]["application/jose+json"]["schema"]["$ref"],
        "#/components/schemas/FlattenedJws"
    );
    assert_eq!(
        advertised["requestBody"]["content"],
        json!({"application/json": {}})
    );
    assert_eq!(
        advertised["responses"]["200"]["content"],
        json!({"application/jose+json": {}})
    );
}

#[tokio::test]
async fn evidence_dcat_contract_requires_approval_and_keeps_native_resolution_separate() {
    use registry_discovery::{EvidenceTypeResolveRequest, ServiceFilters};

    const CONTRACT: &str = "https://evidence.example.org/public/create-evidence.openapi.json";
    const JURISDICTION: &str = "https://publications.europa.eu/resource/authority/territory/DEU";
    let discovery =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/discovery");
    let example = discovery.join("examples/evidence-dcat/public");
    let catalog = fs::read(example.join("catalog.jsonld")).unwrap();
    let contract = fs::read(example.join("create-evidence.openapi.json")).unwrap();
    let native = fs::read(discovery.join("fixtures/descriptions/v1/evidence.jsonld")).unwrap();
    let app = Router::new()
        .route(
            "/public/catalog.jsonld",
            get(move || async move { ([(CONTENT_TYPE, "application/ld+json")], catalog) }),
        )
        .route(
            "/catalog.jsonld",
            get(move || async move {
                (
                    [(CONTENT_TYPE, registry_discovery_profile::MEDIA_TYPE)],
                    native,
                )
            }),
        );
    let (base, server) = serve(app).await;
    let origins = format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  native:
    catalogUrl: {base}/catalog.jsonld
    profile: registry-discovery-v1
  public:
    catalogUrl: {base}/public/catalog.jsonld
    profile: dcat-jsonld
"#
    );
    let project = project_dir(&origins);
    let root = project.path();
    let mapping =
        include_str!("../../../products/discovery/fixtures/project/mappings/adult-status.yaml")
            .replace("urn:example:jurisdiction", JURISDICTION);
    fs::write(root.join("mappings/adult-status.yaml"), mapping).unwrap();
    let file = root.join("create-evidence.openapi.json");
    fs::write(&file, &contract).unwrap();
    let build = |name: &str| {
        let output = root.join(name);
        async move {
            let package = package_project_at(
                root,
                &output,
                DEVELOPMENT,
                None,
                datetime!(2026-08-14 00:00:00 UTC),
            )
            .await
            .unwrap();
            Directory::new(package.index, 100, 10).unwrap()
        }
    };
    let listed = build("listed").await;
    let service = &listed.index().data_services[0];
    assert_eq!(service.origin_id, "public");
    assert_eq!(service.origin_url, format!("{base}/public/catalog.jsonld"));
    assert_eq!(service.endpoint_description.as_deref(), Some(CONTRACT));
    let query = format!("recordId={}", service.record_id);
    let unapproved = listed.operations(&query).unwrap().unwrap();
    assert!(unapproved.items.is_empty());
    assert!(unapproved.openapi_digest.is_none());

    let approval = format!(
        "    contracts:\n      - url: {CONTRACT}\n        contractFile: create-evidence.openapi.json\n"
    );
    fs::write(root.join("origins.yaml"), origins + &approval).unwrap();
    let approved = build("approved").await;
    let operations = approved.operations(&query).unwrap().unwrap();
    assert_eq!(operations.contract_url, Some(CONTRACT));
    assert_eq!(
        operations.openapi_digest.unwrap(),
        registry_manifest_core::sha256_uri(&contract)
    );
    assert_eq!(operations.items.len(), 1);
    let operation = &operations.items[0];
    assert_eq!(operation.operation_id.as_deref(), Some("createEvidence"));
    assert_eq!(operation.method, "POST");
    assert_eq!(operation.path, "/v1/evidence");

    // Even byte-only drift at the same URL must be visible before activation.
    let mut changed = contract;
    changed.push(b'\n');
    fs::write(&file, changed).unwrap();
    let revised = build("revised").await;
    server.abort();
    let update = revised.operations(&query).unwrap().unwrap();
    assert_eq!(operations.items, update.items);
    assert_ne!(
        operations.openapi_digest.unwrap(),
        update.openapi_digest.unwrap()
    );
    assert_ne!(operations.catalog_revision, update.catalog_revision);
    assert_eq!(
        operations.origin_content_digest,
        update.origin_content_digest
    );

    for directory in [&listed, &approved, &revised] {
        let export = directory
            .search_catalog("serviceKind=data-service")
            .unwrap();
        let snapshot = serde_json::to_string(&export.to_dcat()).unwrap();
        assert!(!snapshot.contains("createEvidence"));
        assert!(!snapshot.contains("operationId"));
        // An observation has no default-graph provider links to re-index.
        let observed = registry_manifest_core::dcat_reader::parse_dcat_catalog(
            snapshot.as_bytes(),
            "https://directory.example/v1/catalog.jsonld",
        )
        .unwrap();
        assert!(observed.services.is_empty());
        assert_eq!(
            directory
                .search_catalog("serviceId=urn:example:service:evidence")
                .unwrap()
                .items
                .len(),
            2
        );
        let resolved = directory
            .resolve_evidence_types(&EvidenceTypeResolveRequest {
                requirement_id: "urn:example:requirement:adult-status".into(),
                jurisdiction: Some(JURISDICTION.into()),
            })
            .unwrap();
        assert_eq!(resolved.alternatives.len(), 1);
        let matches = directory
            .search_services(&ServiceFilters {
                jurisdiction: vec![JURISDICTION.into()],
                evidence_type: resolved.alternatives[0].evidence_type_ids.clone(),
                ..ServiceFilters::default()
            })
            .unwrap();
        assert_eq!(matches.items.len(), 1);
        let evidence = &matches.items[0];
        assert_eq!(evidence.origin_id, "native");
        assert_eq!(evidence.service_id, service.service_id);
        assert_eq!(evidence.title, service.title);
        assert_eq!(Some(&evidence.description), service.description.as_ref());
        assert_eq!(Some(&evidence.endpoint_url), service.endpoint_url.as_ref());
        assert_ne!(evidence.record_id, service.record_id);
        assert!(directory
            .operations(&format!("recordId={}", evidence.record_id))
            .unwrap()
            .unwrap()
            .items
            .is_empty());
    }
}

#[tokio::test]
async fn dcat_approved_https_and_local_file_contracts_and_unapproved_not_fetched() {
    let unapproved_hits = Arc::new(AtomicUsize::new(0));
    let https_hits = Arc::new(AtomicUsize::new(0));
    let summary_state = Arc::new(std::sync::Mutex::new("Read record v1".to_owned()));

    let unapproved_hits_route = Arc::clone(&unapproved_hits);
    let https_hits_route = Arc::clone(&https_hits);
    let summary_route = Arc::clone(&summary_state);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let https_contract_url = format!("{base}/approved.openapi.json");
    let local_contract_url = "https://local-api.example/openapi.json";
    let unapproved_url = format!("{base}/unapproved.openapi.json");

    let catalog = json!({
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/"
        },
        "@id": format!("{base}/catalog.jsonld"),
        "@type": "dcat:Catalog",
        "dcat:service": [
            {
                "@id": "https://svc-a.example/api-service",
                "@type": "dcat:DataService",
                "dct:title": "Service A",
                "dcat:endpointURL": {"@id": "https://svc-a.example/api"},
                "dcat:endpointDescription": {"@id": &https_contract_url}
            },
            {
                "@id": "https://svc-b.example/api-service",
                "@type": "dcat:DataService",
                "dct:title": "Service B",
                "dcat:endpointURL": {"@id": "https://local-api.example/api"},
                "dcat:endpointDescription": {"@id": local_contract_url}
            },
            {
                "@id": "https://svc-c.example/api-service",
                "@type": "dcat:DataService",
                "dct:title": "Service C",
                "dcat:endpointURL": {"@id": "https://svc-c.example/api"},
                "dcat:endpointDescription": {"@id": &unapproved_url}
            }
        ]
    });

    let app = Router::new()
        .route(
            "/catalog.jsonld",
            get(move || {
                let body = catalog.clone();
                async move { json_response(StatusCode::OK, "application/ld+json", body) }
            }),
        )
        .route(
            "/approved.openapi.json",
            get(move || {
                let hits = Arc::clone(&https_hits_route);
                let summary = Arc::clone(&summary_route);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let text = summary.lock().unwrap().clone();
                    json_response(
                        StatusCode::OK,
                        "application/openapi+json",
                        sample_openapi("https://svc-a.example/api", false, &text),
                    )
                }
            }),
        )
        .route(
            "/unapproved.openapi.json",
            get(move || {
                let hits = Arc::clone(&unapproved_hits_route);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    json_response(
                        StatusCode::OK,
                        "application/json",
                        sample_openapi("https://svc-c.example/api", true, "Must never be fetched"),
                    )
                }
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  apis:
    catalogUrl: {base}/catalog.jsonld
    profile: dcat-jsonld
    contracts:
      - url: {https_contract_url}
      - url: {local_contract_url}
        contractFile: contracts/local.openapi.json
"#
    ));
    fs::create_dir(project.path().join("contracts")).unwrap();
    fs::write(
        project.path().join("contracts/local.openapi.json"),
        serde_json::to_vec(&sample_openapi(
            "https://local-api.example/api",
            true,
            "Local contract op",
        ))
        .unwrap(),
    )
    .unwrap();

    let first = package_project_at(
        project.path(),
        &project.path().join("pkg-1"),
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("approved contracts package");

    assert_eq!(unapproved_hits.load(Ordering::SeqCst), 0);
    assert_eq!(https_hits.load(Ordering::SeqCst), 1);
    assert_eq!(first.index.operation_sets.len(), 2);

    // Service A's operation has absent operationId preserved cleanly.
    let dir = Directory::new(first.index.clone(), 100, 10).unwrap();
    let svc_a = first
        .index
        .data_services
        .iter()
        .find(|s| s.service_id == "https://svc-a.example/api-service")
        .unwrap();
    let ops_a = dir
        .operations(&format!("recordId={}", svc_a.record_id))
        .unwrap()
        .unwrap();
    assert_eq!(ops_a.contract_url, Some(https_contract_url.as_str()));
    assert_eq!(ops_a.items.len(), 1);
    assert_eq!(ops_a.items[0].operation_id, None);
    assert_eq!(ops_a.items[0].method, "GET");
    assert_eq!(ops_a.items[0].path, "/records/{id}");

    // Service C's unapproved endpointDescription has zero extracted operations.
    let svc_c = first
        .index
        .data_services
        .iter()
        .find(|s| s.service_id == "https://svc-c.example/api-service")
        .unwrap();
    let ops_c = dir
        .operations(&format!("recordId={}", svc_c.record_id))
        .unwrap()
        .unwrap();
    assert!(ops_c.items.is_empty());
    assert!(ops_c.contract_url.is_none());
    assert!(ops_c.openapi_digest.is_none());

    // Changing ONLY the approved OpenAPI contract invalidates catalog_revision & package_digest.
    *summary_state.lock().unwrap() = "Read record v2".to_owned();
    let second = package_project_at(
        project.path(),
        &project.path().join("pkg-2"),
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("updated contract packages");
    assert_ne!(first.index.catalog_revision, second.index.catalog_revision);
    assert_ne!(first.package_digest, second.package_digest);

    // An unmatched/stale approved contract fails the build.
    let stale_project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  apis:
    catalogUrl: {base}/catalog.jsonld
    profile: dcat-jsonld
    contracts:
      - url: https://stale.example/unused.openapi.json
"#
    ));
    let stale_err = package_project_at(
        stale_project.path(),
        &stale_project.path().join("pkg"),
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect_err("unmatched approved contract must fail");
    assert!(matches!(stale_err, BuildError::Contract), "{stale_err:?}");

    server.abort();
}

#[tokio::test]
async fn dcat_package_reports_the_local_origin_and_static_reason_only() {
    let mut oversized_title = catalog_with_endpoint("dcat:endpointURL", "https://example.org/api");
    oversized_title["dcat:service"][0]["dct:title"] = json!("private-canary".repeat(1500));
    for (catalog, reason) in [
        (oversized_title, "dct:title"),
        (
            json!({"@id": "urn:private-canary"}),
            "manifest.dcat.missing-or-ambiguous-catalog",
        ),
        (
            json!({"@context": "https://private-canary.example/context"}),
            "manifest.dcat.remote-context-not-allowed",
        ),
        (
            catalog_with_endpoint(
                "dcat:endpointURL",
                "https://example.org/api?q=private-canary",
            ),
            "dcat:endpointURL",
        ),
        (
            catalog_with_endpoint(
                "dcat:endpointDescription",
                "https://example.org/api.json?q=private-canary",
            ),
            "dcat:endpointDescription",
        ),
    ] {
        let (base, server) =
            serve(Router::new().route("/catalog", get(|| async move { axum::Json(catalog) })))
                .await;
        let project = project_dir(&format!(
            r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  local-registry:
    catalogUrl: {base}/catalog
    profile: dcat-jsonld
"#
        ));
        let result = tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_discoveryctl"))
                .arg("package")
                .arg(project.path())
                .arg("--output")
                .arg(project.path().join("pkg"))
                .args(["--posture", "development"])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        server.abort();
        assert!(!result.status.success());
        let diagnostic = String::from_utf8(result.stderr).unwrap();
        assert!(diagnostic.contains("local-registry"), "{diagnostic}");
        assert!(diagnostic.contains(reason), "{diagnostic}");
        if reason == "dct:title" {
            assert!(
                diagnostic.contains(&registry_discovery::MAXIMUM_TEXT_CHARACTERS.to_string()),
                "{diagnostic}"
            );
        } else if reason.starts_with("dcat:") {
            assert!(diagnostic.contains("query"), "{diagnostic}");
        } else {
            assert!(diagnostic.contains("DCAT JSON-LD"), "{diagnostic}");
        }
        assert!(!diagnostic.contains(&base));
        assert!(!diagnostic.contains("private-canary"));
        assert!(!String::from_utf8_lossy(&result.stdout).contains("private-canary"));
    }
}

fn catalog_with_endpoint(field: &str, endpoint: &str) -> Value {
    let mut catalog = json!({
        "@context": {"dcat": "http://www.w3.org/ns/dcat#", "dct": "http://purl.org/dc/terms/"},
        "@id": "urn:catalog", "@type": "dcat:Catalog",
        "dcat:service": [{
            "@id": "urn:service", "@type": "dcat:DataService",
            "dct:title": "Registry", "dcat:endpointURL": {"@id": "https://example.org/api"}
        }]
    });
    catalog["dcat:service"][0][field] = json!({"@id": endpoint});
    catalog
}

#[tokio::test]
async fn approved_contract_get_and_dsp_catalog_post_never_follow_redirects() {
    let (events, observed) = std::sync::mpsc::channel();
    let target = events.clone();
    let redirect = move |method: axum::http::Method| async move {
        events.send(method.to_string()).unwrap();
        (
            StatusCode::TEMPORARY_REDIRECT,
            [(LOCATION, "/never-follow")],
            "private-canary",
        )
    };
    let app = Router::new()
        .route(
            "/catalog",
            get(|| async {
                axum::Json(catalog_with_endpoint(
                    "dcat:endpointDescription",
                    "/protocol/catalog/request",
                ))
            }),
        )
        .route(
            "/.well-known/dspace-version",
            get(|| async { axum::Json(version_response("/protocol", "2025-1")) }),
        )
        .route(
            "/protocol/catalog/request",
            get(redirect.clone()).post(redirect),
        )
        .fallback(move || async move {
            target.send("followed".to_owned()).unwrap();
            StatusCode::NOT_FOUND
        });
    let (base, server) = serve(app).await;
    let contract = format!(
        r#"catalogUrl: {base}/catalog
    profile: dcat-jsonld
    contracts:
      - url: {base}/protocol/catalog/request"#
    );
    let dsp = format!(
        r#"catalogUrl: {base}
    profile: dsp-2025-1
    dsp:
      path: /protocol"#
    );
    for (method, origin) in [("GET", contract), ("POST", dsp)] {
        let project = project_dir(&format!(
            r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  partner:
    {origin}
"#
        ));
        let output = project.path().join("package");
        fs::write(&output, b"previous").unwrap();
        let err = package_project_at(
            project.path(),
            &output,
            DEVELOPMENT,
            None,
            datetime!(2026-08-14 00:00:00 UTC),
        )
        .await
        .expect_err("redirect must fail");
        assert_eq!(observed.try_iter().collect::<Vec<_>>(), [method]);
        assert_eq!(fs::read(output).unwrap(), b"previous");
        assert!(!err.to_string().contains("private-canary"));
        match method {
            "GET" => assert!(matches!(err, BuildError::Contract), "{err:?}"),
            _ => assert!(matches!(err, BuildError::Fetch), "{err:?}"),
        }
    }
    server.abort();
}

#[tokio::test]
async fn dcat_rejects_remote_context_redirect_oversized_and_supports_withdraw_rollback() {
    let remote_ctx = json!({
        "@context": "https://attacker.invalid/context.jsonld",
        "@id": "https://bad.example/catalog",
        "@type": "dcat:Catalog"
    });
    let good = json!({
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/"
        },
        "@id": "https://good.example/catalog",
        "@type": "dcat:Catalog",
        "dcat:service": [{
            "@id": "https://good.example/svc",
            "@type": "dcat:DataService",
            "dct:title": "Good Service",
            "dcat:endpointURL": {"@id": "https://good.example/api"}
        }]
    });
    let app = Router::new()
        .route(
            "/remote.jsonld",
            get(move || {
                let body = remote_ctx.clone();
                async move { json_response(StatusCode::OK, "application/ld+json", body) }
            }),
        )
        .route(
            "/redirect.jsonld",
            get(|| async {
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header(LOCATION, "/good.jsonld")
                    .body(Body::empty())
                    .unwrap()
            }),
        )
        .route(
            "/oversized.jsonld",
            get(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/ld+json")
                    .body(Body::from(vec![
                        b' ';
                        registry_manifest_core::dcat_reader::MAX_DCAT_INPUT_BYTES
                            + 1
                    ]))
                    .unwrap()
            }),
        )
        .route(
            "/good.jsonld",
            get(move || {
                let body = good.clone();
                async move { json_response(StatusCode::OK, "application/ld+json", body) }
            }),
        );
    let (base, server) = serve(app).await;

    for (path, expected) in [
        ("/remote.jsonld", "remote"),
        ("/redirect.jsonld", "fetch"),
        ("/oversized.jsonld", "fetch"),
    ] {
        let project = project_dir(&format!(
            r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  bad:
    catalogUrl: {base}{path}
    profile: dcat-jsonld
"#
        ));
        let prev = project.path().join("prev-package");
        fs::write(&prev, b"previous-package-canary").unwrap();
        let err = package_project_at(
            project.path(),
            &prev,
            DEVELOPMENT,
            None,
            datetime!(2026-08-14 00:00:00 UTC),
        )
        .await
        .expect_err("invalid source refused");
        match expected {
            "remote" => assert!(matches!(err, BuildError::RemoteContext), "{err:?}"),
            _ => assert!(matches!(err, BuildError::Fetch), "{err:?}"),
        }
        assert_eq!(fs::read(&prev).unwrap(), b"previous-package-canary");
    }

    // Withdrawal and rollback: v1 has origin enabled, v2 disables it, v1 stays intact on disk.
    let project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  good:
    catalogUrl: {base}/good.jsonld
    profile: dcat-jsonld
"#
    ));
    let pkg_v1 = project.path().join("pkg-v1");
    let v1 = package_project_at(
        project.path(),
        &pkg_v1,
        DEVELOPMENT,
        Some("v1"),
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("v1 packages");
    assert_eq!(v1.index.data_services.len(), 1);

    fs::write(
        project.path().join("origins.yaml"),
        format!(
            r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  good:
    catalogUrl: {base}/good.jsonld
    profile: dcat-jsonld
    enabled: false
"#
        ),
    )
    .unwrap();
    let pkg_v2 = project.path().join("pkg-v2");
    let v2 = package_project_at(
        project.path(),
        &pkg_v2,
        DEVELOPMENT,
        Some("v2"),
        datetime!(2026-08-15 00:00:00 UTC),
    )
    .await
    .expect("v2 withdrawal packages");
    assert!(v2.index.data_services.is_empty());
    // A structurally valid archive is not an approved rollback target.
    assert_eq!(
        parse_index(&fs::read(pkg_v1.join(INDEX_FILE)).unwrap()).unwrap(),
        v1.index
    );

    let pkg_v3 = project.path().join("pkg-v3");
    let v3 = package_project_at(
        project.path(),
        &pkg_v3,
        DEVELOPMENT,
        Some("v3"),
        datetime!(2026-08-16 00:00:00 UTC),
    )
    .await
    .expect("refresh after withdrawal");
    assert!(v3.index.data_services.is_empty());

    // The deployment owns its pin independently of the archives. Only v2
    // and v3 remain approved after withdrawal.
    let start = |root: &std::path::Path, digest: &str| {
        let runtime = project.path().join("runtime.yaml");
        fs::write(
            &runtime,
            format!(
                r#"apiVersion: id.registrystack.org/formats/discovery/runtime/v1
kind: DiscoveryRuntimeConfig
listener: {{ bind: 127.0.0.1:8080, tlsTermination: loopback-plaintext, requestTimeoutMilliseconds: 10000 }}
package:
  root: {}
  expectedDigest: {digest}
limits:
  maximumRequestBytes: 65536
  maximumResponseBytes: 1048576
  maximumResultRecords: 100
  maximumResultAlternatives: 100
  shutdownGraceMilliseconds: 10000
logLevel: info
"#,
                root.display()
            ),
        )
        .unwrap();
        registry_discovery::prepare(&runtime, DEVELOPMENT)
    };
    start(&pkg_v3, &v3.package_digest).expect("current package starts");
    for pin in [&v3.package_digest, &v2.package_digest] {
        let error = start(&pkg_v1, pin).err().expect("withdrawn package");
        assert!(error.to_string().contains("package.expectedDigest"));
    }
    start(&pkg_v2, &v2.package_digest).expect("still-approved rollback starts");

    server.abort();
}

#[tokio::test]
async fn dsp_dataset_rejects_dot_segments_before_discovery_and_preserves_other_ids() {
    let (requests, received) = std::sync::mpsc::channel();
    let app = Router::new().fallback(move |uri: axum::http::Uri| async move {
        requests.send(uri.path().to_owned()).unwrap();
        if uri.path() == "/exchange/.well-known/dspace-version" {
            return json_response(
                StatusCode::OK,
                "application/json",
                version_response("/protocol", "2025-1"),
            );
        }
        let status = if uri.path().ends_with("/unavailable") {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::NOT_FOUND
        };
        json_response(status, "application/json", json!({}))
    });
    let (host, server) = serve(app).await;
    let base = format!("{host}/exchange/");
    let cfg = DspOriginConfig {
        path: "/protocol".into(),
        service_id: None,
    };
    for id in [".", ".."] {
        assert!(matches!(
            fetch_dsp_dataset(&base, &cfg, id, DEVELOPMENT).await,
            Err(BuildError::Description)
        ));
    }
    assert!(received.try_recv().is_err(), "unexpected connector request");

    for (id, segment) in [("...", "..."), ("%2E", "%252E"), ("a/../b", "a%2F..%2Fb")] {
        // A missing dataset is a refusal, not an unavailable connector.
        let err = fetch_dsp_dataset(&base, &cfg, id, DEVELOPMENT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("404"), "{err:?}");
        assert_eq!(
            received.try_iter().collect::<Vec<_>>(),
            [
                "/exchange/.well-known/dspace-version".to_owned(),
                format!("/exchange/protocol/catalog/datasets/{segment}")
            ]
        );
    }
    for (root, id) in [(&*base, "unavailable"), (&*host, "unknown")] {
        assert!(matches!(
            fetch_dsp_dataset(root, &cfg, id, DEVELOPMENT).await,
            Err(BuildError::Fetch)
        ));
    }
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_discoveryctl"))
            .args([
                "dsp-dataset",
                "--root",
                &base,
                "--dsp-path",
                "/protocol",
                "--dataset-id",
                "private-canary",
                "--posture",
                "development",
                "--format",
                "json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"],
        "discovery.dataset.refused"
    );
    assert!(report.to_string().contains("Check the dataset ID"));
    assert!(!report.to_string().contains("private-canary"));
    server.abort();
}

#[tokio::test]
async fn dsp_catalog_empty_inline_referenced_access_service_and_dataset_fetch() {
    // 1. Empty DSP catalog omitting `dataset` with 1 connector service.
    let empty_app = Router::new()
        .route(
            "/.well-known/dspace-version",
            get(|| async {
                json_response(
                    StatusCode::OK,
                    "application/json",
                    version_response("/protocol", "2025-1"),
                )
            }),
        )
        .route(
            "/protocol/catalog/request",
            post(|| async {
                json_response(
                    StatusCode::OK,
                    "application/json",
                    json!({
                        "@context": [DSP_CONTEXT],
                        "@id": "urn:example:catalog:empty",
                        "@type": "Catalog",
                        "participantId": "urn:example:participant:empty",
                        "service": [{
                            "@id": "urn:example:connector:empty",
                            "@type": "DataService",
                            "dct:title": "Empty DSP Connector",
                            "endpointURL": "https://empty-dsp.example/protocol"
                        }]
                    }),
                )
            }),
        );
    let (empty_base, empty_server) = serve(empty_app).await;
    let empty_project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  empty-dsp:
    catalogUrl: {empty_base}
    profile: dsp-2025-1
    dsp:
      path: /protocol
"#
    ));
    let empty_pkg = package_project_at(
        empty_project.path(),
        &empty_project.path().join("pkg"),
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("empty DSP catalog packages");
    empty_server.abort();
    assert_eq!(empty_pkg.index.data_services.len(), 1);
    assert!(empty_pkg.index.dsp_datasets.is_empty());
    assert_eq!(
        empty_pkg.index.data_services[0].service_kind,
        DataServiceKind::DspConnector
    );
    assert!(empty_pkg.index.data_services[0]
        .conforms_to
        .contains(&DSP_CONFORMS_TO.to_owned()));

    // 2. Full DSP catalog with referenced & inline accessService plus GET dataset endpoint.
    let raw_ds_id = "urn:example:ds/special:1";
    let full_app = Router::new()
        .route(
            "/.well-known/dspace-version",
            get(|| async {
                json_response(
                    StatusCode::OK,
                    "application/json",
                    version_response("/protocol", "2025-1"),
                )
            }),
        )
        .route(
            "/protocol/catalog/request",
            post(|| async {
                json_response(
                    StatusCode::OK,
                    "application/json",
                    json!({
                        "@context": [DSP_CONTEXT],
                        "@id": "urn:example:catalog:main",
                        "@type": "Catalog",
                        "participantId": "urn:example:participant:main",
                        "service": [{
                            "@id": "urn:example:connector:primary",
                            "@type": "DataService",
                            "dct:title": "Primary DSP Connector",
                            "endpointURL": "https://dsp.example/protocol"
                        }],
                        "dataset": [
                            {
                                "@id": "urn:example:ds/special:1",
                                "@type": "Dataset",
                                "dct:title": {"@value": "Special Dataset", "@language": "en"},
                                "hasPolicy": [sample_offer("urn:example:offer:special")],
                                "distribution": [{
                                    "@type": "Distribution",
                                    "format": "HttpData-PULL",
                                    "accessService": "urn:example:connector:primary"
                                }]
                            },
                            {
                                "@id": ".",
                                "@type": "Dataset",
                                "hasPolicy": [sample_offer("urn:example:offer:inline")],
                                "distribution": [{
                                    "@type": "Distribution",
                                    "format": "HttpData-PUSH",
                                    "accessService": {
                                        "@id": "urn:example:connector:inline",
                                        "@type": "DataService",
                                        "dct:title": "Inline DSP Connector",
                                        "endpointURL": "https://inline-dsp.example/protocol"
                                    }
                                }]
                            }
                        ]
                    }),
                )
            }),
        )
        .route(
            "/protocol/catalog/datasets/{id}",
            get(|AxumPath(id): AxumPath<String>| async move {
                if id == "wrong-id" {
                    return json_response(
                        StatusCode::OK,
                        "application/json",
                        json!({
                            "@context": [DSP_CONTEXT],
                            "@id": "urn:example:ds:different",
                            "@type": "Dataset",
                            "hasPolicy": [sample_offer("urn:example:offer:wrong")],
                            "distribution": [{
                                "@type": "Distribution",
                                "format": "HttpData-PULL",
                                "accessService": "urn:example:connector:primary"
                            }]
                        }),
                    );
                }
                assert_eq!(id, "urn:example:ds/special:1");
                json_response(
                    StatusCode::OK,
                    "application/json",
                    json!({
                        "@context": [DSP_CONTEXT],
                        "@id": id,
                        "@type": "Dataset",
                        "dct:title": "Special Dataset",
                        "hasPolicy": [sample_offer("urn:example:offer:secret-policy-canary")],
                        "distribution": [{
                            "@type": "Distribution",
                            "format": "HttpData-PULL",
                            "accessService": "urn:example:connector:primary"
                        }]
                    }),
                )
            }),
        );
    // The connector and its well-known endpoint may sit behind a path prefix.
    let (host, server) = serve(Router::new().nest("/exchange", full_app)).await;
    let base = format!("{host}/exchange/");
    let project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  main-dsp:
    catalogUrl: {base}
    profile: dsp-2025-1
    dsp:
      path: /protocol
"#
    ));
    let output = project.path().join("pkg");
    let pkg = package_project_at(
        project.path(),
        &output,
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("DSP catalog packages");

    assert_eq!(pkg.index.data_services.len(), 2);
    assert_eq!(pkg.index.dsp_datasets.len(), 2);
    // A relative IRI can be meaningful in the catalog even when direct GET is unsafe.
    assert!(pkg.index.dsp_datasets.iter().any(|dataset| {
        dataset.dataset_id == "." && dataset.dataset_iri == format!("{base}protocol/catalog/")
    }));
    assert!(pkg
        .index
        .data_services
        .iter()
        .any(|s| s.endpoint_url.as_deref() == Some("https://inline-dsp.example/protocol")));
    let raw_index = fs::read_to_string(output.join(INDEX_FILE)).unwrap();
    assert!(!raw_index.contains("hasPolicy"));
    assert!(!raw_index.contains("urn:example:offer:"));

    // Verify fetch_dsp_dataset with slash/colon percent-encoded as one path segment.
    let dsp_cfg = DspOriginConfig {
        path: "/protocol".into(),
        service_id: None,
    };
    let fetched = fetch_dsp_dataset(&base, &dsp_cfg, raw_ds_id, DEVELOPMENT)
        .await
        .expect("dataset fetches");
    assert_eq!(fetched.dataset_id, raw_ds_id);
    assert_eq!(fetched.title.as_deref(), Some("Special Dataset"));
    assert_eq!(fetched.distributions.len(), 1);
    let rendered = serde_json::to_string(&fetched).unwrap();
    assert!(!rendered.contains("secret-policy-canary"));

    // Verify CLI subcommand `discoveryctl dsp-dataset`.
    let base_cli = base.clone();
    let (cli_output, report_output) = tokio::task::spawn_blocking(move || {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_discoveryctl"));
        cmd.args([
            "dsp-dataset",
            "--root",
            &base_cli,
            "--dsp-path",
            "/protocol",
            "--dataset-id",
            raw_ds_id,
            "--posture",
            "development",
        ]);
        (
            cmd.output().unwrap(),
            cmd.args(["--format", "json"]).output().unwrap(),
        )
    })
    .await
    .unwrap();
    assert!(cli_output.status.success(), "{cli_output:?}");
    let cli_stdout = String::from_utf8(cli_output.stdout).unwrap();
    assert!(cli_stdout.contains(raw_ds_id));
    assert!(!cli_stdout.contains("secret-policy-canary"));
    assert!(report_output.status.success(), "{report_output:?}");
    let report: Value = serde_json::from_slice(&report_output.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "dsp-dataset");
    assert_eq!(report["kind"], "DiscoveryCtlReport");
    assert_eq!(report["dataset"]["datasetId"], raw_ds_id);
    assert!(!report.to_string().contains("hasPolicy"));
    assert!(!report.to_string().contains("secret-policy-canary"));

    // Wrong returned @id is refused.
    let mismatch = fetch_dsp_dataset(&base, &dsp_cfg, "wrong-id", DEVELOPMENT)
        .await
        .expect_err("wrong returned @id must fail");
    assert!(matches!(mismatch, BuildError::Description), "{mismatch:?}");

    server.abort();
}

#[tokio::test]
async fn dsp_expands_resource_ids_and_references_in_their_own_contexts() {
    let dataset = json!({
        "@type": "Dataset", "@id": "dspace:dataset-1",
        "dct:title": "Expanded dataset",
        "hasPolicy": [sample_offer("dspace:offer")],
        "distribution": [{
            "@type": "Distribution", "format": "HttpData-PULL",
            "@context": {"local": "https://w3id.org/dspace/2025/1/"},
            "accessService": "local:connector"
        }]
    });
    let mut direct = dataset.clone();
    direct["@context"] = json!([DSP_CONTEXT]);
    let catalog = json!({
        "@context": [DSP_CONTEXT], "@type": "Catalog", "@id": "urn:cat",
        "participantId": "urn:provider",
        "service": [{
            "@id": "dspace:connector", "@type": "DataService",
            "endpointURL": "https://connector.example/protocol",
            "dct:conformsTo": {"@id": "dspace:profile"}
        }],
        "dataset": [dataset, {
            "@context": {"@base": "https://data.example/sets/"},
            "@id": "second", "@type": "Dataset",
            "hasPolicy": [sample_offer("urn:offer:2")],
            "distribution": [{
                "@type": "Distribution", "format": "HttpData-PULL",
                "accessService": {
                    "@type": "DataService", "@id": "svc:secondary",
                    "@context": {"svc": "https://services.example/"},
                    "endpointURL": "https://connector.example/other"
                }
            }]
        }]
    });
    let app = Router::new()
        .route(
            "/.well-known/dspace-version",
            get(|| async { axum::Json(version_response("/protocol", "2025-1")) }),
        )
        .route(
            "/protocol/catalog/request",
            post(|| async move { axum::Json(catalog) }),
        )
        .route(
            "/protocol/catalog/datasets/{id}",
            get(|AxumPath(id): AxumPath<String>| async move {
                assert_eq!(id, "dspace:dataset-1");
                axum::Json(direct)
            }),
        );
    let (base, server) = serve(app).await;
    let project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  dsp:
    catalogUrl: {base}
    profile: dsp-2025-1
    dsp:
      path: /protocol
"#
    ));
    let pkg = package_project_at(
        project.path(),
        &project.path().join("pkg"),
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("equivalent service references match");
    let connector = "https://w3id.org/dspace/2025/1/connector";
    let dataset_iri = "https://w3id.org/dspace/2025/1/dataset-1";
    let service = pkg
        .index
        .data_services
        .iter()
        .find(|s| s.service_id == connector)
        .unwrap();
    assert_eq!(service.title, "dspace:connector");
    let expected_record = |key: &str, iri: &str| {
        let identity = json!({"originId": "dsp", (key): iri});
        let bytes = registry_platform_canonical_json::canonicalize_json(&identity).unwrap();
        format!(
            "urn:registrystack:discovery:record:{}",
            registry_manifest_core::sha256_uri(&bytes)
        )
    };
    assert_eq!(
        service.record_id,
        expected_record("dataServiceId", connector)
    );
    assert!(service
        .conforms_to
        .iter()
        .any(|iri| iri == "https://w3id.org/dspace/2025/1/profile"));
    let datasets = &pkg.index.dsp_datasets;
    let first = datasets
        .iter()
        .find(|d| d.dataset_id == "dspace:dataset-1")
        .unwrap();
    assert_eq!(first.dataset_iri, dataset_iri);
    assert_eq!(
        first.record_id,
        expected_record("dspDatasetId", dataset_iri)
    );
    assert_eq!(first.distributions[0].access_service_id, connector);
    assert_eq!(
        first.distributions[0].access_service_record_id,
        service.record_id
    );
    let second = datasets.iter().find(|d| d.dataset_id == "second").unwrap();
    assert_eq!(second.dataset_iri, "https://data.example/sets/second");
    assert_eq!(
        second.distributions[0].access_service_id,
        "https://services.example/secondary"
    );
    let fetched = fetch_dsp_dataset(
        &base,
        &DspOriginConfig {
            path: "/protocol".into(),
            service_id: None,
        },
        &first.dataset_id,
        DEVELOPMENT,
    )
    .await
    .unwrap();
    assert_eq!(fetched.dataset_id, first.dataset_id);
    assert_eq!(fetched.dataset_iri, dataset_iri);
    assert_eq!(fetched.distributions[0].access_service_id, connector);
    let exported = serde_json::to_string(
        &Directory::new(pkg.index, 100, 10)
            .unwrap()
            .search_catalog("")
            .unwrap()
            .to_dcat(),
    )
    .unwrap();
    for iri in [connector, dataset_iri] {
        assert!(exported.contains(&format!(r#""@id":"{iri}""#)));
    }
    assert!(!exported.contains(r#""@id":"dspace:"#));
    assert!(!exported.contains("urn:sha256:"));
    server.abort();
}

#[tokio::test]
async fn dsp_refuses_schema_and_normative_violations() {
    let unresolved_hits = Arc::new(AtomicUsize::new(0));
    let unresolved_hits_route = Arc::clone(&unresolved_hits);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let unresolved_service_url = format!("{base}/never-fetch-service");

    let cases: Vec<(&str, &str, StatusCode, Value, &str)> = vec![
        (
            "same-offer-under-two-aliases",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT], "@id": "urn:cat", "@type": "Catalog", "participantId": "urn:p",
                "service": [{"@type": "DataService", "@id": "urn:s", "endpointURL": "https://s.example/p"}],
                "dataset": [{
                    "@type": "Dataset", "@id": "urn:one", "hasPolicy": [sample_offer("dspace:shared")],
                    "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s"}]
                }, {
                    "@type": "Dataset", "@id": "urn:two",
                    "hasPolicy": [sample_offer("https://w3id.org/dspace/2025/1/shared")],
                    "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s"}]
                }]
            }),
            "description",
        ),
        (
            "conflicting-compact-and-expanded-service",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT], "@id": "urn:cat", "@type": "Catalog", "participantId": "urn:p",
                "service": [
                    {"@type": "DataService", "@id": "dspace:connector", "endpointURL": "https://s.example/p"},
                    {"@type": "DataService", "@id": "https://w3id.org/dspace/2025/1/connector", "endpointURL": "https://other.example/p"}
                ]
            }),
            "description",
        ),
        (
            "same-spelling-different-scope",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT], "@id": "urn:cat", "@type": "Catalog", "participantId": "urn:p",
                "service": [{
                    "@context": {"local": "https://s.example/"},
                    "@type": "DataService", "@id": "local:s", "endpointURL": "https://s.example/p"
                }],
                "dataset": [{
                    "@type": "Dataset", "@id": "urn:d", "hasPolicy": [sample_offer("urn:o")],
                    "distribution": [{
                        "@context": {"local": "https://other.example/"},
                        "@type": "Distribution", "format": "HttpData-PULL", "accessService": "local:s"
                    }]
                }]
            }),
            "description",
        ),
        (
            "empty-dataset-array",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT],
                "@id": "urn:cat",
                "@type": "Catalog",
                "participantId": "urn:p",
                "service": [{"@id": "urn:s", "@type": "DataService", "endpointURL": "https://s.example/p"}],
                "dataset": []
            }),
            "description",
        ),
        (
            "missing-service",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT],
                "@id": "urn:cat",
                "@type": "Catalog",
                "participantId": "urn:p"
            }),
            "description",
        ),
        (
            "wrong-version",
            "2024-1",
            StatusCode::OK,
            json!({}),
            "version",
        ),
        (
            "connector-advertises-only-an-older-version",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT],
                "@id": "urn:cat",
                "@type": "Catalog",
                "participantId": "urn:p",
                "service": [{"@id": "urn:s", "@type": "DataService", "endpointURL": "https://s.example/old/"}]
            }),
            "version",
        ),
        (
            "unresolved-access-service",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT],
                "@id": "urn:cat",
                "@type": "Catalog",
                "participantId": "urn:p",
                "service": [{"@id": "urn:s", "@type": "DataService", "endpointURL": "https://s.example/p"}],
                "dataset": [{
                    "@id": "urn:ds:1",
                    "@type": "Dataset",
                    "hasPolicy": [sample_offer("urn:offer:1")],
                    "distribution": [{
                        "@type": "Distribution",
                        "format": "HttpData-PULL",
                        "accessService": &unresolved_service_url
                    }]
                }]
            }),
            "description",
        ),
        (
            "missing-offer",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT],
                "@id": "urn:cat",
                "@type": "Catalog",
                "participantId": "urn:p",
                "service": [{"@id": "urn:s", "@type": "DataService", "endpointURL": "https://s.example/p"}],
                "dataset": [{
                    "@id": "urn:ds:1",
                    "@type": "Dataset",
                    "distribution": [{
                        "@type": "Distribution",
                        "format": "HttpData-PULL",
                        "accessService": "urn:s"
                    }]
                }]
            }),
            "description",
        ),
        (
            "reused-offer-id",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT],
                "@id": "urn:cat",
                "@type": "Catalog",
                "participantId": "urn:p",
                "service": [{"@id": "urn:s", "@type": "DataService", "endpointURL": "https://s.example/p"}],
                "dataset": [
                    {
                        "@id": "urn:ds:1",
                        "@type": "Dataset",
                        "hasPolicy": [sample_offer("urn:offer:shared")],
                        "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s"}]
                    },
                    {
                        "@id": "urn:ds:2",
                        "@type": "Dataset",
                        "hasPolicy": [sample_offer("urn:offer:shared")],
                        "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s"}]
                    }
                ]
            }),
            "description",
        ),
        (
            "offer-with-target",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT],
                "@id": "urn:cat",
                "@type": "Catalog",
                "participantId": "urn:p",
                "service": [{"@id": "urn:s", "@type": "DataService", "endpointURL": "https://s.example/p"}],
                "dataset": [{
                    "@id": "urn:ds:1",
                    "@type": "Dataset",
                    "hasPolicy": [{
                        "@id": "urn:offer:1",
                        "@type": "Offer",
                        "target": "urn:ds:1",
                        "permission": [{"action": "use"}]
                    }],
                    "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s"}]
                }]
            }),
            "description",
        ),
        (
            "offer-with-odrl-target-alias",
            "2025-1",
            StatusCode::OK,
            json!({
                "@context": [DSP_CONTEXT],
                "@id": "urn:cat",
                "@type": "Catalog",
                "participantId": "urn:p",
                "service": [{"@id": "urn:s", "@type": "DataService", "endpointURL": "https://s.example/p"}],
                "dataset": [{
                    "@id": "urn:ds:1",
                    "@type": "Dataset",
                    "hasPolicy": [{
                        "@id": "urn:offer:1",
                        "@type": "Offer",
                        "odrl:target": "urn:ds:1",
                        "permission": [{"action": "use"}]
                    }],
                    "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s"}]
                }]
            }),
            "description",
        ),
        (
            "catalog-error",
            "2025-1",
            StatusCode::BAD_REQUEST,
            json!({
                "@context": [DSP_CONTEXT],
                "@type": "CatalogError",
                "code": "400"
            }),
            "fetch",
        ),
        (
            "server-error",
            "2025-1",
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"reason": "private-error-canary"}),
            "fetch",
        ),
        (
            "auth-401",
            "2025-1",
            StatusCode::UNAUTHORIZED,
            json!({"error": "private-auth-canary"}),
            "auth",
        ),
        (
            "auth-403",
            "2025-1",
            StatusCode::FORBIDDEN,
            json!({"error": "private-auth-canary"}),
            "auth",
        ),
    ];

    let active_case = Arc::new(std::sync::Mutex::new((
        "2025-1".to_owned(),
        StatusCode::OK,
        json!({}),
    )));
    let state_ver = Arc::clone(&active_case);
    let state_cat = Arc::clone(&active_case);
    let app = Router::new()
        .route(
            "/.well-known/dspace-version",
            get(move || {
                let state = Arc::clone(&state_ver);
                async move {
                    let version = state.lock().unwrap().0.clone();
                    json_response(
                        StatusCode::OK,
                        "application/json",
                        json!({"protocolVersions": [
                            {"version": version, "path": "/protocol", "binding": "HTTPS"},
                            {"version": "2024-1", "path": "/old", "binding": "HTTPS"}
                        ]}),
                    )
                }
            }),
        )
        .route(
            "/protocol/catalog/request",
            post(move || {
                let state = Arc::clone(&state_cat);
                async move {
                    let (_, status, body) = state.lock().unwrap().clone();
                    json_response(status, "application/json", body)
                }
            }),
        )
        .route(
            "/never-fetch-service",
            get(move || {
                let hits = Arc::clone(&unresolved_hits_route);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    for (name, version, status, body, expected) in cases {
        *active_case.lock().unwrap() = (version.to_owned(), status, body);
        let project = project_dir(&format!(
            r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  partner:
    catalogUrl: {base}
    profile: dsp-2025-1
    dsp:
      path: /protocol
"#
        ));
        let err = package_project_at(
            project.path(),
            &project.path().join("pkg"),
            DEVELOPMENT,
            None,
            datetime!(2026-08-14 00:00:00 UTC),
        )
        .await
        .expect_err(&format!("case {name} must fail"));
        match expected {
            "fetch" => {
                assert!(matches!(err, BuildError::Fetch), "{name}: {err:?}");
                assert!(!err.to_string().contains("private-error-canary"));
            }
            "version" => assert!(
                matches!(err, BuildError::DspVersionMismatch),
                "{name}: {err:?}"
            ),
            "auth" => {
                assert!(
                    matches!(err, BuildError::UnsupportedAuthentication),
                    "{name}: {err:?}"
                );
                assert!(!err.to_string().contains("private-auth-canary"));
            }
            _ => assert!(matches!(err, BuildError::Description), "{name}: {err:?}"),
        }
    }
    assert_eq!(
        unresolved_hits.load(Ordering::SeqCst),
        0,
        "unresolved accessService must never be dereferenced"
    );
    server.abort();
}

#[tokio::test]
async fn dsp_pagination_two_pages_and_negative_link_cases() {
    #[derive(Clone)]
    enum Mode {
        TwoPages,
        CrossPageOfferReuse,
        ParticipantDrift,
        Loop,
        OffOrigin,
        ConflictingNext,
        OffScopePath,
    }

    let mode = Arc::new(std::sync::Mutex::new(Mode::TwoPages));
    let mode_route = Arc::clone(&mode);
    let app = Router::new()
        .route(
            "/.well-known/dspace-version",
            get(|| async {
                json_response(
                    StatusCode::OK,
                    "application/json",
                    version_response("/protocol", "2025-1"),
                )
            }),
        )
        .route(
            "/protocol/catalog/request",
            post(move |Query(params): Query<std::collections::BTreeMap<String, String>>| {
                let mode = mode_route.lock().unwrap().clone();
                async move {
                    let cursor = params.get("cursor").map(String::as_str);
                    let mut headers = HeaderMap::new();
                    headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
                    let body = match (mode, cursor) {
                        (Mode::TwoPages, None) => {
                            headers.append(
                                LINK,
                                "</protocol/catalog/request?cursor=secret-continuation-canary>; rel=\"next\""
                                    .parse()
                                    .unwrap(),
                            );
                            json!({
                                "@context": [DSP_CONTEXT],
                                "@id": "urn:cat",
                                "@type": "Catalog",
                                "participantId": "urn:p:1",
                                "service": [{"@id": "urn:s:1", "@type": "DataService", "dct:title": "Conn", "endpointURL": "https://dsp.example/protocol"}],
                                "dataset": [{
                                    "@id": "urn:ds:page1",
                                    "@type": "Dataset",
                                    "hasPolicy": [sample_offer("urn:offer:p1")],
                                    "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s:1"}]
                                }]
                            })
                        }
                        (Mode::TwoPages, Some("secret-continuation-canary")) => {
                            headers.append(
                                LINK,
                                "</protocol/catalog/request>; rel=\"previous\""
                                    .parse()
                                    .unwrap(),
                            );
                            json!({
                                "@context": [DSP_CONTEXT],
                                "@id": "urn:cat",
                                "@type": "Catalog",
                                "participantId": "urn:p:1",
                                "service": [{"@id": "urn:s:1", "@type": "DataService", "dct:title": "Conn", "endpointURL": "https://dsp.example/protocol"}],
                                "dataset": [{
                                    "@id": "#page2",
                                    "@type": "Dataset",
                                    "hasPolicy": [sample_offer("urn:offer:p2")],
                                    "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s:1"}]
                                }]
                            })
                        }
                        (Mode::CrossPageOfferReuse, None) => {
                            headers.append(
                                LINK,
                                "</protocol/catalog/request?cursor=p2>; rel=next"
                                    .parse()
                                    .unwrap(),
                            );
                            json!({
                                "@context": [DSP_CONTEXT],
                                "@id": "urn:cat",
                                "@type": "Catalog",
                                "participantId": "urn:p:1",
                                "service": [{"@id": "urn:s:1", "@type": "DataService", "endpointURL": "https://dsp.example/protocol"}],
                                "dataset": [{
                                    "@id": "urn:ds:1",
                                    "@type": "Dataset",
                                    "hasPolicy": [sample_offer("offer")],
                                    "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s:1"}]
                                }]
                            })
                        }
                        (Mode::CrossPageOfferReuse, Some(_)) => json!({
                            "@context": [DSP_CONTEXT],
                            "@id": "urn:cat",
                            "@type": "Catalog",
                            "participantId": "urn:p:1",
                            "service": [{"@id": "urn:s:1", "@type": "DataService", "endpointURL": "https://dsp.example/protocol"}],
                            "dataset": [{
                                "@id": "urn:ds:2",
                                "@type": "Dataset",
                                "hasPolicy": [sample_offer("./offer")],
                                "distribution": [{"@type": "Distribution", "format": "HttpData-PULL", "accessService": "urn:s:1"}]
                            }]
                        }),
                        (Mode::ParticipantDrift, None) => {
                            headers.append(
                                LINK,
                                "</protocol/catalog/request?cursor=p2>; rel=next"
                                    .parse()
                                    .unwrap(),
                            );
                            json!({
                                "@context": [DSP_CONTEXT],
                                "@id": "urn:cat",
                                "@type": "Catalog",
                                "participantId": "urn:p:1",
                                "service": [{"@id": "urn:s:1", "@type": "DataService", "endpointURL": "https://dsp.example/protocol"}]
                            })
                        }
                        (Mode::ParticipantDrift, Some(_)) => json!({
                            "@context": [DSP_CONTEXT],
                            "@id": "urn:cat",
                            "@type": "Catalog",
                            "participantId": "urn:p:DIFFERENT",
                            "service": [{"@id": "urn:s:1", "@type": "DataService", "endpointURL": "https://dsp.example/protocol"}]
                        }),
                        (Mode::Loop, _) => {
                            headers.append(
                                LINK,
                                "</protocol/catalog/request>; rel=\"next\""
                                    .parse()
                                    .unwrap(),
                            );
                            json!({
                                "@context": [DSP_CONTEXT],
                                "@id": "urn:cat",
                                "@type": "Catalog",
                                "participantId": "urn:p:1",
                                "service": [{"@id": "urn:s:1", "@type": "DataService", "endpointURL": "https://dsp.example/protocol"}]
                            })
                        }
                        (Mode::OffOrigin, _) => {
                            headers.append(
                                LINK,
                                "<https://attacker.invalid/protocol/catalog/request?cursor=secret-leak-canary>; rel=\"next\""
                                    .parse()
                                    .unwrap(),
                            );
                            json!({
                                "@context": [DSP_CONTEXT],
                                "@id": "urn:cat",
                                "@type": "Catalog",
                                "participantId": "urn:p:1",
                                "service": [{"@id": "urn:s:1", "@type": "DataService", "endpointURL": "https://dsp.example/protocol"}]
                            })
                        }
                        (Mode::ConflictingNext, _) => {
                            headers.append(
                                LINK,
                                "</protocol/catalog/request?cursor=a>; rel=\"next\", </protocol/catalog/request?cursor=b>; rel=\"next\""
                                    .parse()
                                    .unwrap(),
                            );
                            json!({
                                "@context": [DSP_CONTEXT],
                                "@id": "urn:cat",
                                "@type": "Catalog",
                                "participantId": "urn:p:1",
                                "service": [{"@id": "urn:s:1", "@type": "DataService", "endpointURL": "https://dsp.example/protocol"}]
                            })
                        }
                        (Mode::OffScopePath, _) => {
                            headers.append(
                                LINK,
                                "</admin/catalog/request?cursor=2>; rel=\"next\""
                                    .parse()
                                    .unwrap(),
                            );
                            json!({
                                "@context": [DSP_CONTEXT],
                                "@id": "urn:cat",
                                "@type": "Catalog",
                                "participantId": "urn:p:1",
                                "service": [{"@id": "urn:s:1", "@type": "DataService", "endpointURL": "https://dsp.example/protocol"}]
                            })
                        }
                        _ => unreachable!(),
                    };
                    (StatusCode::OK, headers, serde_json::to_vec(&body).unwrap())
                }
            }),
        );
    let (base, server) = serve(app).await;

    // 1. Happy path: 2 pages, deduplicated connector, zero continuation URL or policy leakage.
    let project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  paged-dsp:
    catalogUrl: {base}
    profile: dsp-2025-1
    dsp:
      path: /protocol
"#
    ));
    let out = project.path().join("pkg-ok");
    let pkg = package_project_at(
        project.path(),
        &out,
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("two-page DSP catalog packages");
    assert_eq!(pkg.index.data_services.len(), 1);
    assert_eq!(pkg.index.dsp_datasets.len(), 2);
    assert!(pkg.index.dsp_datasets.iter().any(|dataset| {
        dataset.dataset_iri == format!("{base}/protocol/catalog/request#page2")
    }));
    let index_text = fs::read_to_string(out.join(INDEX_FILE)).unwrap();
    let exported = serde_json::to_string(
        &Directory::new(pkg.index, 100, 10)
            .unwrap()
            .search_catalog("")
            .unwrap()
            .to_dcat(),
    )
    .unwrap();
    for excluded in [
        "secret-continuation-canary",
        "hasPolicy",
        "urn:offer:",
        "permission",
    ] {
        assert!(!index_text.contains(excluded), "index retained {excluded}");
        assert!(!exported.contains(excluded), "export retained {excluded}");
    }

    // 2. Negative cases.
    for (case_mode, expect_pagination) in [
        (Mode::CrossPageOfferReuse, false),
        (Mode::ParticipantDrift, false),
        (Mode::Loop, true),
        (Mode::OffOrigin, true),
        (Mode::ConflictingNext, true),
        (Mode::OffScopePath, true),
    ] {
        *mode.lock().unwrap() = case_mode;
        let err = package_project_at(
            project.path(),
            &project.path().join("pkg-fail"),
            DEVELOPMENT,
            None,
            datetime!(2026-08-14 00:00:00 UTC),
        )
        .await
        .expect_err("invalid pagination case must fail");
        if expect_pagination {
            assert!(matches!(err, BuildError::DspPagination), "{err:?}");
        } else {
            assert!(matches!(err, BuildError::Description), "{err:?}");
        }
        assert!(!err.to_string().contains("secret-leak-canary"));
    }

    server.abort();
}

#[tokio::test]
async fn dsp_preserves_unprefixed_title_and_localized_description_on_catalog_and_dataset() {
    let app = Router::new()
        .route(
            "/.well-known/dspace-version",
            get(|| async {
                json_response(
                    StatusCode::OK,
                    "application/json",
                    version_response("/engineering-a", "2025-1"),
                )
            }),
        )
        .route(
            "/engineering-a/catalog/request",
            post(|| async {
                json_response(
                    StatusCode::OK,
                    "application/json",
                    json!({
                        "@context": [DSP_CONTEXT],
                        "@id": "urn:uuid:1dc45797-3333-4955-8baf-ab7fd66ac4d5",
                        "@type": "Catalog",
                        "participantId": "urn:example:DataProviderA",
                        "service": [{
                            "@id": "urn:uuid:1dc45797-4444-conn-8baf-ab7fd66ac4d5",
                            "@type": "DataService",
                            "title": "DSP TRUE Connector",
                            "description": [{"@value": "Connector service description", "@language": "en"}],
                            "endpointURL": "https://connector.example/engineering-a",
                            "endpointDescription": "connector",
                            "conformsTo": "conformsToSomething"
                        }],
                        "dataset": [{
                            "@id": "urn:uuid:fdc45798-a222-4955-8baf-ab7fd66ac4d5",
                            "@type": "Dataset",
                            "title": "TRUEConnector team information dataset",
                            "description": [{"@value": "Dataset description", "@language": "en"}],
                            "hasPolicy": [sample_offer("urn:uuid:offer-1")],
                            "distribution": [{
                                "@type": "Distribution",
                                "format": "HttpData-PULL",
                                "accessService": "urn:uuid:1dc45797-4444-conn-8baf-ab7fd66ac4d5"
                            }]
                        }]
                    }),
                )
            }),
        )
        .route(
            "/engineering-a/catalog/datasets/{id}",
            get(|axum::extract::Path(id): axum::extract::Path<String>| async move {
                assert_eq!(id, "urn:uuid:fdc45798-a222-4955-8baf-ab7fd66ac4d5");
                json_response(
                    StatusCode::OK,
                    "application/json",
                    json!({
                        "@context": [DSP_CONTEXT],
                        "@id": "urn:uuid:fdc45798-a222-4955-8baf-ab7fd66ac4d5",
                        "@type": "Dataset",
                        "title": "TRUEConnector team information dataset",
                        "description": [{"@value": "Dataset description", "@language": "en"}],
                        "hasPolicy": [sample_offer("urn:uuid:offer-1")],
                        "distribution": [{
                            "@type": "Distribution",
                            "format": "HttpData-PULL",
                            "accessService": "urn:uuid:1dc45797-4444-conn-8baf-ab7fd66ac4d5"
                        }]
                    }),
                )
            }),
        );
    let (base, server) = serve(app).await;
    let project = project_dir(&format!(
        r#"apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  true-connector:
    catalogUrl: {base}
    profile: dsp-2025-1
    dsp:
      path: /engineering-a
"#
    ));
    let pkg = package_project_at(
        project.path(),
        &project.path().join("pkg"),
        DEVELOPMENT,
        None,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("connector catalog packages");
    assert_eq!(pkg.index.data_services[0].title, "DSP TRUE Connector");
    assert_eq!(
        pkg.index.data_services[0].description.as_deref(),
        Some("Connector service description")
    );
    assert_eq!(
        pkg.index.data_services[0].description_language.as_deref(),
        Some("en")
    );
    assert_eq!(
        pkg.index.dsp_datasets[0].title.as_deref(),
        Some("TRUEConnector team information dataset")
    );
    assert_eq!(
        pkg.index.dsp_datasets[0].description.as_deref(),
        Some("Dataset description")
    );
    assert_eq!(
        pkg.index.dsp_datasets[0].description_language.as_deref(),
        Some("en")
    );

    let fetched = fetch_dsp_dataset(
        &base,
        &DspOriginConfig {
            path: "/engineering-a".to_owned(),
            service_id: None,
        },
        "urn:uuid:fdc45798-a222-4955-8baf-ab7fd66ac4d5",
        DEVELOPMENT,
    )
    .await
    .expect("dataset fetches cleanly");
    assert_eq!(
        fetched.title.as_deref(),
        Some("TRUEConnector team information dataset")
    );
    assert_eq!(fetched.description.as_deref(), Some("Dataset description"));
    assert_eq!(fetched.description_language.as_deref(), Some("en"));
    server.abort();
}

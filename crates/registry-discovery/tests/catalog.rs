// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs;

use registry_discovery::{
    canonical_index_bytes, check_runtime_with_package, index_catalog_revision, package_limits,
    parse_index, parse_service_filters, prepare, validate_operation_set, CatalogDatasetRef,
    DataServiceKind, DataServiceRecord, Directory, DiscoveryIndex, DspDatasetRecord,
    DspDistributionRecord, IndexError, OperationSet, OriginKind, OriginSummary, PublicOperation,
    PublisherClaim, QueryError, DSP_CONFORMS_TO, INDEX_FILE, MINIMUM_HTTP_RESPONSE_BYTES,
    PACKAGE_COMMAND,
};
use registry_platform_config::{write_package, DeclaredPosture, Posture, PostureSource};

const PRODUCTION: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

fn revise(index: &mut DiscoveryIndex) {
    index.catalog_revision = index_catalog_revision(
        &index.services,
        &index.data_services,
        &index.dsp_datasets,
        &index.origins,
        &index.operation_sets,
    )
    .unwrap();
}

fn dcat_origin(id: &str, url: &str, publisher: Option<PublisherClaim>) -> OriginSummary {
    OriginSummary {
        origin_id: id.into(),
        catalog_url: url.into(),
        content_digest: format!("sha256:{}", "1".repeat(64)),
        fetched_at: "2026-08-14T00:00:00Z".into(),
        source_kind: Some(OriginKind::Dcat),
        publisher,
        participant_id: None,
    }
}

fn dsp_origin(id: &str, url: &str, participant_id: &str) -> OriginSummary {
    OriginSummary {
        origin_id: id.into(),
        catalog_url: url.into(),
        content_digest: format!("sha256:{}", "3".repeat(64)),
        fetched_at: "2026-08-14T00:00:00Z".into(),
        source_kind: Some(OriginKind::Dsp),
        publisher: None,
        participant_id: Some(participant_id.into()),
    }
}

fn mixed_index() -> DiscoveryIndex {
    let mut index = parse_index(include_bytes!(
        "../../../products/discovery/fixtures/project/discovery-index.json"
    ))
    .unwrap();
    let dcat = dcat_origin(
        "origin-dcat",
        "https://civil.example/catalog.jsonld",
        Some(PublisherClaim {
            id: Some("https://civil.example/agency".into()),
            name: Some("Civil registration".into()),
            name_language: Some("en".into()),
        }),
    );
    index.data_services.push(DataServiceRecord {
        record_id: "office-hours".into(),
        service_id: "urn:example:hours".into(),
        service_kind: DataServiceKind::DataService,
        title: "Office hours".into(),
        title_language: Some("en".into()),
        description: None,
        description_language: None,
        publisher: Some("Civil registration".into()),
        publisher_id: Some("https://civil.example/agency".into()),
        publisher_language: Some("en".into()),
        participant_id: None,
        endpoint_url: None,
        endpoint_description: Some("https://civil.example/openapi.json".into()),
        conforms_to: vec!["urn:example:hours-format".into()],
        serves_datasets: vec![CatalogDatasetRef {
            id: "https://civil.example/datasets/hours".into(),
            title: Some("Office hours dataset".into()),
            title_language: Some("en".into()),
        }],
        origin_id: dcat.origin_id.clone(),
        origin_url: dcat.catalog_url.clone(),
        origin_content_digest: dcat.content_digest.clone(),
        origin_fetched_at: dcat.fetched_at.clone(),
    });
    index.origins.push(dcat);
    revise(&mut index);
    index
}

fn published() -> DiscoveryIndex {
    let mut index = mixed_index();
    let service = &mut index.data_services[0];
    service.endpoint_url = Some("https://civil.example/api".into());
    // Add an empty DCAT origin with an identical publisher claim.
    index.origins.push(dcat_origin(
        "origin-dcat-empty",
        "https://other.example/catalog.jsonld",
        Some(PublisherClaim {
            id: Some("https://civil.example/agency".into()),
            name: Some("Civil registration".into()),
            name_language: Some("en".into()),
        }),
    ));
    // Add a DSP 2025-1 origin with a connector and a dataset.
    let dsp = dsp_origin(
        "origin-dsp",
        "https://connector.example",
        "urn:example:participant:civil",
    );
    index.data_services.push(DataServiceRecord {
        record_id: "dsp-connector-a".into(),
        service_id: "https://connector.example/service/1".into(),
        service_kind: DataServiceKind::DspConnector,
        title: "Civil DSP Connector".into(),
        title_language: None,
        description: None,
        description_language: None,
        publisher: None,
        publisher_id: None,
        publisher_language: None,
        participant_id: Some("urn:example:participant:civil".into()),
        endpoint_url: Some("https://connector.example/protocol".into()),
        endpoint_description: None,
        conforms_to: vec![DSP_CONFORMS_TO.into()],
        serves_datasets: Vec::new(),
        origin_id: dsp.origin_id.clone(),
        origin_url: dsp.catalog_url.clone(),
        origin_content_digest: dsp.content_digest.clone(),
        origin_fetched_at: dsp.fetched_at.clone(),
    });
    index
        .data_services
        .sort_by(|a, b| a.record_id.cmp(&b.record_id));
    index.dsp_datasets.push(DspDatasetRecord {
        record_id: "dsp-dataset-1".into(),
        dataset_id: "dataset-1".into(),
        dataset_iri: "https://connector.example/datasets/dataset-1".into(),
        title: Some("Vital events".into()),
        title_language: Some("en".into()),
        description: None,
        description_language: None,
        participant_id: "urn:example:participant:civil".into(),
        distributions: vec![DspDistributionRecord {
            format: "HttpData-PULL".into(),
            access_service_id: "https://connector.example/service/1".into(),
            access_service_record_id: "dsp-connector-a".into(),
        }],
        origin_id: dsp.origin_id.clone(),
        origin_url: dsp.catalog_url.clone(),
        origin_content_digest: dsp.content_digest.clone(),
        origin_fetched_at: dsp.fetched_at.clone(),
    });
    index.origins.push(dsp);
    index.operation_sets.push(OperationSet {
        record_id: "office-hours".into(),
        contract_url: "https://civil.example/openapi.json".into(),
        openapi_digest: format!("sha256:{}", "2".repeat(64)),
        operations: vec![PublicOperation {
            operation_id: None,
            method: "GET".into(),
            path: "/offices/{id}".into(),
            summary: Some("Find office hours".into()),
        }],
    });
    revise(&mut index);
    index
}

#[test]
fn participants_preserve_empty_origins_distinct_claims_and_absent_participant_id() {
    let directory = Directory::new(published(), 10, 10).unwrap();
    let all = directory.participants("").unwrap();
    assert_eq!(all.items.len(), 3);
    assert_eq!(all.items[0].origin_id, "origin-dcat");
    assert_eq!(all.items[0].source_kind, OriginKind::Dcat);
    assert_eq!(all.items[0].participant_id, None);
    assert_eq!(all.items[0].service_count, 1);
    assert_eq!(all.items[0].dataset_count, 0);
    assert_eq!(all.items[1].origin_id, "origin-dcat-empty");
    assert_eq!(all.items[1].source_kind, OriginKind::Dcat);
    assert_eq!(all.items[1].publisher, Some("Civil registration"));
    assert_eq!(all.items[1].service_count, 0);
    assert_eq!(all.items[2].origin_id, "origin-dsp");
    assert_eq!(all.items[2].source_kind, OriginKind::Dsp);
    assert_eq!(
        all.items[2].participant_id,
        Some("urn:example:participant:civil")
    );
    assert_eq!(all.items[2].service_count, 1);
    assert_eq!(all.items[2].dataset_count, 1);

    // Absent participantId on DCAT origins never matches a participantId filter.
    let by_participant = directory
        .participants("participantId=urn:example:participant:civil")
        .unwrap();
    assert_eq!(by_participant.items.len(), 1);
    assert_eq!(by_participant.items[0].origin_id, "origin-dsp");
    assert!(directory
        .participants("participantId=urn:example:participant:civil&originId=origin-dcat")
        .unwrap()
        .items
        .is_empty());
    assert!(directory
        .search_catalog("participantId=urn:example:participant:civil&serviceKind=data-service")
        .unwrap()
        .items
        .is_empty());
    assert_eq!(
        directory
            .search_catalog("participantId=urn:example:participant:civil&serviceKind=dsp-connector")
            .unwrap()
            .items
            .len(),
        1
    );

    assert!(directory.participants("serviceId=urn:x").is_err());
    for bad in ["originId=", "participantId=%FF", "participantId=a+b"] {
        assert!(directory.participants(bad).is_err());
        assert!(directory.search_catalog(bad).is_err());
    }
    for catalog_only in ["originId=origin-a", "participantId=urn:example:civil"] {
        assert!(parse_service_filters(catalog_only).is_err());
    }
    let many = ["originId=a"; 101].join("&");
    assert!(directory.search_catalog(&many).is_err());
    assert!(directory.participants(&many).is_err());
    assert!(matches!(
        Directory::new(published(), 1, 10).unwrap().participants(""),
        Err(QueryError::ResultBoundExceeded)
    ));
}

#[test]
fn operation_lookup_distinguishes_missing_records_optional_operation_id_and_contract_url() {
    let mut index = published();
    index.operation_sets[0].operations.push(PublicOperation {
        operation_id: Some("list".into()),
        method: "POST".into(),
        path: "/".into(),
        summary: None,
    });
    revise(&mut index);
    let query = "recordId=office-hours";
    let limited = Directory::new(index.clone(), 1, 10).unwrap();
    assert!(matches!(
        limited.operations(query),
        Err(QueryError::ResultBoundExceeded)
    ));
    let directory = Directory::new(index, 10, 10).unwrap();
    let record = directory.operations(query).unwrap().unwrap();
    assert_eq!(record.items.len(), 2);
    assert_eq!(record.items[0].operation_id, None);
    assert_eq!(record.items[1].operation_id.as_deref(), Some("list"));
    assert_eq!(record.service_id, "urn:example:hours");
    assert_eq!(
        record.contract_url,
        Some("https://civil.example/openapi.json")
    );
    assert!(record.openapi_digest.is_some());
    assert!(directory.operations("recordId=no").unwrap().is_none());

    let dsp_ops = directory
        .operations("recordId=dsp-connector-a")
        .unwrap()
        .unwrap();
    assert!(dsp_ops.items.is_empty());
    assert!(dsp_ops.contract_url.is_none());
    assert!(dsp_ops.openapi_digest.is_none());

    let evidence = format!("recordId={}", directory.index().services[0].record_id);
    let empty = directory.operations(&evidence).unwrap().unwrap();
    assert!(
        empty.items.is_empty() && empty.openapi_digest.is_none() && empty.contract_url.is_none()
    );
    for bad in [
        "",
        "recordId=x&recordId=x",
        "recordId=x&originId=a",
        "recordId=a&serviceKind=evidence",
        "recordId=%FF",
    ] {
        assert!(matches!(
            directory.operations(bad),
            Err(QueryError::InvalidRequest)
        ));
    }
}

#[test]
fn ordinary_service_cannot_advertise_the_dsp_connector_profile() {
    let mut index = published();
    let service = index
        .data_services
        .iter_mut()
        .find(|service| service.record_id == "office-hours")
        .unwrap();
    service.conforms_to = vec![DSP_CONFORMS_TO.to_owned()];
    revise(&mut index);
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
}

#[test]
fn directory_revision_binds_claims_datasets_and_operation_contract_url() {
    let mut index = published();
    let bytes = canonical_index_bytes(&index).unwrap();
    assert_eq!(parse_index(&bytes).unwrap(), index);

    // Changing an empty origin's publisher invalidates the revision.
    index.origins[2]
        .publisher
        .as_mut()
        .unwrap()
        .name
        .as_mut()
        .unwrap()
        .push('x');
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    revise(&mut index);

    // Changing contract_url or openapi_digest or method invalidates the revision.
    index.operation_sets[0].contract_url = "https://civil.example/v2/openapi.json".into();
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    revise(&mut index);
    index.operation_sets[0].openapi_digest = format!("sha256:{}", "a".repeat(64));
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    revise(&mut index);
    index.operation_sets[0].operations[0].method = "POST".into();
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));

    // Structural invariants refused even when revision is recomputed.
    for change in 0..7 {
        let mut index = published();
        match change {
            0 => index.operation_sets[0].record_id = index.services[0].record_id.clone(),
            1 => {
                // Operation sets are refused on DSP connectors.
                index.operation_sets[0].record_id = "dsp-connector-a".into();
            }
            2 => {
                let pos = index
                    .data_services
                    .iter()
                    .position(|s| s.record_id == "office-hours")
                    .unwrap();
                index.data_services[pos].endpoint_url = None;
            }
            3 => index.operation_sets.push(index.operation_sets[0].clone()),
            4 => index.operation_sets[0].record_id = "missing".into(),
            5 => {
                // DCAT DataService must not carry participant_id.
                let pos = index
                    .data_services
                    .iter()
                    .position(|s| s.record_id == "office-hours")
                    .unwrap();
                index.data_services[pos].participant_id = Some("urn:forbidden".into());
            }
            _ => {
                // DSP dataset referencing an unknown connector record is refused.
                index.dsp_datasets[0].distributions[0].access_service_record_id = "missing".into();
            }
        }
        revise(&mut index);
        assert_eq!(
            canonical_index_bytes(&index),
            Err(IndexError::Invalid),
            "case {change}"
        );
    }
}

#[test]
fn operation_descriptors_are_bounded_unambiguous_and_allow_absent_operation_id() {
    let mut set = published().operation_sets.remove(0);
    for invalid in [
        "", "//", "/x/", "/../x", "/x?query", "/%20", "/{x}/{x}", "/{..}", "/x{y}", "/a#b",
    ] {
        set.operations[0].path = invalid.into();
        assert_eq!(
            validate_operation_set(&set),
            Err(IndexError::Invalid),
            "{invalid}"
        );
    }
    set.operations[0].path = "/{id}/a~b".into();
    set.operations[0].operation_id = None;
    validate_operation_set(&set).unwrap();

    // Two distinct operations without operation_id are valid when sorted by (method, path).
    let mut second = set.operations[0].clone();
    second.method = "POST".into();
    set.operations.push(second);
    validate_operation_set(&set).unwrap();
    set.operations.pop();

    for change in 0..9 {
        let mut set = set.clone();
        match change {
            0 => set.operations[0].operation_id = Some("x".repeat(129)),
            1 => set.operations[0].summary = Some(" \n".into()),
            2 => set.operations[0].method = "get".into(),
            3 => set.operations.clear(),
            4 => set.operations[0].path = format!("/{}", "x".repeat(2048)),
            5 => set.operations[0].summary = Some("x".repeat(513)),
            6 => {
                let mut other = set.operations[0].clone();
                other.operation_id = Some("other".into());
                other.path = "/{name}/a~b".into();
                set.operations.push(other);
            }
            7 => {
                set.operations[0].operation_id = Some("dup".into());
                let mut other = set.operations[0].clone();
                other.path = "/other".into();
                set.operations.push(other);
            }
            _ => set.contract_url = "https://civil.example/openapi.json?secret=1".into(),
        }
        assert!(validate_operation_set(&set).is_err(), "case {change}");
    }
}

#[test]
fn mixed_indexes_are_canonical_and_bind_content_separately_from_fetch_metadata() {
    let mut index = mixed_index();
    let bytes = canonical_index_bytes(&index).unwrap();
    assert_eq!(parse_index(&bytes).unwrap(), index);
    index.data_services[0].origin_content_digest = format!("sha256:{}", "b".repeat(64));
    assert_eq!(
        index.catalog_revision,
        index_catalog_revision(
            &index.services,
            &index.data_services,
            &index.dsp_datasets,
            &index.origins,
            &index.operation_sets,
        )
        .unwrap()
    );
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));

    let mut index = mixed_index();
    index.data_services[0].title.push('X');
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    index.data_services[0].endpoint_url = Some("https://civil.example/api?private=value".into());
    revise(&mut index);
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
}

#[test]
fn catalog_filters_all_three_service_kinds_with_one_shared_result_budget() {
    let directory = Directory::new(published(), 1, 10).unwrap();
    assert!(matches!(
        directory.search_catalog(""),
        Err(QueryError::ResultBoundExceeded)
    ));
    let record = directory
        .search_catalog("serviceKind=data-service&conformsTo=urn:example:hours-format")
        .unwrap();
    assert_eq!(record.items.len(), 1);
    assert!(record.dsp_datasets.is_empty());

    // DSP connector query includes both connector and its dataset against the shared bound.
    assert!(matches!(
        directory.search_catalog("serviceKind=dsp-connector"),
        Err(QueryError::ResultBoundExceeded)
    ));
    let wide = Directory::new(published(), 10, 10).unwrap();
    let dsp = wide.search_catalog("serviceKind=dsp-connector").unwrap();
    assert_eq!(dsp.items.len(), 1);
    assert_eq!(dsp.dsp_datasets.len(), 1);

    assert!(directory
        .search_catalog("serviceKind=evidence&recordId=office-hours")
        .unwrap()
        .items
        .is_empty());
    for invalid in [
        "evidenceType=urn:example:x",
        "jurisdiction=urn:example:x",
        "serviceKind=foo",
        "serviceKind=data-service&serviceKind=data-service",
        "serviceKind=dsp-connector&serviceKind=dsp-connector",
        "recordId=%FF",
    ] {
        assert!(
            matches!(
                directory.search_catalog(invalid),
                Err(QueryError::InvalidRequest)
            ),
            "{invalid}"
        );
    }
}

#[test]
fn dcat_export_uses_named_graphs_isolates_duplicate_iris_and_omits_offers() {
    let mut index = published();
    // Two origins use the same service and dataset IRIs for different claims.
    let second_origin = dcat_origin(
        "origin-dcat-2",
        "https://mirror.example/catalog.jsonld",
        None,
    );
    index.data_services.push(DataServiceRecord {
        record_id: "office-hours-mirror".into(),
        service_id: "urn:example:hours".into(),
        service_kind: DataServiceKind::DataService,
        title: "Mirror hours".into(),
        title_language: None,
        description: None,
        description_language: None,
        publisher: None,
        publisher_id: None,
        publisher_language: None,
        participant_id: None,
        endpoint_url: Some("https://mirror.example/api".into()),
        endpoint_description: None,
        conforms_to: Vec::new(),
        serves_datasets: vec![CatalogDatasetRef {
            id: "https://civil.example/datasets/hours".into(),
            title: Some("Mirror hours dataset".into()),
            title_language: None,
        }],
        origin_id: second_origin.origin_id.clone(),
        origin_url: second_origin.catalog_url.clone(),
        origin_content_digest: second_origin.content_digest.clone(),
        origin_fetched_at: second_origin.fetched_at.clone(),
    });
    index
        .data_services
        .sort_by(|a, b| a.record_id.cmp(&b.record_id));
    index.origins.push(second_origin);
    index.origins.sort_by(|a, b| a.origin_id.cmp(&b.origin_id));
    revise(&mut index);

    let directory = Directory::new(index, 10, 10).unwrap();
    let response = directory.search_catalog("").unwrap();
    let exported = serde_json::to_value(response.to_dcat()).unwrap();
    let graph = exported["@graph"].as_array().unwrap();
    assert_eq!(graph[0]["@type"], "dcat:Catalog");
    assert_eq!(graph[0]["dcat:version"], directory.index().catalog_revision);
    let records = graph[0]["dcat:record"].as_array().unwrap();
    // 1 evidence + 2 dcat data services + 1 dsp connector + 1 dsp dataset = 5 records.
    assert_eq!(records.len(), 5);
    assert_eq!(graph.len(), 6);

    // Find the two named graphs for urn:example:hours and verify isolation and preserved @id.
    let hours_records: Vec<_> = records
        .iter()
        .filter(|r| r["foaf:primaryTopic"]["@id"] == "urn:example:hours")
        .collect();
    assert_eq!(hours_records.len(), 2);
    assert_ne!(hours_records[0]["@id"], hours_records[1]["@id"]);
    assert!(graph[0].get("dcat:service").is_none());
    for (source, title, endpoint, dataset_title) in [
        (
            "https://civil.example/catalog.jsonld",
            serde_json::json!({"@value":"Office hours","@language":"en"}),
            "https://civil.example/api",
            serde_json::json!({"@value":"Office hours dataset","@language":"en"}),
        ),
        (
            "https://mirror.example/catalog.jsonld",
            serde_json::json!("Mirror hours"),
            "https://mirror.example/api",
            serde_json::json!("Mirror hours dataset"),
        ),
    ] {
        let rec = hours_records
            .iter()
            .find(|r| r["dct:source"]["@id"] == source)
            .unwrap();
        assert!(rec["dct:source"].get("prov:wasAttributedTo").is_none());
        let named = graph[1..].iter().find(|g| g["@id"] == rec["@id"]).unwrap();
        let nodes = named["@graph"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        let service = nodes
            .iter()
            .find(|n| n["@id"] == rec["foaf:primaryTopic"]["@id"])
            .unwrap();
        assert_eq!(service["dct:title"], title);
        assert_eq!(service["dcat:endpointURL"]["@id"], endpoint);
        let served = &service["dcat:servesDataset"][0]["@id"];
        assert_eq!(served, "https://civil.example/datasets/hours");
        let dataset = nodes.iter().find(|n| n["@id"] == *served).unwrap();
        assert_eq!(dataset["dct:title"], dataset_title);
    }

    // Verify DSP dataset named graph carries distribution + referenced connector and NO offers.
    let ds_record = records
        .iter()
        .find(|r| r["dct:identifier"] == "dsp-dataset-1")
        .unwrap();
    assert_eq!(
        ds_record["dct:source"]["prov:wasAttributedTo"]["dct:identifier"],
        "urn:example:participant:civil"
    );
    let ds_graph = graph[1..]
        .iter()
        .find(|g| g["@id"] == ds_record["@id"])
        .unwrap();
    let ds_nodes = ds_graph["@graph"].as_array().unwrap();
    assert_eq!(ds_nodes.len(), 2);
    assert_eq!(ds_nodes[0]["@type"], "dcat:Dataset");
    assert_eq!(ds_nodes[0]["dct:identifier"], "dataset-1");
    assert_eq!(
        ds_nodes[0]["dcat:distribution"][0]["dcat:accessService"]["@id"],
        "https://connector.example/service/1"
    );
    assert_eq!(ds_nodes[1]["@type"], "dcat:DataService");
    assert_eq!(ds_nodes[1]["@id"], "https://connector.example/service/1");
    assert_eq!(ds_nodes[1]["dct:conformsTo"][0]["@id"], DSP_CONFORMS_TO);
    let serialized = exported.to_string();
    assert!(!serialized.contains("hasPolicy"));
    assert!(!serialized.contains("odrl"));
}

#[tokio::test]
async fn json_counts_only_services_while_the_export_includes_dsp_datasets() {
    use axum::{body::Body, http::Request};
    use registry_discovery::{router, DiscoveryService};
    use std::{sync::Arc, time::Duration};
    use tower::ServiceExt;

    let directory = Directory::new(published(), 1, 10).unwrap();
    let service = Arc::new(DiscoveryService::new(directory, 1024 * 1024).unwrap());
    let app = router(service, 64 * 1024, Duration::from_secs(5)).unwrap();
    for (path, status) in [("/v1/catalog", 200), ("/v1/catalog.jsonld", 422)] {
        let uri = format!("{path}?serviceKind=dsp-connector");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "{path}");
    }
}

#[test]
fn evidence_only_upgrade_checks_the_full_export_before_startup() {
    let mut index = parse_index(include_bytes!(
        "../../../products/discovery/fixtures/project/discovery-index.json"
    ))
    .unwrap();
    let first = index.services[0].clone();
    index.services = (0..101)
        .map(|i| {
            let mut service = first.clone();
            service.record_id = format!("record-{i:03}");
            service.binding_id = format!("urn:example:binding:{i}");
            service.service_id = format!("urn:example:service:{i}");
            service
        })
        .collect();
    revise(&mut index);
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let root = tmp.path().join("package");
    let files = BTreeMap::from([(
        INDEX_FILE.to_owned(),
        canonical_index_bytes(&index).unwrap(),
    )]);
    let package = write_package(
        &root,
        &files,
        Some("evidence"),
        &package_limits(),
        PACKAGE_COMMAND,
    )
    .unwrap();
    let runtime = tmp.path().join("runtime.yaml");
    for limit in [100, 101] {
        fs::write(
            &runtime,
            format!(
                r#"apiVersion: id.registrystack.org/formats/discovery/runtime/v1
kind: DiscoveryRuntimeConfig
listener: {{ bind: 127.0.0.1:0, tlsTermination: loopback-plaintext, requestTimeoutMilliseconds: 10000 }}
package:
  root: {}
  expectedDigest: {}
limits:
  maximumRequestBytes: 65536
  maximumResponseBytes: 1048576
  maximumResultRecords: {limit}
  maximumResultAlternatives: 10
  shutdownGraceMilliseconds: 10000
logLevel: info
"#,
                root.display(),
                package.digest()
            ),
        )
        .unwrap();
        let check = check_runtime_with_package(&runtime, true, PRODUCTION);
        assert_eq!(
            check
                .diagnostics
                .iter()
                .any(|d| d.path == "/limits/maximumResultRecords"),
            limit == 100
        );
        let result = prepare(&runtime, PRODUCTION);
        if limit == 100 {
            assert!(result
                .err()
                .unwrap()
                .to_string()
                .contains("limits.maximumResultRecords"));
        } else {
            result.unwrap();
        }
    }
}

#[test]
fn pre_activation_checks_refuse_packages_exceeding_full_export_record_or_byte_bounds() {
    let index = published();
    let temporary = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let package_root = temporary.path().join("package");
    let files = BTreeMap::from([(
        INDEX_FILE.to_owned(),
        canonical_index_bytes(&index).unwrap(),
    )]);
    let package = write_package(
        &package_root,
        &files,
        Some("export-bounds"),
        &package_limits(),
        PACKAGE_COMMAND,
    )
    .unwrap();

    // 1. Package has 4 records (1 evidence + 1 dcat + 1 dsp connector + 1 dsp dataset), so
    // maximumResultRecords: 2 must be refused before activation and by offline check.
    let small_records_runtime = temporary.path().join("small-records.yaml");
    fs::write(
        &small_records_runtime,
        format!(
            r#"apiVersion: id.registrystack.org/formats/discovery/runtime/v1
kind: DiscoveryRuntimeConfig
listener: {{ bind: 127.0.0.1:0, tlsTermination: loopback-plaintext, requestTimeoutMilliseconds: 10000 }}
package:
  root: {}
  expectedDigest: {}
limits:
  maximumRequestBytes: 65536
  maximumResponseBytes: 1048576
  maximumResultRecords: 2
  maximumResultAlternatives: 10
  shutdownGraceMilliseconds: 10000
logLevel: info
"#,
            package_root.display(),
            package.digest()
        ),
    )
    .unwrap();

    let err = prepare(&small_records_runtime, PRODUCTION)
        .err()
        .expect("startup refuses when full export exceeds maximumResultRecords");
    assert!(
        err.to_string().contains("limits.maximumResultRecords"),
        "{err}"
    );
    let check = check_runtime_with_package(&small_records_runtime, true, PRODUCTION);
    assert!(
        check
            .diagnostics
            .iter()
            .any(|d| d.path == "/limits/maximumResultRecords"
                && d.message.contains("limits.maximumResultRecords")),
        "{:?}",
        check.diagnostics
    );

    // 2. Oversized title makes full DCAT export exceed MINIMUM_HTTP_RESPONSE_BYTES.
    let mut big = published();
    big.data_services[0].title = "\u{1f4c4}".repeat(registry_discovery::MAXIMUM_TEXT_CHARACTERS);
    revise(&mut big);
    let big_root = temporary.path().join("package-big");
    let big_files = BTreeMap::from([(INDEX_FILE.to_owned(), canonical_index_bytes(&big).unwrap())]);
    let big_pkg = write_package(
        &big_root,
        &big_files,
        Some("export-bytes"),
        &package_limits(),
        PACKAGE_COMMAND,
    )
    .unwrap();
    let small_bytes_runtime = temporary.path().join("small-bytes.yaml");
    fs::write(
        &small_bytes_runtime,
        format!(
            r#"apiVersion: id.registrystack.org/formats/discovery/runtime/v1
kind: DiscoveryRuntimeConfig
listener: {{ bind: 127.0.0.1:0, tlsTermination: loopback-plaintext, requestTimeoutMilliseconds: 10000 }}
package:
  root: {}
  expectedDigest: {}
limits:
  maximumRequestBytes: 65536
  maximumResponseBytes: {}
  maximumResultRecords: 100
  maximumResultAlternatives: 10
  shutdownGraceMilliseconds: 10000
logLevel: info
"#,
            big_root.display(),
            big_pkg.digest(),
            MINIMUM_HTTP_RESPONSE_BYTES,
        ),
    )
    .unwrap();

    let err = prepare(&small_bytes_runtime, PRODUCTION)
        .err()
        .expect("startup refuses when full export exceeds maximumResponseBytes");
    assert!(
        err.to_string().contains("limits.maximumResponseBytes"),
        "{err}"
    );
    let check = check_runtime_with_package(&small_bytes_runtime, true, PRODUCTION);
    assert!(
        check
            .diagnostics
            .iter()
            .any(|d| d.path == "/limits/maximumResponseBytes"
                && d.message.contains("limits.maximumResponseBytes")),
        "{:?}",
        check.diagnostics
    );
}

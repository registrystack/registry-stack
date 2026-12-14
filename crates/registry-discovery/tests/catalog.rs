// SPDX-License-Identifier: Apache-2.0

use registry_discovery::{
    canonical_index_bytes, full_catalog_revision, index_catalog_revision, parse_index,
    parse_service_filters, validate_operation_set, DataServiceKind, DataServiceRecord, Directory,
    DiscoveryIndex, IndexError, ManifestParticipant, OperationSet, PublicOperation, QueryError,
};

fn revise(index: &mut DiscoveryIndex) {
    index.catalog_revision = index_catalog_revision(
        &index.services,
        &index.data_services,
        &index.origins,
        &index.operation_sets,
    )
    .unwrap();
}

fn published() -> DiscoveryIndex {
    let mut index = mixed_index();
    let service = &mut index.data_services[0];
    service.endpoint_url = Some("https://civil.example/api".into());
    service.origin_id = "origin-b".into();
    service.origin_url = "https://civil.example/catalog.json".into();
    let mut origin = index.origins[0].clone();
    origin.origin_id.clone_from(&service.origin_id);
    origin.catalog_url.clone_from(&service.origin_url);
    origin.manifest = Some(ManifestParticipant {
        participant_id: service.participant_id.clone(),
        publisher: service.publisher.clone(),
    });
    index.origins.push(origin.clone());
    origin.origin_id = "origin-c".into();
    origin.catalog_url = "https://other.example/catalog.json".into();
    index.origins.push(origin);
    index.operation_sets.push(OperationSet {
        record_id: service.record_id.clone(),
        openapi_digest: format!("sha256:{}", "2".repeat(64)),
        operations: vec![PublicOperation {
            operation_id: "find".into(),
            method: "GET".into(),
            path: "/offices/{id}".into(),
            summary: Some("Find office hours".into()),
        }],
    });
    revise(&mut index);
    index
}

#[test]
fn participants_preserve_empty_origins_and_distinct_claims() {
    let old = Directory::new(mixed_index(), 10, 10).unwrap();
    assert_eq!(old.participants("").unwrap().items[0].service_count, 1);
    let directory = Directory::new(published(), 10, 10).unwrap();
    let rows = directory
        .participants("participantId=urn:example:civil")
        .unwrap();
    assert_eq!(rows.items.len(), 2);
    assert_eq!(rows.items[0].service_count, 1);
    assert_eq!(rows.items[1].service_count, 0);
    assert_eq!(rows.items[1].origin_id, "origin-c");
    let filters = "participantId=urn:example:civil&originId=origin-c";
    assert_eq!(directory.participants(filters).unwrap().items.len(), 1);
    assert!(directory.search_catalog(filters).unwrap().items.is_empty());
    assert_eq!(
        directory
            .search_catalog("originId=origin-a")
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        directory
            .search_catalog("participantId=urn:example:civil&participantId=no")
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
fn operation_lookup_distinguishes_missing_records_from_no_publication() {
    let mut index = published();
    let mut next = index.operation_sets[0].operations[0].clone();
    next.operation_id = "list".into();
    next.path = "/".into();
    index.operation_sets[0].operations.push(next);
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
    assert_eq!(record.service_id, "urn:example:hours");
    assert!(record.openapi_digest.is_some());
    assert!(directory.operations("recordId=no").unwrap().is_none());
    let evidence = format!("recordId={}", directory.index().services[0].record_id);
    let empty = directory.operations(&evidence).unwrap().unwrap();
    assert!(empty.items.is_empty() && empty.openapi_digest.is_none());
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
fn directory_revision_binds_claims_and_operation_bytes() {
    let mut index = published();
    let bytes = canonical_index_bytes(&index).unwrap();
    assert_eq!(parse_index(&bytes).unwrap(), index);
    index.origins[2]
        .manifest
        .as_mut()
        .unwrap()
        .publisher
        .push('x');
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    revise(&mut index);
    index.operation_sets[0].openapi_digest = format!("sha256:{}", "a".repeat(64));
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    revise(&mut index);
    index.operation_sets[0].operations[0].method = "POST".into();
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    for change in 0..5 {
        let mut index = published();
        match change {
            0 => index.origins[1]
                .manifest
                .as_mut()
                .unwrap()
                .publisher
                .push('x'),
            1 => index.operation_sets[0].record_id = index.services[0].record_id.clone(),
            2 => index.data_services[0].endpoint_url = None,
            3 => index.operation_sets.push(index.operation_sets[0].clone()),
            _ => index.operation_sets[0].record_id = "missing".into(),
        }
        revise(&mut index);
        assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    }
}

#[test]
fn operation_descriptors_are_bounded_and_unambiguous() {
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
    validate_operation_set(&set).unwrap();
    for change in 0..8 {
        let mut set = set.clone();
        match change {
            0 => set.operations[0].operation_id = "x".repeat(129),
            1 => set.operations[0].summary = Some(" \n".into()),
            2 => set.operations[0].method = "get".into(),
            3 => set.operations.clear(),
            4 => set.operations[0].path = format!("/{}", "x".repeat(2048)),
            5 => set.operations[0].summary = Some("x".repeat(513)),
            6 => {
                let mut other = set.operations[0].clone();
                other.operation_id = "other".into();
                other.path = "/{name}/a~b".into();
                set.operations.push(other);
            }
            _ => {
                let mut other = set.operations[0].clone();
                other.operation_id = "same".into();
                set.operations.push(other);
            }
        }
        assert!(validate_operation_set(&set).is_err());
    }
}

fn mixed_index() -> DiscoveryIndex {
    let mut index = parse_index(include_bytes!(
        "../../../products/discovery/fixtures/project/discovery-index.json"
    ))
    .unwrap();
    let origin = &index.origins[0];
    index.data_services.push(DataServiceRecord {
        record_id: "office-hours".into(),
        service_id: "urn:example:hours".into(),
        service_kind: DataServiceKind::DataService,
        title: "Office hours".into(),
        description: String::new(),
        publisher: "Civil registration".into(),
        participant_id: "urn:example:civil".into(),
        endpoint_url: None,
        endpoint_description: Some("https://civil.example/openapi.json".into()),
        conforms_to: vec!["urn:example:hours-format".into()],
        origin_id: origin.origin_id.clone(),
        origin_url: origin.catalog_url.clone(),
        origin_content_digest: origin.content_digest.clone(),
        origin_fetched_at: origin.fetched_at.clone(),
    });
    index.catalog_revision = full_catalog_revision(&index.services, &index.data_services).unwrap();
    index
}

#[test]
fn mixed_indexes_are_canonical_and_bind_content_separately_from_fetch_metadata() {
    let mut index = mixed_index();
    let bytes = canonical_index_bytes(&index).unwrap();
    assert_eq!(parse_index(&bytes).unwrap(), index);
    index.data_services[0].origin_content_digest = format!("sha256:{}", "b".repeat(64));
    assert_eq!(
        index.catalog_revision,
        full_catalog_revision(&index.services, &index.data_services).unwrap()
    );
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    let mut index = mixed_index();
    index.data_services[0].publisher.push('X');
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
    index.data_services[0].endpoint_url = Some("https://civil.example/api?private=value".into());
    index.catalog_revision = full_catalog_revision(&index.services, &index.data_services).unwrap();
    assert_eq!(canonical_index_bytes(&index), Err(IndexError::Invalid));
}

#[test]
fn catalog_filters_both_kinds_with_one_shared_result_budget() {
    let directory = Directory::new(mixed_index(), 1, 10).unwrap();
    assert!(matches!(
        directory.search_catalog(""),
        Err(QueryError::ResultBoundExceeded)
    ));
    let record = directory
        .search_catalog("serviceKind=data-service&conformsTo=urn:example:hours-format")
        .unwrap();
    assert_eq!(record.items.len(), 1);
    assert!(directory
        .search_catalog("serviceKind=evidence&recordId=office-hours")
        .unwrap()
        .items
        .is_empty());
    assert!(matches!(
        directory.search_catalog("serviceKind=evidence&serviceKind=data-service"),
        Err(QueryError::ResultBoundExceeded)
    ));
    for invalid in [
        "evidenceType=urn:example:x",
        "jurisdiction=urn:example:x",
        "serviceKind=foo",
        "serviceKind=data-service&serviceKind=data-service",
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
fn dcat_keeps_source_identity_and_does_not_offer_access() {
    let directory = Directory::new(mixed_index(), 10, 10).unwrap();
    let response = directory
        .search_catalog("serviceKind=data-service")
        .unwrap();
    let catalog = serde_json::to_value(response.to_dcat()).unwrap();
    assert_eq!(catalog["@type"], "dcat:Catalog");
    assert_eq!(catalog["dcat:version"], directory.index().catalog_revision);
    let service = &catalog["dcat:service"][0];
    assert_eq!(service["@type"], "dcat:DataService");
    assert_eq!(service["dct:identifier"], "urn:example:hours");
    assert_eq!(
        catalog["dcat:record"][0]["dct:source"]["@id"],
        directory.index().origins[0].catalog_url
    );
    assert_eq!(
        service["dcat:endpointDescription"]["@id"],
        "https://civil.example/openapi.json"
    );
    assert!(service.get("dcat:endpointURL").is_none());
    assert!(service.get("dct:source").is_none());
    assert!(service.get("dct:publisher").is_none());
    assert!(service.get("prov:wasAttributedTo").is_none());
    let source = &catalog["dcat:record"][0]["dct:source"];
    assert_eq!(source["dct:publisher"]["foaf:name"], "Civil registration");
    assert_eq!(
        source["prov:wasAttributedTo"]["dct:identifier"],
        "urn:example:civil"
    );
    assert!(catalog.get("dcat:dataset").is_none());
    assert!(!catalog.to_string().contains("hasPolicy"));
}

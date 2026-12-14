// SPDX-License-Identifier: Apache-2.0

use registry_discovery::{
    canonical_index_bytes, full_catalog_revision, parse_index, DataServiceKind, DataServiceRecord,
    Directory, DiscoveryIndex, IndexError, QueryError,
};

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

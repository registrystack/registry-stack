// SPDX-License-Identifier: Apache-2.0

mod support;

use registry_manifest_core::dcat_reader::{
    parse_dcat_catalog, DcatDataset, DcatLocalizedText, DcatPublisher, DcatReadError,
    MAX_DCAT_INPUT_BYTES, MAX_DCAT_JSON_DEPTH,
};
use registry_manifest_core::{compile_manifest, render_base_dcat};

const DOC_URL: &str = "https://social.example.org/catalog.jsonld";

#[test]
fn parses_standalone_openspp_dcat_catalog_without_manifest_or_description() {
    let raw = br#"{
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/",
            "foaf": "http://xmlns.com/foaf/0.1/"
        },
        "@id": "https://social.example.org/catalog",
        "@type": "dcat:Catalog",
        "dct:title": "Social registry services",
        "dct:publisher": {
            "@id": "https://social.example.org/office",
            "@type": "foaf:Agent",
            "foaf:name": "Social Registry Office"
        },
        "dcat:dataset": [
            {
                "@id": "https://social.example.org/datasets/individuals",
                "@type": "dcat:Dataset",
                "dct:title": "Individual registrations"
            }
        ],
        "dcat:service": [
            {
                "@id": "https://social.example.org/services/openspp",
                "@type": "dcat:DataService",
                "dct:title": "OpenSPP individual status",
                "dcat:endpointURL": { "@id": "https://adapter.example.org/govstack/registries" },
                "dcat:endpointDescription": { "@id": "https://adapter.example.org/status.openapi.json" },
                "dcat:servesDataset": [
                    { "@id": "https://social.example.org/datasets/individuals" }
                ]
            }
        ]
    }"#;

    let parsed = parse_dcat_catalog(raw, DOC_URL).expect("standalone DCAT catalog parses");
    assert_eq!(
        parsed.catalog_id.as_deref(),
        Some("https://social.example.org/catalog")
    );
    assert_eq!(
        parsed.title,
        Some(DcatLocalizedText {
            value: "Social registry services".to_owned(),
            language: None,
        })
    );
    assert_eq!(
        parsed.publisher,
        Some(DcatPublisher {
            id: Some("https://social.example.org/office".to_owned()),
            name: Some(DcatLocalizedText {
                value: "Social Registry Office".to_owned(),
                language: None,
            }),
        })
    );
    assert_eq!(parsed.datasets.len(), 1);
    assert_eq!(
        parsed.datasets[0],
        DcatDataset {
            id: "https://social.example.org/datasets/individuals".to_owned(),
            title: Some(DcatLocalizedText {
                value: "Individual registrations".to_owned(),
                language: None,
            }),
            description: None,
        }
    );
    assert_eq!(parsed.services.len(), 1);
    let service = &parsed.services[0];
    assert_eq!(service.id, "https://social.example.org/services/openspp");
    assert_eq!(service.title.value, "OpenSPP individual status");
    assert!(service.description.is_none());
    assert!(service.publisher.is_none());
    assert_eq!(
        service.endpoint_url.as_deref(),
        Some("https://adapter.example.org/govstack/registries")
    );
    assert_eq!(
        service.endpoint_description.as_deref(),
        Some("https://adapter.example.org/status.openapi.json")
    );
    assert_eq!(service.serves_datasets, parsed.datasets);
    assert!(!parsed.has_policy_claims);
}

#[test]
fn equivalent_jsonld_serializations_produce_identical_catalog() {
    let standard = br#"{
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/",
            "foaf": "http://xmlns.com/foaf/0.1/",
            "dcat:endpointURL": { "@type": "@id" },
            "dcat:endpointDescription": { "@type": "@id" },
            "dcat:servesDataset": { "@type": "@id" },
            "dct:conformsTo": { "@type": "@id" }
        },
        "@id": "https://social.example.org/catalog",
        "@type": "dcat:Catalog",
        "dct:title": "Social registry services",
        "dct:publisher": {
            "@id": "https://social.example.org/office",
            "foaf:name": "Social Registry Office"
        },
        "dcat:dataset": [
            {
                "@id": "https://social.example.org/datasets/individuals",
                "@type": "dcat:Dataset",
                "dct:title": "Individual registrations"
            }
        ],
        "dcat:service": [
            {
                "@id": "https://social.example.org/services/openspp",
                "@type": "dcat:DataService",
                "dct:title": "OpenSPP individual status",
                "dcat:endpointURL": "https://adapter.example.org/govstack/registries",
                "dcat:endpointDescription": "https://adapter.example.org/status.openapi.json",
                "dct:conformsTo": [
                    "https://spec.openapis.org/oas/v3.1.0",
                    "https://govstack.global/specs/digital-registries"
                ],
                "dcat:servesDataset": ["https://social.example.org/datasets/individuals"]
            }
        ]
    }"#;

    let alternate_prefixes = br#"{
        "@context": {
            "cat": "http://www.w3.org/ns/dcat#",
            "dc": "http://purl.org/dc/terms/",
            "org": "http://xmlns.com/foaf/0.1/",
            "ex": "https://example.invalid/ignored#"
        },
        "cat:service": [
            {
                "cat:servesDataset": [{ "@id": "https://social.example.org/datasets/individuals" }],
                "dc:conformsTo": [
                    { "@id": "https://govstack.global/specs/digital-registries" },
                    { "@id": "https://spec.openapis.org/oas/v3.1.0" }
                ],
                "cat:endpointDescription": { "@id": "https://adapter.example.org/status.openapi.json" },
                "cat:endpointURL": { "@id": "https://adapter.example.org/govstack/registries" },
                "dc:title": "OpenSPP individual status",
                "@type": "cat:DataService",
                "@id": "https://social.example.org/services/openspp",
                "ex:extra": "ignored harmless property"
            }
        ],
        "cat:dataset": [
            {
                "dc:title": "Individual registrations",
                "@type": "cat:Dataset",
                "@id": "https://social.example.org/datasets/individuals"
            }
        ],
        "dc:publisher": {
            "org:name": "Social Registry Office",
            "@id": "https://social.example.org/office"
        },
        "dc:title": "Social registry services",
        "@type": "cat:Catalog",
        "@id": "https://social.example.org/catalog"
    }"#;

    let expanded = br#"[
        {
            "@id": "https://social.example.org/catalog",
            "@type": ["http://www.w3.org/ns/dcat#Catalog"],
            "http://purl.org/dc/terms/title": [{ "@value": "Social registry services" }],
            "http://purl.org/dc/terms/publisher": [{
                "@id": "https://social.example.org/office",
                "http://xmlns.com/foaf/0.1/name": [{ "@value": "Social Registry Office" }]
            }],
            "http://www.w3.org/ns/dcat#dataset": [{
                "@id": "https://social.example.org/datasets/individuals",
                "@type": ["http://www.w3.org/ns/dcat#Dataset"],
                "http://purl.org/dc/terms/title": [{ "@value": "Individual registrations" }]
            }],
            "http://www.w3.org/ns/dcat#service": [{
                "@id": "https://social.example.org/services/openspp",
                "@type": ["http://www.w3.org/ns/dcat#DataService"],
                "http://purl.org/dc/terms/title": [{ "@value": "OpenSPP individual status" }],
                "http://www.w3.org/ns/dcat#endpointURL": [{ "@id": "https://adapter.example.org/govstack/registries" }],
                "http://www.w3.org/ns/dcat#endpointDescription": [{ "@id": "https://adapter.example.org/status.openapi.json" }],
                "http://purl.org/dc/terms/conformsTo": [
                    { "@id": "https://spec.openapis.org/oas/v3.1.0" },
                    { "@id": "https://govstack.global/specs/digital-registries" }
                ],
                "http://www.w3.org/ns/dcat#servesDataset": [{ "@id": "https://social.example.org/datasets/individuals" }]
            }]
        }
    ]"#;

    let graph_wrapper = br#"{
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/",
            "foaf": "http://xmlns.com/foaf/0.1/"
        },
        "@graph": [
            {
                "@id": "https://social.example.org/office",
                "@type": "foaf:Agent",
                "foaf:name": "Social Registry Office"
            },
            {
                "@id": "https://social.example.org/datasets/individuals",
                "@type": "dcat:Dataset",
                "dct:title": "Individual registrations"
            },
            {
                "@id": "https://social.example.org/services/openspp",
                "@type": "dcat:DataService",
                "dct:title": "OpenSPP individual status",
                "dcat:endpointURL": { "@id": "https://adapter.example.org/govstack/registries" },
                "dcat:endpointDescription": { "@id": "https://adapter.example.org/status.openapi.json" },
                "dct:conformsTo": [
                    { "@id": "https://spec.openapis.org/oas/v3.1.0" },
                    { "@id": "https://govstack.global/specs/digital-registries" }
                ],
                "dcat:servesDataset": [{ "@id": "https://social.example.org/datasets/individuals" }]
            },
            {
                "@id": "https://social.example.org/catalog",
                "@type": "dcat:Catalog",
                "dct:title": "Social registry services",
                "dct:publisher": { "@id": "https://social.example.org/office" },
                "dcat:dataset": [{ "@id": "https://social.example.org/datasets/individuals" }],
                "dcat:service": [{ "@id": "https://social.example.org/services/openspp" }]
            }
        ]
    }"#;

    let expected = parse_dcat_catalog(standard, DOC_URL).expect("standard form");
    assert_eq!(
        parse_dcat_catalog(alternate_prefixes, DOC_URL).expect("alternate prefixes"),
        expected
    );
    assert_eq!(
        parse_dcat_catalog(expanded, DOC_URL).expect("expanded form"),
        expected
    );
    assert_eq!(
        parse_dcat_catalog(graph_wrapper, DOC_URL).expect("@graph form"),
        expected
    );
}

#[test]
fn resolves_relative_manifest_ids_and_reads_manifest_rendered_dcat() {
    let manifest = support::from_yaml(include_str!(
        "../../../products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml"
    ))
    .expect("manifest fixture parses");
    let compiled = compile_manifest(&manifest).expect("compile");
    let rendered = render_base_dcat(&compiled);
    let bytes = serde_json::to_vec(&rendered).expect("serialize");

    let doc_url = "https://civil-registration.example.gov/metadata/dcat.jsonld";
    let parsed = parse_dcat_catalog(&bytes, doc_url).expect("Manifest DCAT parses cleanly");
    assert_eq!(parsed.catalog_id.as_deref(), Some(doc_url));
    assert_eq!(parsed.datasets.len(), 1);
    assert_eq!(
        parsed.datasets[0].id,
        "https://civil-registration.example.gov/metadata/dcat.jsonld#dataset-vital-events"
    );
    assert_eq!(
        parsed.datasets[0].title.as_ref().map(|t| t.value.as_str()),
        Some("Vital Events")
    );
    assert!(parsed.datasets[0].description.is_none());
    assert!(parsed.services.is_empty());
    assert!(!parsed.has_policy_claims);
}

#[test]
fn honors_supported_base_and_rejects_unsupported_base() {
    let with_base = br#"{
        "@context": {
            "@base": "https://alt.example.org/catalog/",
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/"
        },
        "@id": "root",
        "@type": "dcat:Catalog",
        "dcat:service": [{
            "@id": "services/lookup",
            "@type": "dcat:DataService",
            "dct:title": "Lookup"
        }]
    }"#;
    let parsed = parse_dcat_catalog(with_base, DOC_URL).expect("valid @base works");
    assert_eq!(
        parsed.catalog_id.as_deref(),
        Some("https://alt.example.org/catalog/root")
    );
    assert_eq!(
        parsed.services[0].id,
        "https://alt.example.org/catalog/services/lookup"
    );

    for bad_base in [
        r#"{ "@context": { "@base": null, "dcat": "http://www.w3.org/ns/dcat#" }, "@type": "dcat:Catalog" }"#,
        r#"{ "@context": { "@base": "file:///etc/passwd", "dcat": "http://www.w3.org/ns/dcat#" }, "@type": "dcat:Catalog" }"#,
        r#"{ "@context": { "@base": "javascript:alert(1)", "dcat": "http://www.w3.org/ns/dcat#" }, "@type": "dcat:Catalog" }"#,
        r#"{ "@context": { "@base": 42, "dcat": "http://www.w3.org/ns/dcat#" }, "@type": "dcat:Catalog" }"#,
    ] {
        assert_eq!(
            parse_dcat_catalog(bad_base.as_bytes(), DOC_URL),
            Err(DcatReadError::UnsupportedBase),
            "{bad_base}"
        );
    }
    assert_eq!(
        parse_dcat_catalog(with_base, "file:///etc/passwd"),
        Err(DcatReadError::UnsupportedBase)
    );
}

#[test]
fn rejects_remote_context_and_import_offline() {
    let remote_string = br#"{
        "@context": "https://www.w3.org/ns/dcat.jsonld",
        "@type": "Catalog"
    }"#;
    assert_eq!(
        parse_dcat_catalog(remote_string, DOC_URL),
        Err(DcatReadError::RemoteContextNotAllowed)
    );

    let remote_in_array = br#"{
        "@context": [
            { "dcat": "http://www.w3.org/ns/dcat#" },
            "https://example.org/context.jsonld"
        ],
        "@type": "dcat:Catalog"
    }"#;
    assert_eq!(
        parse_dcat_catalog(remote_in_array, DOC_URL),
        Err(DcatReadError::RemoteContextNotAllowed)
    );

    let import_ctx = br#"{
        "@context": {
            "@import": "https://example.org/imported.jsonld",
            "dcat": "http://www.w3.org/ns/dcat#"
        },
        "@type": "dcat:Catalog"
    }"#;
    assert_eq!(
        parse_dcat_catalog(import_ctx, DOC_URL),
        Err(DcatReadError::RemoteContextNotAllowed)
    );
}

#[test]
fn rejects_duplicate_json_keys_and_preserves_language_tags_deterministically() {
    let duplicate_keys = br#"{
        "@context": { "dcat": "http://www.w3.org/ns/dcat#", "dct": "http://purl.org/dc/terms/" },
        "@type": "dcat:Catalog",
        "dct:title": "First",
        "dct:title": "Second"
    }"#;
    assert_eq!(
        parse_dcat_catalog(duplicate_keys, DOC_URL),
        Err(DcatReadError::InvalidJson)
    );

    let french_only = br#"{
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/",
            "foaf": "http://xmlns.com/foaf/0.1/"
        },
        "@type": "dcat:Catalog",
        "dct:title": { "@value": "Registre social", "@language": "fr" },
        "dct:publisher": {
            "@type": "foaf:Agent",
            "foaf:name": { "@value": "Direction sociale", "@language": "fr" }
        },
        "dcat:service": [{
            "@id": "https://social.example.org/services/status",
            "@type": "dcat:DataService",
            "dct:title": [
                { "@value": "Statut individuel", "@language": "fr" },
                { "@value": "Individual status", "@language": "en" }
            ]
        }]
    }"#;
    let parsed = parse_dcat_catalog(french_only, DOC_URL).expect("multilingual parses");
    assert_eq!(
        parsed.title,
        Some(DcatLocalizedText {
            value: "Registre social".to_owned(),
            language: Some("fr".to_owned()),
        })
    );
    assert_eq!(
        parsed.publisher,
        Some(DcatPublisher {
            id: None,
            name: Some(DcatLocalizedText {
                value: "Direction sociale".to_owned(),
                language: Some("fr".to_owned()),
            }),
        })
    );
    assert_eq!(
        parsed.services[0].title,
        DcatLocalizedText {
            value: "Individual status".to_owned(),
            language: Some("en".to_owned()),
        }
    );

    // Same language tag with conflicting values must fail closed.
    let conflicting_lang = br#"{
        "@context": { "dcat": "http://www.w3.org/ns/dcat#", "dct": "http://purl.org/dc/terms/" },
        "@type": "dcat:Catalog",
        "dct:title": [
            { "@value": "One", "@language": "en" },
            { "@value": "Two", "@language": "en" }
        ]
    }"#;
    assert_eq!(
        parse_dcat_catalog(conflicting_lang, DOC_URL),
        Err(DcatReadError::InvalidCatalogStructure)
    );
}

#[test]
fn retains_publisher_with_zero_services_and_flags_policy_claims() {
    let empty_services = br#"{
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/",
            "odrl": "http://www.w3.org/ns/odrl/2/"
        },
        "@id": "https://social.example.org/catalog",
        "@type": "dcat:Catalog",
        "dct:publisher": "Social Registry Office",
        "dcat:dataset": [{
            "@id": "https://social.example.org/datasets/individuals",
            "@type": "dcat:Dataset",
            "odrl:hasPolicy": { "@id": "https://social.example.org/policies/p1", "@type": "odrl:Offer" }
        }]
    }"#;
    let parsed = parse_dcat_catalog(empty_services, DOC_URL).expect("zero services parses");
    assert_eq!(
        parsed.publisher,
        Some(DcatPublisher {
            id: None,
            name: Some(DcatLocalizedText {
                value: "Social Registry Office".to_owned(),
                language: None,
            }),
        })
    );
    assert!(parsed.services.is_empty());
    assert!(parsed.has_policy_claims);
}

#[test]
fn rejects_invalid_structure_missing_catalog_oversize_and_deep_nesting() {
    let blank_service = br#"{
        "@context": { "dcat": "http://www.w3.org/ns/dcat#", "dct": "http://purl.org/dc/terms/" },
        "@type": "dcat:Catalog",
        "dcat:service": [{
            "@type": "dcat:DataService",
            "dct:title": "Unnamed service"
        }]
    }"#;
    assert_eq!(
        parse_dcat_catalog(blank_service, DOC_URL),
        Err(DcatReadError::InvalidCatalogStructure)
    );

    let conflicting_endpoints = br#"{
        "@context": { "dcat": "http://www.w3.org/ns/dcat#", "dct": "http://purl.org/dc/terms/" },
        "@type": "dcat:Catalog",
        "dcat:service": [{
            "@id": "https://social.example.org/services/openspp",
            "@type": "dcat:DataService",
            "dct:title": "OpenSPP",
            "dcat:endpointURL": [
                { "@id": "https://a.example.org/api" },
                { "@id": "https://b.example.org/api" }
            ]
        }]
    }"#;
    assert_eq!(
        parse_dcat_catalog(conflicting_endpoints, DOC_URL),
        Err(DcatReadError::InvalidCatalogStructure)
    );

    let missing_catalog = br#"{
        "@context": { "dcat": "http://www.w3.org/ns/dcat#" },
        "@id": "https://social.example.org/datasets/individuals",
        "@type": "dcat:Dataset"
    }"#;
    assert_eq!(
        parse_dcat_catalog(missing_catalog, DOC_URL),
        Err(DcatReadError::MissingOrAmbiguousCatalog)
    );

    let two_catalogs = br#"{
        "@context": { "dcat": "http://www.w3.org/ns/dcat#" },
        "@graph": [
            { "@id": "https://social.example.org/c1", "@type": "dcat:Catalog" },
            { "@id": "https://social.example.org/c2", "@type": "dcat:Catalog" }
        ]
    }"#;
    assert_eq!(
        parse_dcat_catalog(two_catalogs, DOC_URL),
        Err(DcatReadError::MissingOrAmbiguousCatalog)
    );

    let oversized = vec![b' '; MAX_DCAT_INPUT_BYTES + 1];
    assert_eq!(
        parse_dcat_catalog(&oversized, DOC_URL),
        Err(DcatReadError::TooLarge)
    );

    let mut deep = String::new();
    for _ in 0..=MAX_DCAT_JSON_DEPTH {
        deep.push_str(r#"{"a":"#);
    }
    deep.push('1');
    for _ in 0..=MAX_DCAT_JSON_DEPTH {
        deep.push('}');
    }
    assert_eq!(
        parse_dcat_catalog(deep.as_bytes(), DOC_URL),
        Err(DcatReadError::InvalidJson)
    );
}

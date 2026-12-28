use crate::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

const REVISION: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn field(id: &str, api_name: &str) -> Value {
    json!({
        "id": id,
        "apiName": api_name,
        "label": "Response-controlled presentation",
        "schema": {
            "type": "string",
            "x-future-schema-key": {"kept": true}
        },
        "required": true,
        "nullable": false,
        "readOnly": false,
        "removable": false
    })
}

fn operation(
    id: &str,
    method: &str,
    path: &str,
    kind: &str,
    required_capabilities: Value,
    request: Value,
    writable_fields: (Value, Value),
) -> Value {
    let (create_writable, patch_writable) = writable_fields;
    json!({
        "id": id,
        "method": method,
        "path": path,
        "operation": kind,
        "sourceRecordType": "company",
        "responseRecordType": "company",
        "accessProfile": "company-writer",
        "requiredCapabilities": required_capabilities,
        "recordTypeLabel": "Companies",
        "identifier": {"apiName": "id", "location": "envelope"},
        "titleFields": ["legal-name"],
        "fields": [field("legal-name", "legalName")],
        "readableFields": ["legal-name"],
        "readableRequestFields": [],
        "createWritableFields": create_writable,
        "patchWritableFields": patch_writable,
        "selectors": [],
        "query": null,
        "request": request
    })
}

fn fixture() -> Value {
    let create_request = json!({
        "fieldNames": "api",
        "queryParameters": [],
        "body": "data_envelope",
        "contentType": "application/json",
        "idempotencyKeyRequired": true,
        "mutationSemantics": "direct",
        "schema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["data"],
            "properties": {"data": {"type": "object"}},
            "x-open-extension": "retained"
        }
    });
    let patch_request = json!({
        "fieldNames": "api",
        "queryParameters": [],
        "body": "json_patch",
        "contentType": "application/json-patch+json",
        "patchPathPrefix": "/data/",
        "patchOperations": ["add", "replace", "test"],
        "removeSemantics": "set_null",
        "ifMatchRequired": true,
        "idempotencyKeyRequired": true,
        "mutationSemantics": "direct",
        "schema": {"type": "array", "items": {"oneOf": [{"type": "object"}]}}
    });
    let get_request = json!({"fieldNames": "api", "queryParameters": ["$select"]});
    json!({
        "id": "business-registry",
        "version": "1.2.3",
        "revision": REVISION,
        "metadataVersion": "2",
        "recordTypes": [{
            "id": "company",
            "datasetIdentifier": "legal-entities",
            "route": "companies",
            "operations": [
                {"operation": "create", "accessProfile": "company-writer"},
                {"operation": "patch", "accessProfile": "company-writer"},
                {"operation": "get", "accessProfile": "company-writer"}
            ],
            "readableFields": ["legal-name"],
            "schema": "/v1/schemas/company"
        }],
        "operations": [
            operation(
                "records.company.create", "POST", "/v1/records/companies", "create",
                json!([]), create_request, (json!(["legal-name"]), json!([]))
            ),
            operation(
                "records.company.patch", "PATCH", "/v1/records/companies/{record_id}", "patch",
                json!([]), patch_request, (json!([]), json!(["legal-name"]))
            ),
            operation(
                "records.company.get", "GET", "/v1/records/companies/{record_id}", "get",
                json!([]), get_request, (json!([]), json!([]))
            )
        ],
        "actions": [{"id": "future-action", "openShape": {"retained": true}}]
    })
}

fn parse(value: &Value) -> BRegMetadata {
    BRegMetadata::from_slice(&serde_json::to_vec(value).unwrap())
        .unwrap()
        .bind_source("https://registry.example/v1/".to_owned())
}

fn statistical_dataset() -> Value {
    json!({
        "id": "company-counts",
        "unitType": "company",
        "periodKind": "flow",
        "granularity": "month",
        "firstPeriod": "2025-01",
        "dimensions": [{
            "field": "category",
            "vocabulary": "company-category",
            "codes": ["Registered", "other", "_U"]
        }],
        "disclosure": {
            "method": "minimum-count-and-rounding",
            "contributor": { "type": "each-record" }
        },
        "definitionDigest": REVISION,
        "operations": [
            "read-live",
            "read-exact",
            "list-releases",
            "list-release-definitions",
            "read-latest-release",
            "read-release-version",
            "read-released-series"
        ]
    })
}

#[test]
fn runtime_v2_accepts_statistical_datasets_without_adding_entity_authority() {
    let mut mixed = fixture();
    mixed["statisticalDatasets"] = json!([statistical_dataset()]);
    let metadata = parse(&mixed);
    assert_eq!(
        metadata.statistical_datasets(),
        Some(&mixed["statisticalDatasets"])
    );
    assert_eq!(metadata.operations().len(), 3);
    assert!(metadata
        .select_direct_write("records.company.create", "company-writer")
        .is_ok());

    let mut release_only = mixed;
    release_only["recordTypes"] = json!([]);
    release_only["operations"] = json!([]);
    release_only["statisticalDatasets"][0]["operations"] = json!([
        "list-releases",
        "list-release-definitions",
        "read-latest-release",
        "read-release-version",
        "read-released-series"
    ]);
    release_only.as_object_mut().unwrap().remove("actions");
    let metadata = parse(&release_only);
    assert!(metadata.operations().is_empty());
    assert_eq!(
        metadata.statistical_datasets(),
        Some(&release_only["statisticalDatasets"])
    );
    assert_eq!(
        metadata
            .select_direct_write("records.company.create", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );

    let mut empty = fixture();
    empty["statisticalDatasets"] = json!([]);
    assert_eq!(parse(&empty).statistical_datasets(), Some(&json!([])));
}

#[test]
fn statistical_metadata_exposes_typed_measures_and_optional_display() {
    let mut source = fixture();
    source["statisticalDatasets"] = json!([statistical_dataset()]);
    let legacy = parse(&source);
    let descriptor = &legacy.statistical_dataset_descriptors().unwrap()[0];
    assert_eq!(descriptor.unit_type, "company");
    assert_eq!(
        descriptor.disclosure,
        BRegStatisticalDisclosure::MinimumCountAndRounding {
            contributor: BRegStatisticalContributor::EachRecord,
        }
    );
    assert!(descriptor.measures.is_none());
    assert!(descriptor.display.is_none());
    assert!(descriptor.dimensions[0].code_labels.is_empty());

    let dataset = &mut source["statisticalDatasets"][0];
    dataset["disclosure"] = json!({
        "method": "minimum-count-and-rounding",
        "contributor": { "type": "field", "field": "owner" }
    });
    dataset["dimensions"][0]["codeLabels"] =
        json!({"Registered": "Registered company", "other": "Other company"});
    dataset["display"] = json!({"description": "Registered companies"});
    dataset["measures"] = json!([
        {"id":"count","type":"count","display":{"label":"Companies"},"futureDetail":{"enabled":true}},
        {"id":"owners","type":"distinct-count","field":"owner"},
        {"id":"total","type":"sum","field":"amount","scale":2},
        {"id":"mean","type":"mean","field":"amount","scale":3},
        {"id":"ratio","type":"ratio","numerator":"total","denominator":"count","scale":2},
        {"id":"median","type":"percentile","field":"amount","percentile":50,"scale":2}
    ]);
    let parsed = parse(&source);
    let descriptor = &parsed.statistical_dataset_descriptors().unwrap()[0];
    assert_eq!(
        descriptor.disclosure,
        BRegStatisticalDisclosure::MinimumCountAndRounding {
            contributor: BRegStatisticalContributor::Field {
                field: "owner".to_owned(),
            },
        }
    );
    assert_eq!(
        descriptor.dimensions[0].code_labels,
        BTreeMap::from([
            ("Registered".to_owned(), "Registered company".to_owned()),
            ("other".to_owned(), "Other company".to_owned()),
        ])
    );
    assert_eq!(
        descriptor.display.as_ref().unwrap().description.as_deref(),
        Some("Registered companies")
    );
    let measures = descriptor.measures.as_deref().unwrap();
    assert_eq!(measures.len(), 6);
    assert_eq!(
        measures[0].display.as_ref().unwrap().label.as_deref(),
        Some("Companies")
    );
    assert!(matches!(
        measures[5].measure,
        BRegStatisticalMeasure::Percentile { percentile: 50, .. }
    ));
    assert_eq!(
        parsed.statistical_datasets(),
        Some(&source["statisticalDatasets"])
    );

    source["statisticalDatasets"][0]["disclosure"] = json!({"method": "exact-public-values"});
    let exact = parse(&source);
    assert_eq!(
        exact.statistical_dataset_descriptors().unwrap()[0].disclosure,
        BRegStatisticalDisclosure::ExactPublicValues
    );
}

#[test]
fn statistical_dataset_metadata_validates_known_domains_and_periods() {
    type MetadataMutation = fn(&mut Value);
    let cases: &[(&str, BRegMetadataErrorKind, MetadataMutation)] = &[
        (
            "non-array datasets",
            BRegMetadataErrorKind::Shape,
            |value| {
                value["statisticalDatasets"] = json!({});
            },
        ),
        ("null datasets", BRegMetadataErrorKind::Shape, |value| {
            value["statisticalDatasets"] = Value::Null;
        }),
        (
            "offline profile projection",
            BRegMetadataErrorKind::Shape,
            |value| {
                value["statisticalDatasets"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("operations");
                value["statisticalDatasets"][0]["accessProfiles"] =
                    json!({"reader": ["read-live"]});
            },
        ),
        ("missing unitType", BRegMetadataErrorKind::Shape, |value| {
            value["statisticalDatasets"][0]
                .as_object_mut()
                .unwrap()
                .remove("unitType");
        }),
        (
            "legacy unit without unitType",
            BRegMetadataErrorKind::Shape,
            |value| {
                let obj = value["statisticalDatasets"][0].as_object_mut().unwrap();
                obj.remove("unitType");
                obj.insert("unit".to_owned(), json!("company"));
            },
        ),
        (
            "missing disclosure",
            BRegMetadataErrorKind::Shape,
            |value| {
                value["statisticalDatasets"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("disclosure");
            },
        ),
        (
            "protected disclosure without contributor",
            BRegMetadataErrorKind::Shape,
            |value| {
                value["statisticalDatasets"][0]["disclosure"] = json!({
                    "method": "minimum-count-and-rounding"
                });
            },
        ),
        (
            "field contributor without field",
            BRegMetadataErrorKind::Shape,
            |value| {
                value["statisticalDatasets"][0]["disclosure"] = json!({
                    "method": "minimum-count-and-rounding",
                    "contributor": { "type": "field" }
                });
            },
        ),
        (
            "duplicate dataset",
            BRegMetadataErrorKind::DuplicateIdentifier,
            |value| {
                value["statisticalDatasets"]
                    .as_array_mut()
                    .unwrap()
                    .push(statistical_dataset());
            },
        ),
        (
            "wrong period granularity",
            BRegMetadataErrorKind::Shape,
            |value| {
                value["statisticalDatasets"][0]["firstPeriod"] = json!("2025");
            },
        ),
        ("invalid month", BRegMetadataErrorKind::Shape, |value| {
            value["statisticalDatasets"][0]["firstPeriod"] = json!("2025-13");
        }),
        (
            "exclusive end outside calendar",
            BRegMetadataErrorKind::Shape,
            |value| {
                value["statisticalDatasets"][0]["firstPeriod"] = json!("9999-12");
            },
        ),
        ("invalid digest", BRegMetadataErrorKind::Revision, |value| {
            value["statisticalDatasets"][0]["definitionDigest"] = json!("sha256:bad");
        }),
        ("null dimensions", BRegMetadataErrorKind::Shape, |value| {
            value["statisticalDatasets"][0]["dimensions"] = Value::Null;
        }),
        (
            "duplicate dimension",
            BRegMetadataErrorKind::DuplicateIdentifier,
            |value| {
                let dimension = value["statisticalDatasets"][0]["dimensions"][0].clone();
                value["statisticalDatasets"][0]["dimensions"]
                    .as_array_mut()
                    .unwrap()
                    .push(dimension);
            },
        ),
        (
            "duplicate code",
            BRegMetadataErrorKind::DuplicateIdentifier,
            |value| {
                value["statisticalDatasets"][0]["dimensions"][0]["codes"] =
                    json!(["other", "other"]);
            },
        ),
        ("empty codes", BRegMetadataErrorKind::Shape, |value| {
            value["statisticalDatasets"][0]["dimensions"][0]["codes"] = json!([]);
        }),
        (
            "code label not text",
            BRegMetadataErrorKind::Shape,
            |value| {
                value["statisticalDatasets"][0]["dimensions"][0]["codeLabels"] =
                    json!({"other": 1});
            },
        ),
        ("empty operations", BRegMetadataErrorKind::Shape, |value| {
            value["statisticalDatasets"][0]["operations"] = json!([]);
        }),
        ("empty measures", BRegMetadataErrorKind::Shape, |value| {
            value["statisticalDatasets"][0]["measures"] = json!([]);
        }),
        (
            "duplicate operation",
            BRegMetadataErrorKind::DuplicateIdentifier,
            |value| {
                value["statisticalDatasets"][0]["operations"] = json!(["read-live", "read-live"]);
            },
        ),
    ];
    for (name, kind, change) in cases {
        let mut value = fixture();
        value["statisticalDatasets"] = json!([statistical_dataset()]);
        change(&mut value);
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .kind(),
            *kind,
            "{name}"
        );
    }

    for (granularity, period) in [
        ("day", "2024-02-29"),
        ("month", "9999-11"),
        ("quarter", "9999-Q3"),
        ("year", "9998"),
    ] {
        let mut value = fixture();
        let mut dataset = statistical_dataset();
        dataset["granularity"] = json!(granularity);
        dataset["firstPeriod"] = json!(period);
        dataset["dimensions"] = json!([]);
        dataset["operations"] = json!(["read-live"]);
        value["statisticalDatasets"] = json!([dataset]);
        parse(&value);
    }
}

#[test]
fn statistical_dataset_operations_admit_read_exact_alone_and_with_read_live() {
    for operations in [json!(["read-exact"]), json!(["read-live", "read-exact"])] {
        let mut value = fixture();
        let mut dataset = statistical_dataset();
        dataset["operations"] = operations;
        value["statisticalDatasets"] = json!([dataset]);
        let metadata = parse(&value);
        assert_eq!(
            metadata.statistical_datasets(),
            Some(&value["statisticalDatasets"])
        );
    }
}

#[test]
fn unsupported_statistical_vocabulary_omits_only_the_affected_dataset() {
    type DatasetMutation = fn(&mut Value);
    let cases: &[(&str, DatasetMutation)] = &[
        ("period kind", |dataset| {
            dataset["periodKind"] = json!("future-period-kind");
        }),
        ("granularity", |dataset| {
            dataset["granularity"] = json!("week");
        }),
        ("reserved dimension code _X", |dataset| {
            dataset["dimensions"][0]["codes"] = json!(["other", "_X"]);
        }),
        ("retired total code _T", |dataset| {
            dataset["dimensions"][0]["codes"] = json!(["other", "_T"]);
        }),
        ("disclosure method", |dataset| {
            dataset["disclosure"] = json!({"method": "future-disclosure"});
        }),
        ("contributor type", |dataset| {
            dataset["disclosure"] = json!({
                "method": "minimum-count-and-rounding",
                "contributor": {"type": "future-contributor"}
            });
        }),
        ("operation", |dataset| {
            dataset["operations"] = json!(["future-statistical-operation"]);
        }),
        ("measure type", |dataset| {
            dataset["measures"] = json!([
                {"id":"count","type":"count"},
                {"id":"range","type":"future-measure","arguments":{"lower":"start","upper":"end"}}
            ]);
        }),
    ];

    for (name, change) in cases {
        let supported = statistical_dataset();
        let mut unsupported = statistical_dataset();
        unsupported["id"] = json!("future-dataset");
        change(&mut unsupported);
        let mut value = fixture();
        value["statisticalDatasets"] = json!([unsupported, supported.clone()]);
        let metadata = parse(&value);
        assert_eq!(
            metadata.statistical_datasets(),
            Some(&json!([supported])),
            "{name}"
        );
        let descriptors = metadata.statistical_dataset_descriptors().unwrap();
        assert_eq!(descriptors.len(), 1, "{name}");
        assert_eq!(
            descriptors[0].id,
            supported["id"].as_str().unwrap(),
            "{name}"
        );
        assert!(metadata
            .select_direct_write("records.company.create", "company-writer")
            .is_ok());
    }
}

#[test]
fn statistical_dataset_metadata_retains_duplicate_member_and_resource_bounds() {
    let mut value = fixture();
    value["statisticalDatasets"] = json!([statistical_dataset()]);
    let bytes = serde_json::to_string(&value).unwrap().replace(
        "\"firstPeriod\":\"2025-01\"",
        "\"firstPeriod\":\"2025-01\",\"firstPeriod\":\"2025-01\"",
    );
    assert_eq!(
        BRegMetadata::from_slice(bytes.as_bytes())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::DuplicateMember
    );

    value["statisticalDatasets"][0]["dimensions"][0]["codes"] = json!(["x".repeat(65_537)]);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Bound
    );
}

#[test]
fn runtime_v2_promotes_only_exact_direct_create_and_patch_contracts() {
    let metadata = parse(&fixture());
    assert_eq!(metadata.registry_identifier(), "business-registry");
    assert_eq!(metadata.registry_version(), "1.2.3");
    assert_eq!(metadata.registry_revision(), REVISION);
    assert_eq!(metadata.operations().len(), 3);
    assert!(metadata.action_metadata().is_some());
    assert!(metadata.statistical_datasets().is_none());
    assert_eq!(
        metadata.operations()[0].fields()[0].schema()["x-future-schema-key"]["kept"],
        true
    );

    let BRegDirectWrite::Create(create) = metadata
        .select_direct_write("records.company.create", "company-writer")
        .unwrap()
    else {
        panic!("Create binding expected")
    };
    assert_eq!(create.registry_identifier(), "business-registry");
    assert_eq!(create.dataset_identifier(), "legal-entities");
    assert_eq!(create.registry_revision(), REVISION);
    assert_eq!(create.operation_identifier(), "records.company.create");
    assert_eq!(create.access_profile(), "company-writer");
    assert_eq!(create.record_type_identifier(), "company");
    assert_eq!(create.path(), "/v1/records/companies");
    assert_eq!(
        create.writable_api_names(),
        &std::collections::BTreeSet::from(["legalName".to_owned()])
    );
    assert_eq!(
        create.required_api_names(),
        &std::collections::BTreeSet::from(["legalName".to_owned()])
    );
    assert!(create.matches_source("https://registry.example/v1/"));
    assert_eq!(create.request_schema()["x-open-extension"], "retained");

    let BRegDirectWrite::Patch(patch) = metadata
        .select_direct_write("records.company.patch", "company-writer")
        .unwrap()
    else {
        panic!("PATCH binding expected")
    };
    assert_eq!(patch.registry_identifier(), "business-registry");
    assert_eq!(patch.dataset_identifier(), "legal-entities");
    assert_eq!(patch.registry_revision(), REVISION);
    assert_eq!(patch.operation_identifier(), "records.company.patch");
    assert_eq!(patch.access_profile(), "company-writer");
    assert_eq!(patch.record_type_identifier(), "company");
    assert_eq!(
        patch.writable_api_names(),
        &std::collections::BTreeSet::from(["legalName".to_owned()])
    );
    assert_eq!(
        patch.readable_api_names(),
        &std::collections::BTreeSet::from(["legalName".to_owned()])
    );
    assert!(patch.removable_api_names().is_empty());
    assert!(patch.matches_source("https://registry.example/v1/"));
    assert_eq!(
        patch.path_for_record(Uuid::parse_str("00000000-0000-4000-8000-000000000042").unwrap()),
        "/v1/records/companies/00000000-0000-4000-8000-000000000042"
    );

    let error = metadata
        .select_direct_write("records.company.get", "company-writer")
        .unwrap_err();
    assert_eq!(
        error.kind(),
        BRegMetadataSelectionErrorKind::UnsupportedOperation
    );
}

/// A company carrying `capability`, with every field the capability names
/// readable on the entity and on each of its operations, as a conforming
/// runtime publishes it.

#[test]
fn duplicate_json_members_are_refused_at_every_depth() {
    let duplicate_root = format!(
        r#"{{"id":"business-registry","id":"attacker","version":"1","revision":"{REVISION}","metadataVersion":"2","recordTypes":[],"operations":[]}}"#
    );
    let error = BRegMetadata::from_slice(duplicate_root.as_bytes()).unwrap_err();
    assert_eq!(error.kind(), BRegMetadataErrorKind::DuplicateMember);

    let nested = format!(
        r#"{{"id":"business-registry","version":"1","revision":"{REVISION}","metadataVersion":"2","recordTypes":[],"operations":[],"extension":{{"key":1,"key":2}}}}"#
    );
    let error = BRegMetadata::from_slice(nested.as_bytes()).unwrap_err();
    assert_eq!(error.kind(), BRegMetadataErrorKind::DuplicateMember);
}

#[test]
fn strict_metadata_refuses_trailing_documents_and_rounded_numbers_without_values() {
    for invalid in [
        br#"{"canary-sensitive-member":0.10000000000000001}"#.as_slice(),
        br#"{"canary-sensitive-member":9007199254740993.0}"#,
        br#"{"canary-sensitive-member":1e-9999}"#,
        br#"{"canary-sensitive-member":1} {}"#,
    ] {
        let error = BRegMetadata::from_slice(invalid).unwrap_err();
        assert_eq!(error.kind(), BRegMetadataErrorKind::Json);
        assert!(!format!("{error:?} {error}").contains("canary-sensitive-member"));
    }
    let mut value = fixture();
    value["extension"] = json!({"wide":9_007_199_254_740_993_u64});
    assert!(BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap()).is_ok());
    let error = BRegMetadata::from_slice(
        br#"{"outer":{"canary-sensitive-member":1,"canary-sensitive-member":2}}"#,
    )
    .unwrap_err();
    assert_eq!(error.kind(), BRegMetadataErrorKind::DuplicateMember);
    assert!(!format!("{error:?} {error}").contains("canary-sensitive-member"));
}

#[test]
fn legacy_entity_summary_cannot_grant_operation_authority() {
    let legacy = json!({
        "registryId": "business-registry",
        "version": "1",
        "recordTypes": [{
            "id": "company",
            "route": "companies",
            "schemaPath": "/v1/schemas/company",
            "entries": [{
                "routeId": "records.company.create",
                "operation": "create",
                "accessProfile": "company-writer",
                "responseEntityId": "company",
                "readableFields": ["legal-name"]
            }]
        }]
    });
    let error = BRegMetadata::from_slice(&serde_json::to_vec(&legacy).unwrap())
        .expect_err("generated legacy metadata is not runtime authority");
    assert_eq!(error.kind(), BRegMetadataErrorKind::Shape);

    let mut incomplete = fixture();
    incomplete["operations"] = json!([]);
    let error = BRegMetadata::from_slice(&serde_json::to_vec(&incomplete).unwrap())
        .expect_err("entity summaries cannot stand in for operations");
    assert_eq!(error.kind(), BRegMetadataErrorKind::DanglingReference);
}

#[test]
fn unknown_capability_and_kind_remain_discoverable_but_inert() {
    let mut capability = fixture();
    capability["operations"][0]["requiredCapabilities"] = json!(["future_write_protocol"]);
    let metadata = parse(&capability);
    assert_eq!(
        metadata
            .select_direct_write("records.company.create", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::RequiredCapability
    );
    assert!(metadata
        .select_direct_write("records.company.patch", "company-writer")
        .is_ok());

    let mut unknown = fixture();
    unknown["operations"][0]["operation"] = json!("future_mutation");
    unknown["recordTypes"][0]["operations"][0]["operation"] = json!("future_mutation");
    let metadata = parse(&unknown);
    assert!(matches!(
        metadata.operations()[0].kind(),
        BRegOperationKind::Unknown(value) if value == "future_mutation"
    ));
    assert_eq!(
        metadata
            .select_direct_write("records.company.create", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::UnsupportedOperation
    );
}

#[test]
fn execution_selection_requires_exact_source_and_profile_binding() {
    let inert = BRegMetadata::from_slice(&serde_json::to_vec(&fixture()).unwrap()).unwrap();
    assert_eq!(
        inert
            .select_direct_write("records.company.create", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::UnboundSource
    );

    let metadata = inert.bind_source("https://registry.example/v1/".to_owned());
    assert_eq!(
        metadata
            .select_direct_write("records.company.create", "other-profile")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::ProfileMismatch
    );
}

#[test]
fn malformed_bindings_and_cross_field_references_fail_closed() {
    let mut duplicate_actions = fixture();
    duplicate_actions["actions"] = json!([
        {"id": "future-action"},
        {"id": "future-action", "unknownProtocol": true}
    ]);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&duplicate_actions).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::DuplicateIdentifier
    );

    let mut mismatch = fixture();
    mismatch["operations"][0]["path"] = json!("/v1/records/other");
    let metadata = parse(&mismatch);
    assert_eq!(
        metadata
            .select_direct_write("records.company.create", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::ContractMismatch
    );

    let mut dangling = fixture();
    dangling["operations"][0]["responseRecordType"] = json!("hidden-company");
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&dangling).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::DanglingReference
    );

    let mut duplicate = fixture();
    duplicate["operations"][1]["id"] = duplicate["operations"][0]["id"].clone();
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&duplicate).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::DuplicateIdentifier
    );
}

#[test]
fn unknown_members_are_ignored_without_changing_known_selection_contracts() {
    let mut value = fixture();
    value["futureDescription"] = json!({"label": "Future registry description"});
    value["recordTypes"][0]["futureDescription"] = json!("Future entity description");
    value["recordTypes"][0]["operations"][2]["futureDescription"] = json!(true);
    value["operations"][2]["futureDescription"] = json!({"group": "search"});
    value["operations"][2]["identifier"]["futureDescription"] = json!(true);
    value["operations"][2]["fields"][0]["futureDescription"] = json!("hint");
    value["operations"][2]["request"]["futureExecutionMember"] = json!({"ignored": true});
    value["operations"][0]["futureExecutionMember"] = json!({"ignored": true});
    value["operations"][0]["request"]["futureExecutionMember"] = json!(true);
    value["statisticalDatasets"] = json!([statistical_dataset()]);
    value["statisticalDatasets"][0]["futureDescription"] = json!("hint");
    value["statisticalDatasets"][0]["dimensions"][0]["futureDescription"] = json!("hint");

    let metadata = parse(&value);
    let selected_read = metadata
        .operation("records.company.get")
        .expect("the known read operation remains available");
    assert_eq!(selected_read.kind(), &BRegOperationKind::Get);
    assert!(metadata
        .select_direct_write("records.company.create", "company-writer")
        .is_ok());
}

#[test]
fn known_members_keep_their_types_when_unknown_members_are_tolerated() {
    for mut malformed in [
        {
            let mut value = fixture();
            value["metadataVersion"] = json!(1);
            value
        },
        {
            let mut value = fixture();
            value["recordTypes"][0]["readableFields"] = json!({});
            value
        },
        {
            let mut value = fixture();
            value["operations"][0]["request"]["queryParameters"] = json!({});
            value
        },
    ] {
        malformed["unknown"] = json!(true);
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&malformed).unwrap())
                .unwrap_err()
                .kind(),
            BRegMetadataErrorKind::Shape
        );
    }

    let mut oversized_unknown = fixture();
    oversized_unknown["futureDescription"] = json!("x".repeat(65_537));
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&oversized_unknown).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Bound
    );
}

#[test]
fn metadata_version_revision_and_resource_bounds_are_exact() {
    for invalid in ["0", "1", "1.0"] {
        let mut value = fixture();
        value["metadataVersion"] = json!(invalid);
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .kind(),
            BRegMetadataErrorKind::Version
        );
    }
    for invalid in [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sha256:aaaaaaaa",
    ] {
        let mut value = fixture();
        value["revision"] = json!(invalid);
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .kind(),
            BRegMetadataErrorKind::Revision
        );
    }

    let mut deep = fixture();
    let mut nested = json!(null);
    for _ in 0..40 {
        nested = json!([nested]);
    }
    deep["extension"] = nested;
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&deep).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Bound
    );
}

#[test]
fn debug_and_errors_do_not_render_response_controlled_values() {
    let canary = "citizen-national-identifier-canary";
    let malformed = format!("{{\"{canary}\":");
    let error = BRegMetadata::from_slice(malformed.as_bytes()).unwrap_err();
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(canary));

    let mut value = fixture();
    value["id"] = json!(canary);
    let mut dataset = statistical_dataset();
    dataset["id"] = json!(canary);
    dataset["dimensions"][0]["codes"][0] = json!(canary);
    value["statisticalDatasets"] = json!([dataset]);
    let metadata = parse(&value);
    let rendered = format!("{metadata:?}");
    assert!(!rendered.contains(canary));

    let selection = metadata
        .select_direct_write(canary, "company-writer")
        .unwrap_err();
    let rendered = format!("{selection:?} {selection}");
    assert!(!rendered.contains(canary));
}

#[test]
fn list_query_and_presentation_descriptors_are_retained_without_authority() {
    let mut value = fixture();
    value["operations"][2]["query"] = json!({
        "kind": "odata",
        "selectableFields": [{"id": "legal-name", "apiName": "legalName"}],
        "filterableFields": [
            {"id": "legal-name", "apiName": "legalName", "operators": ["equals", "in"]}
        ],
        "sortableFields": [{"id": "legal-name", "apiName": "legalName", "directions": ["asc", "desc"]}],
        "allowCount": true, "defaultPageSize": 25, "maximumPageSize": 100,
        "maximumFilterClauses": 5, "maximumInValues": 10,
        "pagination": {"parameter": "cursor", "responsePath": "pageInfo.nextCursor", "exclusive": true},
        "temporal": {"mode": "current"}
    });
    let metadata = parse(&value);
    let operation = metadata.operation("records.company.get").unwrap();
    assert_eq!(
        operation.fields()[0].label(),
        "Response-controlled presentation"
    );
    let query = operation.query().unwrap();
    assert_eq!(query.filterable_fields[0].api_name, "legalName");
    assert_eq!(query.filterable_fields[0].operators, ["equals", "in"]);
    assert_eq!(query.maximum_page_size, 100);
    assert_eq!(query.pagination.parameter, "cursor");
    assert_eq!(query.pagination.response_path, "pageInfo.nextCursor");
    assert!(query.pagination.exclusive);
    assert!(metadata
        .select_direct_write("records.company.get", "company-writer")
        .is_err());

    let mut beyond_exact = value.clone();
    beyond_exact["operations"][2]["query"]["maximumPageSize"] = json!(9_007_199_254_740_992u64);
    assert!(
        BRegMetadata::from_slice(&serde_json::to_vec(&beyond_exact).unwrap()).is_err(),
        "a limit the JavaScript number boundary cannot carry exactly must be refused"
    );

    for fields in ["selectableFields", "filterableFields", "sortableFields"] {
        for retired_id in [
            "__request_breg_state",
            "__request_proposal_version",
            "__request_effect_digest",
            "__request_review_outcome",
        ] {
            let mut retired = value.clone();
            retired["operations"][2]["query"][fields][0]["id"] = json!(retired_id);
            assert_eq!(
                BRegMetadata::from_slice(&serde_json::to_vec(&retired).unwrap())
                    .unwrap_err()
                    .kind(),
                BRegMetadataErrorKind::Identifier,
                "{fields} must use record field identifiers"
            );
        }
    }
}

#[test]
fn unsupported_selector_is_omitted_and_unsupported_temporal_mode_stays_visible() {
    let mut value = fixture();
    value["operations"][2]["selectors"] = json!([
        {
            "id": "by-name", "label": "By name", "valueOrigin": "request",
            "fields": [{"id": "legal-name", "apiName": "legalName", "label": "Legal name",
                "schema": {"type": "string"}, "required": true}],
            "requestFields": ["legalName"]
        },
        {
            "id": "future-selector", "label": "Future selector", "valueOrigin": "future-origin",
            "fields": [{"id": "legal-name", "apiName": "legalName", "label": "Legal name",
                "schema": {"type": "string"}, "required": true}],
            "requestFields": []
        }
    ]);
    value["operations"][2]["query"] = json!({
        "kind": "odata",
        "selectableFields": [{"id": "legal-name", "apiName": "legalName"}],
        "filterableFields": [], "sortableFields": [], "allowCount": false,
        "defaultPageSize": 25, "maximumPageSize": 100,
        "maximumFilterClauses": 5, "maximumInValues": 10,
        "pagination": {"parameter": "cursor", "responsePath": "pageInfo.nextCursor", "exclusive": true},
        "temporal": {"mode": "future-temporal-mode", "futureParameter": "at"}
    });

    let metadata = parse(&value);
    let get = metadata.operation("records.company.get").unwrap();
    assert_eq!(get.selectors().len(), 1);
    assert_eq!(get.selectors()[0].identifier(), "by-name");
    // Null already means the collection is not temporal, so a mode this
    // client does not understand must reach the caller as served.
    let query = get.query().unwrap();
    assert_eq!(
        query.temporal,
        Some(json!({"mode": "future-temporal-mode", "futureParameter": "at"}))
    );
    assert_eq!(query.selectable_fields[0].api_name, "legalName");
    assert_eq!(query.maximum_page_size, 100);
    assert!(metadata
        .select_direct_write("records.company.create", "company-writer")
        .is_ok());

    let mut malformed_selector = value.clone();
    malformed_selector["operations"][2]["selectors"][0]["requestFields"] = json!([]);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&malformed_selector).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );

    let mut conditional = value.clone();
    conditional["operations"][2]["query"]["temporal"] = json!({
        "mode": "as-of", "parameter": "asOf",
        "required": false, "requiredOnFirstPage": true,
        "schema": {"type": "string", "format": "date-time"}
    });
    let temporal = parse(&conditional)
        .operation("records.company.get")
        .unwrap()
        .query()
        .unwrap()
        .temporal
        .clone()
        .unwrap();
    assert_eq!(temporal, conditional["operations"][2]["query"]["temporal"]);
    conditional["operations"][2]["query"]["temporal"]["requiredOnFirstPage"] = json!("true");
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&conditional).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );

    let mut malformed_temporal = value;
    malformed_temporal["operations"][2]["query"]["temporal"] = json!({"mode": "as-of"});
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&malformed_temporal).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );
}

#[test]
fn unsupported_spatial_vocabulary_omits_only_the_spatial_capability() {
    let mut value = fixture();
    value["operations"][2]["query"] = json!({
        "kind": "list",
        "selectableFields": [{"id": "legal-name", "apiName": "legalName"}],
        "filterableFields": [], "sortableFields": [], "allowCount": false,
        "defaultPageSize": 25, "maximumPageSize": 100,
        "maximumFilterClauses": 5, "maximumInValues": 10,
        "pagination": {"parameter": "cursor", "responsePath": "pageInfo.nextCursor", "exclusive": true},
        "temporal": null,
        "spatialQueries": {"bbox": {"geometryProperty": "legalName",
            "maximumLongitudeSpanDegrees": 0.5, "maximumLatitudeSpanDegrees": 0.25,
            "coordinateReferenceSystem": "CRS84", "semantics": "inclusive_2d_non_crossing"}}
    });

    for (member, unsupported_value) in [
        ("coordinateReferenceSystem", "FUTURE_CRS"),
        ("semantics", "future_bbox_semantics"),
    ] {
        let mut unsupported = value.clone();
        unsupported["operations"][2]["query"]["spatialQueries"]["bbox"][member] =
            json!(unsupported_value);
        let metadata = parse(&unsupported);
        let query = metadata
            .operation("records.company.get")
            .unwrap()
            .query()
            .unwrap();
        assert_eq!(query.maximum_page_size, 100);
        assert!(query.spatial_queries.is_none());
        assert!(metadata
            .select_direct_write("records.company.create", "company-writer")
            .is_ok());
    }

    let mut malformed_bounds = value.clone();
    malformed_bounds["operations"][2]["query"]["spatialQueries"]["bbox"]
        ["maximumLongitudeSpanDegrees"] = json!(0);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&malformed_bounds).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );

    let mut malformed_crs = value;
    malformed_crs["operations"][2]["query"]["spatialQueries"]["bbox"]
        ["coordinateReferenceSystem"] = json!(true);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&malformed_crs).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );
}

#[test]
fn scalar_api_names_and_query_field_identities_remain_strict() {
    let mut source = fixture();
    source["operations"][1]["fields"][0]["apiName"] = json!("supporting-file");
    assert!(BRegMetadata::from_slice(&serde_json::to_vec(&source).unwrap()).is_err());
    let mut source = fixture();
    source["operations"][2]["query"] = json!({
        "kind":"list", "selectableFields":[{"id":"legal-name","apiName":"legal-name"}],
        "filterableFields":[], "sortableFields":[], "allowCount":false,
        "defaultPageSize":25,"maximumPageSize":100,"maximumFilterClauses":8,"maximumInValues":16,
        "pagination":{"parameter":"cursor","opaque":true}, "temporal":{"revisions":false,"snapshot":false}
    });
    assert!(BRegMetadata::from_slice(&serde_json::to_vec(&source).unwrap()).is_err());
}

#[test]
fn proposal_inventory_keeps_one_entry_per_party_and_its_writable_inputs() {
    let mut source = proposal_action_metadata();
    source["proposals"]["actions"] = json!([
        {"actionId":"correct-address","accessProfile":"citizen","party":"owner","operations":["get","edit"],
            "readableInputs":["address"],"writableInputs":["address"],"readableContextFields":[]},
        {"actionId":"correct-address","accessProfile":"citizen","party":"subject","operations":["get"],
            "readableInputs":["address"],"writableInputs":[],"readableContextFields":[]}
    ]);
    let metadata = parse(&source);
    let entries = metadata.proposal_actions();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[0].party(),
        Some(crate::BRegProposalPartyRole::Owner)
    );
    assert_eq!(
        entries[0].writable_inputs(),
        Some(&["address".to_owned()][..])
    );
    assert_eq!(
        entries[1].party(),
        Some(crate::BRegProposalPartyRole::Subject)
    );
    assert_eq!(entries[1].writable_inputs(), Some(&[][..]));
    assert_eq!(
        serde_json::to_value(entries).unwrap(),
        source["proposals"]["actions"]
    );
    let mut duplicate = source.clone();
    duplicate["proposals"]["actions"][1]["party"] = json!("owner");
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&duplicate).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::DuplicateIdentifier
    );
    let mut unknown = source;
    unknown["proposals"]["actions"][1]["party"] = json!("representative");
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&unknown).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );
}

#[test]
fn proposal_inventory_preserves_exact_profile_operations_and_readable_inputs() {
    let mut source = proposal_action_metadata();
    source["proposals"]["actions"] = json!([
        {"actionId":"correct-address","accessProfile":"reviewer","operations":["get"],"readableInputs":["address"],"readableContextFields":[]},
        {"actionId":"correct-address","accessProfile":"queue","operations":["list"],"readableInputs":[],"readableContextFields":[]},
        {"actionId":"correct-address","accessProfile":"executor","operations":["apply"],"readableInputs":[],"readableContextFields":[]}
    ]);
    let metadata = parse(&source);
    let entries = metadata.proposal_actions();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].action_identifier(), "correct-address");
    assert_eq!(entries[0].access_profile(), "reviewer");
    assert_eq!(entries[0].operations(), ["get"]);
    assert_eq!(entries[0].readable_inputs(), ["address"]);
    assert_eq!(entries[1].operations(), ["list"]);
    assert!(entries[1].readable_inputs().is_empty());
    assert_eq!(entries[2].operations(), ["apply"]);
    assert!(entries[2].readable_inputs().is_empty());
    assert!(metadata.select_action("correct-address", "queue").is_err());
    assert_eq!(
        serde_json::to_value(entries).unwrap(),
        source["proposals"]["actions"]
    );

    for member in ["actionId", "accessProfile", "operations", "readableInputs"] {
        let mut malformed = source.clone();
        malformed["proposals"]["actions"][0]
            .as_object_mut()
            .unwrap()
            .remove(member);
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&malformed).unwrap())
                .unwrap_err()
                .kind(),
            BRegMetadataErrorKind::Shape
        );
    }
    let mut duplicate = source.clone();
    duplicate["proposals"]["actions"][1] = source["proposals"]["actions"][0].clone();
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&duplicate).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::DuplicateIdentifier
    );
    source["proposals"]["actions"][1]["readableInputs"] = json!(["address"]);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&source).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );
}

#[test]
fn proposal_inventory_keeps_human_context_fields_and_selects_a_distinct_task_grant() {
    let mut source = proposal_action_metadata();
    source["proposals"]["actions"] = json!([
        {"actionId":"correct-address","accessProfile":"human-reviewer","operations":["get-review-context"],"readableInputs":[],"readableContextFields":["address","reason"]},
        {"actionId":"correct-address","accessProfile":"task-context","operations":["get-task-grant-context"],"readableInputs":[],"readableContextFields":["address"]}
    ]);
    let metadata = parse(&source).bind_source("https://registry.example/v1/".into());
    assert_eq!(
        metadata.proposal_actions()[0].readable_context_fields(),
        ["address", "reason"]
    );
    assert!(metadata
        .select_proposal_review_context("human-reviewer", "correct-address")
        .is_ok());
    let task = metadata
        .select_proposal_task_grant_context("task-context", "correct-address")
        .unwrap();
    assert_eq!(
        task.readable_context_fields(),
        &std::collections::BTreeSet::from(["address".to_owned()])
    );

    for (operations, fields) in [
        (json!(["get-task-grant-context"]), json!([])),
        (json!(["get"]), json!(["address"])),
    ] {
        let mut malformed = source.clone();
        malformed["proposals"]["actions"][1]["operations"] = operations;
        malformed["proposals"]["actions"][1]["readableContextFields"] = fields;
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&malformed).unwrap())
                .unwrap_err()
                .kind(),
            BRegMetadataErrorKind::Shape
        );
    }
}

#[test]
fn proposal_slot_summaries_are_validated_without_creating_byte_authority() {
    let source = proposal_action_metadata();
    let metadata = parse(&source);
    let slot = &metadata.actions()[0].attachments()[0];
    assert_eq!(slot.identifier(), "supporting-file");
    assert!(slot.required());
    assert_eq!(slot.content_types(), ["application/pdf"]);
    assert_eq!(slot.maximum_bytes(), 1024);
    assert_eq!(
        serde_json::to_value(slot).unwrap(),
        source["actions"][0]["attachments"][0]
    );
    for (member, invalid) in [
        ("maximumBytes", json!(0)),
        ("maximumBytes", json!(MAX_BREG_ATTACHMENT_BYTES + 1)),
        ("required", json!("true")),
        ("contentTypes", json!([])),
        ("contentTypes", json!(["application/pdf\n"])),
        ("contentTypes", json!(["application/*"])),
        ("contentTypes", json!(["Application/pdf"])),
    ] {
        let mut malformed = source.clone();
        malformed["actions"][0]["attachments"][0][member] = invalid;
        assert!(BRegMetadata::from_slice(&serde_json::to_vec(&malformed).unwrap()).is_err());
    }
    let mut duplicate = source;
    let slot = duplicate["actions"][0]["attachments"][0].clone();
    duplicate["actions"][0]["attachments"]
        .as_array_mut()
        .unwrap()
        .push(slot);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&duplicate).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::DuplicateIdentifier
    );
}

#[test]
fn proposal_slots_describe_their_documents_and_the_action_its_submission() {
    let mut source = proposal_action_metadata();
    let served = json!({"id":"supporting-file","label":"Proof of identity",
        "description":"A clear scan.","documentTypes":[{"id":"passport","label":"Passport"}],
        "required":true,"contentTypes":["application/pdf"],"maximumBytes":1024});
    let schema = json!({"type":"object","required":["input","attachments"]});
    source["actions"][0]["attachments"][0] = served.clone();
    source["actions"][0]["submissionSchema"] = schema.clone();
    let metadata = parse(&source);
    let action = &metadata.actions()[0];
    assert_eq!(
        serde_json::to_value(&action.attachments()[0]).unwrap(),
        served
    );
    assert_eq!(action.attachments()[0].document_types()[0].id(), "passport");
    assert_eq!(action.submission_schema(), Some(&schema));
    assert!(parse(&proposal_action_metadata()).actions()[0]
        .submission_schema()
        .is_none());
    for (pointer, invalid) in [
        ("/actions/0/submissionSchema", json!("schema")),
        (
            "/actions/0/attachments/0/documentTypes",
            json!([{"id":"passport"}]),
        ),
        (
            "/actions/0/attachments/0/documentTypes",
            json!([{"id":"passport","label":"A"},{"id":"passport","label":"B"}]),
        ),
    ] {
        let mut malformed = source.clone();
        *malformed.pointer_mut(pointer).unwrap() = invalid;
        assert!(BRegMetadata::from_slice(&serde_json::to_vec(&malformed).unwrap()).is_err());
    }
}

#[test]
fn old_metadata_version_and_dishonest_old_shapes_cannot_bind_mutations() {
    // Version refusal precedes interpretation, including a missing required root shape.
    let source = json!({"metadataVersion":"1"});
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&source).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Version
    );
    let mut source = fixture();
    let records = source
        .as_object_mut()
        .unwrap()
        .remove("recordTypes")
        .unwrap();
    source["entities"] = records;
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&source).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );
    let mut source = fixture();
    for operation in source["operations"].as_array_mut().unwrap() {
        let value = operation
            .as_object_mut()
            .unwrap()
            .remove("sourceRecordType")
            .unwrap();
        operation["sourceEntity"] = value;
    }
    assert!(BRegMetadata::from_slice(&serde_json::to_vec(&source).unwrap()).is_err());
    let mut source = proposal_action_metadata();
    let revision = source["actions"][0]
        .as_object_mut()
        .unwrap()
        .remove("revision")
        .unwrap();
    source["actions"][0]["definitionRevision"] = revision;
    let metadata = parse(&source);
    assert!(metadata.actions().is_empty());
    assert!(metadata
        .select_action("correct-address", "reviewer")
        .is_err());
}

#[test]
fn complete_descriptive_metadata_is_retained_and_spatial_is_optional() {
    let mut value = fixture();
    {
        let get = &mut value["operations"][2];
        get["readPath"] = json!({"id": "related-companies", "label": "Related companies"});
        get["selectors"] = json!([{
            "id": "by-name", "label": "By name", "valueOrigin": "request",
            "fields": [{"id": "legal-name", "apiName": "legalName", "label": "Legal name",
                "schema": {"type": "string", "maxLength": 120}, "required": true}],
            "requestFields": ["legalName"]
        }]);
        get["fields"][0]["storageValidation"] =
            json!({"kind": "postgresql-are", "pattern": "^[A-Z]+$"});
        get["fields"][0]["codeLabels"] = json!({"active": "Active"});
        get["fields"][0]["reference"] = json!({
            "manualEntry": true,
            "targetRecordType": "company",
            "operations": [{"operationId": "records.company.get", "accessProfile": "company-writer",
                "labelFields": ["legal-name"]}]
        });
        get["query"] = json!({
        "kind": "list",
        "selectableFields": [{"id": "legal-name", "apiName": "legalName"}],
        "filterableFields": [], "sortableFields": [], "allowCount": false,
        "defaultPageSize": 25, "maximumPageSize": 100, "maximumFilterClauses": 8,
        "maximumInValues": 16,
        "pagination": {"parameter": "cursor", "responsePath": "pageInfo.nextCursor", "exclusive": true},
        "temporal": null,
        "spatialQueries": {"bbox": {"geometryProperty": "legalName",
            "maximumLongitudeSpanDegrees": 0.5, "maximumLatitudeSpanDegrees": 0.25,
            "coordinateReferenceSystem": "CRS84", "semantics": "inclusive_2d_non_crossing"}}
        });
    }
    let metadata = parse(&value);
    let operation = metadata.operation("records.company.get").unwrap();
    assert_eq!(
        operation.read_path().unwrap().identifier(),
        "related-companies"
    );
    assert_eq!(operation.selectors()[0].request_fields(), ["legalName"]);
    let field = &operation.fields()[0];
    assert_eq!(field.code_labels()["active"], "Active");
    assert_eq!(field.storage_validation().unwrap().kind(), "postgresql-are");
    assert!(field.reference().unwrap().manual_entry());
    assert_eq!(
        field.reference().unwrap().operations()[0].operation_identifier(),
        "records.company.get"
    );
    let bbox = operation
        .query()
        .unwrap()
        .spatial_queries
        .as_ref()
        .unwrap()
        .bbox
        .as_ref()
        .unwrap();
    assert_eq!(bbox.geometry_property, "legalName");
    assert_eq!(bbox.coordinate_reference_system, "CRS84");

    value["operations"][2]["query"]
        .as_object_mut()
        .unwrap()
        .remove("spatialQueries");
    assert!(parse(&value)
        .operation("records.company.get")
        .unwrap()
        .query()
        .unwrap()
        .spatial_queries
        .is_none());
}

#[test]
fn required_filters_are_validated_and_exposed_on_the_query() {
    let mut value = fixture();
    value["operations"][2]["query"] = json!({
        "kind": "list",
        "selectableFields": [{"id": "legal-name", "apiName": "legalName"}],
        "filterableFields": [], "sortableFields": [], "allowCount": false,
        "defaultPageSize": 25, "maximumPageSize": 100, "maximumFilterClauses": 8,
        "maximumInValues": 16,
        "pagination": {"parameter": "cursor", "responsePath": "pageInfo.nextCursor", "exclusive": true},
        "temporal": null
    });
    value["operations"][2]["query"]["requiredFilters"] = json!([
        {"fields": ["legalName"], "minimumLength": 1},
        {"fields": ["legalName", "legalName2"], "minimumLength": 1024},
        {"fields": ["legalName2"]}
    ]);
    let metadata = parse(&value);
    let query = metadata
        .operation("records.company.get")
        .unwrap()
        .query()
        .unwrap();
    assert_eq!(query.required_filters.len(), 3);
    assert_eq!(query.required_filters[0].minimum_length, Some(1));
    assert_eq!(
        query.required_filters[1].fields,
        ["legalName", "legalName2"]
    );
    assert_eq!(query.required_filters[1].minimum_length, Some(1024));
    assert_eq!(query.required_filters[2].minimum_length, None);

    for invalid in [
        json!([]),
        json!([{"fields": []}]),
        json!([{"fields": ["not an api name"]}]),
        json!({"fields": ["legalName"]}),
        json!([{"fields": ["legalName"], "minimumLength": 0}]),
        json!([{"fields": ["legalName"], "minimumLength": 1025}]),
        json!([{"fields": ["legalName"], "minimumLength": -1}]),
        json!([{"fields": ["legalName"], "minimumLength": "4"}]),
        json!([{"fields": ["legalName"], "minimumLength": 4.5}]),
        json!([{"fields": ["legalName"], "minimumLength": null}]),
        json!([{"fields": ["legalName"], "minimumLength": true}]),
    ] {
        value["operations"][2]["query"]["requiredFilters"] = invalid.clone();
        let error = BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap())
            .expect_err(&format!("{invalid} is refused"));
        assert!(
            matches!(
                error.kind(),
                BRegMetadataErrorKind::Shape | BRegMetadataErrorKind::Identifier
            ),
            "{invalid}"
        );
    }
}

fn proposal_action_metadata() -> Value {
    let mut value = fixture();
    value["proposals"] = json!({"method":"GET","path":"/v1/proposals","accessProfiles":[],
        "actions":[{"actionId":"correct-address","accessProfile":"reviewer","operations":["get"],"readableInputs":["address"],"readableContextFields":[]}],
        "get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":["reviewer"]}});
    value["actions"] = json!([{
        "id":"correct-address","apiName":"correctAddress","revision":REVISION,
        "display":{"label":"Correct address"},"execution":{"mode":"proposal"},
        "attachments":[{"id":"supporting-file","required":true,"contentTypes":["application/pdf"],"maximumBytes":1024}],
        "inputMode":"fixed","inputs":[{"id":"address","apiName":"addressLine",
            "label":"New address line","description":"Postal address","schema":{"type":"string","maxLength":100},
            "fieldType":{"type":"string","minimumLength":0,"maximumLength":100},
            "required":true,"nullable":false,"classification":"internal"}],
        "referenceInputs":[],"requiredConditionKeys":[],"resultEffects":[],
        "access":{"selectedProfile":"reviewer"},"routes":{},
        "bounds":{"maximumTargets":4,"maximumFieldMutations":8,"maximumSnapshotBytes":1024}
    }]);
    value
}

#[test]
fn action_input_schema_is_required_and_retains_complex_constraints() {
    let mut value = proposal_action_metadata();
    let schema = json!({"type":"object", "additionalProperties":false,
        "required":["recordedAt","amount"], "properties": {
            "recordedAt":{"type":"string","format":"date-time"},
            "amount":{"type":"string","pattern":"^[0-9]+\\.[0-9]{2}$"},
            "category":{"enum":["one","two"]}},
        "allOf":[{"if":{"required":["category"]},"then":{"required":["recordedAt"]}}]});
    value["actions"][0]["inputs"][0]["schema"] = schema.clone();
    assert_eq!(parse(&value).actions()[0].inputs()[0].schema(), &schema);
    value["actions"][0]["inputs"][0]
        .as_object_mut()
        .unwrap()
        .remove("schema");
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );
}

#[test]
fn get_only_proposal_metadata_promotes_get_without_list_or_start() {
    let mut value = proposal_action_metadata();
    let metadata = parse(&value);
    assert!(metadata.select_proposal_get("reviewer").is_ok());
    assert_eq!(
        metadata.select_proposal_get("author").unwrap_err().kind(),
        BRegMetadataSelectionErrorKind::ProfileMismatch
    );
    assert_eq!(
        metadata.select_proposals("reviewer").unwrap_err().kind(),
        BRegMetadataSelectionErrorKind::ProfileMismatch
    );
    let action = &metadata.actions()[0];
    assert_eq!(action.invoke_path(), None);
    assert_eq!(action.inputs()[0].label(), "New address line");
    assert_eq!(action.inputs()[0].description(), Some("Postal address"));
    assert_eq!(action.inputs()[0].schema()["maxLength"], 100);
    assert!(metadata
        .select_action("correct-address", "reviewer")
        .is_err());
    value["actions"][0]["execution"]["mode"] = json!("immediate");
    assert!(BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    for (member, invalid) in [
        ("method", "POST"),
        ("path", "/v1/proposals/{id}"),
        ("path", "https://other.example/v1/proposals/{proposal_id}"),
    ] {
        let mut invalid_metadata = fixture();
        invalid_metadata["proposals"] = value["proposals"].clone();
        invalid_metadata["proposals"]["get"][member] = json!(invalid);
        assert_eq!(
            parse(&invalid_metadata)
                .select_proposal_get("author")
                .unwrap_err()
                .kind(),
            BRegMetadataSelectionErrorKind::ContractMismatch
        );
    }
}

#[test]
fn proposal_read_metadata_distinguishes_absent_grants_and_malformed_descriptors() {
    let mut value = proposal_action_metadata();
    value["proposals"]["accessProfiles"] = json!(["reviewer"]);
    let metadata = parse(&value);
    assert!(metadata.select_proposals("reviewer").is_ok());
    assert_eq!(
        metadata.select_proposals("author").unwrap_err().kind(),
        BRegMetadataSelectionErrorKind::ProfileMismatch
    );

    for (member, invalid) in [
        ("method", json!("POST")),
        ("path", json!("/v1/proposals?extra=true")),
        ("accessProfiles", json!(null)),
        ("accessProfiles", json!([true, "reviewer"])),
    ] {
        let mut malformed = value.clone();
        malformed["proposals"][member] = invalid.clone();
        malformed["proposals"]["get"][member] = invalid;
        let metadata = parse(&malformed);
        assert_eq!(
            metadata.select_proposals("author").unwrap_err().kind(),
            BRegMetadataSelectionErrorKind::ContractMismatch,
            "{member}"
        );
        assert_eq!(
            metadata.select_proposal_get("author").unwrap_err().kind(),
            BRegMetadataSelectionErrorKind::ContractMismatch,
            "{member}"
        );
    }

    value["proposals"].as_object_mut().unwrap().remove("get");
    let metadata = parse(&value);
    assert!(metadata.select_proposals("reviewer").is_ok());
    assert_eq!(
        metadata.select_proposal_get("reviewer").unwrap_err().kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );
    let absent = parse(&fixture());
    assert_eq!(
        absent.select_proposals("reviewer").unwrap_err().kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );
}

#[test]
fn malformed_proposal_metadata_profile_ids_are_contract_mismatches() {
    let mut value = proposal_action_metadata();
    value["proposals"]["accessProfiles"] = json!(["BAD"]);
    value["proposals"]["get"]["accessProfiles"] = json!(["BAD"]);
    let metadata = parse(&value);
    let list_error = metadata.select_proposals("reviewer").unwrap_err().kind();
    let get_error = metadata.select_proposal_get("reviewer").unwrap_err().kind();
    assert_eq!(
        [list_error, get_error],
        [BRegMetadataSelectionErrorKind::ContractMismatch; 2]
    );
}

#[test]
fn malformed_proposal_metadata_collection_path_is_a_contract_mismatch() {
    let mut value = proposal_action_metadata();
    value["proposals"]["path"] = json!("/v1/Proposals");
    value["proposals"]["accessProfiles"] = json!(["reviewer"]);
    let metadata = parse(&value);
    for profile in ["author", "reviewer"] {
        assert_eq!(
            metadata.select_proposals(profile).unwrap_err().kind(),
            BRegMetadataSelectionErrorKind::ContractMismatch,
            "{profile}"
        );
    }
}

#[test]
fn proposal_review_and_application_are_exposed_as_served_or_absent() {
    let older = parse(&proposal_action_metadata());
    assert_eq!(older.actions()[0].review(), None);
    assert_eq!(older.actions()[0].application(), None);

    for (review, application, expected_review, expected_application) in [
        (
            "required",
            "automatic",
            BRegActionReview::Required,
            BRegActionApplication::Automatic,
        ),
        (
            "none",
            "manual",
            BRegActionReview::None,
            BRegActionApplication::Manual,
        ),
        (
            "none",
            "automatic",
            BRegActionReview::None,
            BRegActionApplication::Automatic,
        ),
    ] {
        let mut value = proposal_action_metadata();
        value["actions"][0]["execution"] =
            json!({"mode": "proposal", "review": review, "application": application});
        let metadata = parse(&value);
        let action = &metadata.actions()[0];
        assert_eq!(action.review(), Some(&expected_review));
        assert_eq!(action.application(), Some(&expected_application));
        assert_eq!(action.review().unwrap().as_str(), review);
        assert_eq!(action.application().unwrap().as_str(), application);
    }

    let mut future = proposal_action_metadata();
    future["actions"][0]["execution"] =
        json!({"mode": "proposal", "review": "future-review", "application": "future-application"});
    let metadata = parse(&future);
    let action = &metadata.actions()[0];
    assert!(matches!(
        action.review(),
        Some(BRegActionReview::Unknown(value)) if value == "future-review"
    ));
    assert!(matches!(
        action.application(),
        Some(BRegActionApplication::Unknown(value)) if value == "future-application"
    ));
    let rendered = format!("{:?} {:?}", action.review(), action.application());
    assert!(!rendered.contains("future-review"));
    assert!(!rendered.contains("future-application"));

    for (member, invalid, kind) in [
        ("review", json!(true), BRegMetadataErrorKind::Shape),
        ("review", json!(null), BRegMetadataErrorKind::Shape),
        (
            "review",
            json!("Required"),
            BRegMetadataErrorKind::Identifier,
        ),
        (
            "application",
            json!({"mode": "automatic"}),
            BRegMetadataErrorKind::Shape,
        ),
        ("application", json!(""), BRegMetadataErrorKind::Identifier),
    ] {
        let mut value = proposal_action_metadata();
        value["actions"][0]["execution"][member] = invalid;
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .kind(),
            kind,
            "{member}"
        );
    }

    let mut immediate = proposal_action_metadata();
    immediate.as_object_mut().unwrap().remove("proposals");
    immediate["actions"][0]
        .as_object_mut()
        .unwrap()
        .remove("attachments");
    immediate["actions"][0]["execution"] = json!({"mode": "immediate"});
    immediate["actions"][0]["route"] = json!("/v1/actions/correct-address");
    immediate["actions"][0]["routes"] = json!({"invoke": {"method": "POST",
        "path": "/v1/actions/correct-address", "operationId": "actions.correct-address.invoke",
        "requiresIdempotencyKey": true, "inputSchema": "action-correct-address-invoke-input",
        "responseSchema": "action-correct-address-invoke-response"}});
    let metadata = parse(&immediate);
    assert_eq!(metadata.actions()[0].review(), None);
    assert_eq!(metadata.actions()[0].application(), None);
    for member in ["review", "application"] {
        let mut value = immediate.clone();
        value["actions"][0]["execution"][member] = json!("none");
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .kind(),
            BRegMetadataErrorKind::Shape,
            "{member}"
        );
    }
}

#[test]
fn exact_tombstone_batch_and_immediate_action_contracts_promote() {
    let mut value = fixture();
    let tombstone = operation(
        "records.company.tombstone",
        "DELETE",
        "/v1/records/companies/{record_id}",
        "tombstone",
        json!([]),
        json!({"fieldNames": "api", "queryParameters": [], "body": "none",
            "ifMatchRequired": true, "idempotencyKeyRequired": true,
            "mutationSemantics": "direct"}),
        (json!([]), json!([])),
    );
    let batch_schema = json!({
        "type": "object", "additionalProperties": false, "required": ["items"],
        "properties": {"items": {"type": "array", "minItems": 1, "maxItems": 20,
            "items": {"oneOf": [{"type": "object", "properties": {
                "operation": {"const": "create"}, "data": {"type": "object"}}}]}}}
    });
    let batch = operation(
        "records.company.batch",
        "POST",
        "/v1/records/companies:batch",
        "batch",
        json!([]),
        json!({"fieldNames": "api", "queryParameters": [], "body": "batch",
            "contentType": "application/json", "idempotencyKeyRequired": true,
            "mutationSemantics": "direct", "maximumItems": 20, "maximumBodyBytes": 4096,
            "allowCreate": true, "allowPatch": false, "schema": batch_schema}),
        (json!(["legal-name"]), json!([])),
    );
    value["operations"]
        .as_array_mut()
        .unwrap()
        .extend([tombstone, batch]);
    value["recordTypes"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"operation": "tombstone", "accessProfile": "company-writer"}),
            json!({"operation": "batch", "accessProfile": "company-writer"}),
        ]);
    value["actions"] = json!([{
        "id": "register-company", "route": "/v1/actions/register-company",
        "conditionRoute": null,
        "apiName": "registerCompany", "revision": REVISION, "display": {}, "execution": {"mode":"immediate"},
        "inputMode": "fixed", "maximumInputStringBytes": null,
        "inputs": [{"id": "legal-name", "apiName": "legalName", "schema": {"type":"string","minLength":0,"maxLength":100}, "fieldType": {
            "type": "string", "minimumLength": 0, "maximumLength": 100},
            "required": true, "nullable": false, "classification": "internal"}],
        "referenceInputs": [], "requiredConditionKeys": [],
        "resultEffects": [{"effect": "company", "recordType": "company", "operation": "create"}],
        "access": {"selectedProfile": "company-writer"},
        "routes": {"invoke": {"method": "POST", "path": "/v1/actions/register-company",
            "operationId": "actions.register-company.invoke", "requiresIdempotencyKey": true,
            "inputSchema": "action-register-company-invoke-input", "responseSchema": "action-register-company-invoke-response"},
            "targetConditions": null},
        "bounds": {"maximumTargets": 4, "maximumFieldMutations": 8, "maximumSnapshotBytes": 1024}
    }]);
    let metadata = parse(&value);
    let tombstone = metadata
        .select_tombstone("company", "company-writer")
        .unwrap();
    assert_eq!(
        tombstone.path_for_record(Uuid::nil()),
        "/v1/records/companies/00000000-0000-0000-0000-000000000000"
    );
    assert!(tombstone.request_schema().is_none());
    let batch = metadata.select_batch("company", "company-writer").unwrap();
    assert_eq!(batch.path(), "/v1/records/companies:batch");
    assert_eq!(batch.maximum_items(), 20);
    assert!(batch.allows_create());
    assert!(!batch.allows_patch());

    let mut unsupported_tombstone = value.clone();
    unsupported_tombstone["operations"][3]["requiredCapabilities"] =
        json!(["future_tombstone_protocol"]);
    assert_eq!(
        parse(&unsupported_tombstone)
            .select_tombstone("company", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::RequiredCapability
    );
    let mut unsupported_batch = value.clone();
    unsupported_batch["operations"][4]["requiredCapabilities"] = json!(["future_batch_protocol"]);
    let metadata = parse(&unsupported_batch);
    assert_eq!(
        metadata
            .select_batch("company", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::RequiredCapability
    );
    assert!(metadata
        .select_direct_write("records.company.create", "company-writer")
        .is_ok());

    let action = metadata
        .select_action("register-company", "company-writer")
        .unwrap();
    assert_eq!(action.invoke_path(), "/v1/actions/register-company");
    assert!(!action.is_handler());
    assert!(!action.inputs()[0].nullable());

    assert!(action.continues_from().is_empty());

    let mut scoped = value.clone();
    scoped["actions"][0]["immediateBinding"] =
        json!({"version":1,"receiptLookup":true,"targets":{},"approvalDigest":null});
    assert!(parse(&scoped)
        .select_action("register-company", "company-writer")
        .is_ok());
    for (field, invalid) in [
        ("version", json!(2)),
        ("targets", json!({"changed":"item"})),
        ("receiptLookup", json!(1)),
        ("approvalDigest", json!("opaque")),
    ] {
        let mut malformed = scoped.clone();
        malformed["actions"][0]["immediateBinding"][field] = invalid;
        assert!(BRegMetadata::from_slice(&serde_json::to_vec(&malformed).unwrap()).is_err());
    }

    let revision = |digit: &str| format!("sha256:{}", digit.repeat(64));
    let mut continued = value.clone();
    continued["actions"][0]["continuesFrom"] = json!([
        {"registryRevision": revision("2"), "revision": revision("b")},
        {"registryRevision": revision("1"), "revision": revision("a")},
    ]);
    let action = parse(&continued)
        .select_action("register-company", "company-writer")
        .unwrap();
    assert_eq!(
        action
            .continues_from()
            .iter()
            .map(|earlier| (earlier.registry_revision(), earlier.definition_revision()))
            .collect::<Vec<_>>(),
        [
            (revision("2").as_str(), revision("b").as_str()),
            (revision("1").as_str(), revision("a").as_str()),
        ]
    );
    for (malformed, kind) in [
        (json!({}), BRegMetadataErrorKind::Shape),
        (
            json!([{"registryRevision": revision("1")}]),
            BRegMetadataErrorKind::Shape,
        ),
        (
            json!([{"registryRevision": "1", "revision": revision("a")}]),
            BRegMetadataErrorKind::Revision,
        ),
        (
            json!([
                {"registryRevision": revision("1"), "revision": revision("a")},
                {"registryRevision": revision("1"), "revision": revision("b")},
            ]),
            BRegMetadataErrorKind::DuplicateIdentifier,
        ),
    ] {
        continued["actions"][0]["continuesFrom"] = malformed;
        assert_eq!(
            BRegMetadata::from_slice(&serde_json::to_vec(&continued).unwrap())
                .unwrap_err()
                .kind(),
            kind
        );
    }

    let mut unsupported_input_mode = value.clone();
    unsupported_input_mode["actions"][0]["inputMode"] = json!("future-input-mode");
    let metadata = parse(&unsupported_input_mode);
    assert_eq!(metadata.actions().len(), 1);
    assert_eq!(
        metadata.actions()[0].input_mode(),
        Some("future-input-mode")
    );
    assert_eq!(
        metadata
            .select_action("register-company", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::ContractMismatch
    );
    assert!(metadata
        .select_direct_write("records.company.create", "company-writer")
        .is_ok());

    let mut malformed_input_mode = value.clone();
    malformed_input_mode["actions"][0]["inputMode"] = json!(true);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&malformed_input_mode).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );

    let mut unsupported_action = value.clone();
    unsupported_action["actions"][0]["requiredCapabilities"] = json!(["future_action_protocol"]);
    let metadata = parse(&unsupported_action);
    assert_eq!(metadata.actions().len(), 1);
    assert_eq!(
        metadata
            .select_action("register-company", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::RequiredCapability
    );
    assert!(metadata
        .select_direct_write("records.company.create", "company-writer")
        .is_ok());

    let mut malformed_capabilities = value.clone();
    malformed_capabilities["actions"][0]["requiredCapabilities"] = json!(true);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&malformed_capabilities).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::Shape
    );
    malformed_capabilities["actions"][0]["requiredCapabilities"] =
        json!(["future_action_protocol", "future_action_protocol"]);
    assert_eq!(
        BRegMetadata::from_slice(&serde_json::to_vec(&malformed_capabilities).unwrap())
            .unwrap_err()
            .kind(),
        BRegMetadataErrorKind::DuplicateIdentifier
    );

    let mut unsupported_bounds = value.clone();
    unsupported_bounds["actions"][0]["bounds"]["maximumTargets"] = json!(17);
    assert_eq!(
        parse(&unsupported_bounds)
            .select_action("register-company", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::ContractMismatch
    );

    let mut structured = value.clone();
    structured["actions"][0]["inputs"][0]["fieldType"] = json!({
        "type": "structured", "maximumBytes": 64,
        "schema": {"type": "object", "additionalProperties": false,
            "properties": {"value": {"type": "string"}}}
    });
    parse(&structured)
        .select_action("register-company", "company-writer")
        .expect("a bounded closed Draft 2020-12 structured schema promotes");

    let mut polygon = value.clone();
    polygon["actions"][0]["inputs"][0]["fieldType"] = json!({
        "type": "crs84-polygon", "precision": 9, "maximumPositions": 10_000,
        "bbox": {"west":"-180","south":"-90","east":"180","north":"90"}
    });
    let action = parse(&polygon)
        .select_action("register-company", "company-writer")
        .expect("bounded polygon type promotes");
    assert_eq!(
        action.inputs()[0].field_type(),
        &polygon["actions"][0]["inputs"][0]["fieldType"]
    );
    for invalid_maximum in [json!(3), json!(10_001), json!(4.0), json!("4")] {
        let mut malformed = polygon.clone();
        malformed["actions"][0]["inputs"][0]["fieldType"]["maximumPositions"] = invalid_maximum;
        assert_eq!(
            parse(&malformed)
                .select_action("register-company", "company-writer")
                .unwrap_err()
                .kind(),
            BRegMetadataSelectionErrorKind::ContractMismatch
        );
    }
    for malformed_field_type in [
        json!({"type":"crs84-polygon", "precision":10, "maximumPositions":4}),
        json!({
            "type":"crs84-polygon", "precision":6, "maximumPositions":4,
            "bbox":{"west":"100","south":"13","east":"99","north":"14"}
        }),
    ] {
        let mut malformed = polygon.clone();
        malformed["actions"][0]["inputs"][0]["fieldType"] = malformed_field_type;
        assert_eq!(
            parse(&malformed)
                .select_action("register-company", "company-writer")
                .unwrap_err()
                .kind(),
            BRegMetadataSelectionErrorKind::ContractMismatch
        );
    }

    let oversized_properties = (0..3_000)
        .map(|index| (format!("field{index}"), json!({"type": "string"})))
        .collect::<serde_json::Map<_, _>>();
    let malformed_structured_schemas = [
        json!({"type": "object", "properties": {}}),
        json!({"type": "array", "items": {"$ref": "https://example.test/schema"}}),
        json!({
            "type": "object", "additionalProperties": false,
            "properties": oversized_properties
        }),
        json!({"type": "array", "items": {"type": "not-a-json-schema-type"}}),
    ];
    for schema in malformed_structured_schemas {
        let mut malformed = value.clone();
        malformed["actions"][0]["inputs"][0]["fieldType"] =
            json!({"type": "structured", "maximumBytes": 64, "schema": schema});
        assert_eq!(
            parse(&malformed)
                .select_action("register-company", "company-writer")
                .unwrap_err()
                .kind(),
            BRegMetadataSelectionErrorKind::ContractMismatch
        );
    }

    let mut optional_condition = value.clone();
    optional_condition["actions"][0]["conditionRoute"] =
        json!("/v1/actions/register-company/target-conditions");
    optional_condition["actions"][0]["routes"]["targetConditions"] = json!({
        "method": "POST", "path": "/v1/actions/register-company/target-conditions",
        "operationId": "actions.register-company.target-conditions",
        "requiresIdempotencyKey": false,
        "inputSchema": "action-register-company-target-conditions-input",
        "responseSchema": "action-register-company-target-conditions-response"
    });
    optional_condition["actions"][0]["inputs"][0]["fieldType"] =
        json!({"type": "reference", "target": "company", "onDelete": "restrict"});
    optional_condition["actions"][0]["inputs"][0]["required"] = json!(false);
    optional_condition["actions"][0]["referenceInputs"] = json!([{
        "input": "legal-name", "apiName": "legalName", "targetRecordType": "company"
    }]);
    optional_condition["actions"][0]["requiredConditionKeys"] = json!(["legalName"]);
    assert_eq!(
        parse(&optional_condition)
            .select_action("register-company", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::ContractMismatch
    );

    value["actions"][0]["inputs"][0]
        .as_object_mut()
        .unwrap()
        .remove("nullable");
    assert_eq!(
        parse(&value)
            .select_action("register-company", "company-writer")
            .unwrap_err()
            .kind(),
        BRegMetadataSelectionErrorKind::ContractMismatch
    );
}

#[test]
fn trusted_filing_metadata_is_bounded_and_must_be_a_unique_digest_set() {
    let mut source = fixture();
    let parse = |source: &Value| BRegMetadata::from_slice(&serde_json::to_vec(source).unwrap());
    source["operations"][0]["trustedFilingDigests"] = json!([REVISION]);
    assert_eq!(
        parse(&source).unwrap().operations()[0].trusted_filing_digests(),
        &[REVISION]
    );
    for invalid in [
        json!([REVISION, REVISION]),
        json!([""]),
        json!([false]),
        json!({}),
    ] {
        source["operations"][0]["trustedFilingDigests"] = invalid;
        assert!(parse(&source).is_err());
    }
}

#[test]
fn owner_binding_is_available_only_for_a_single_direct_get_permission() {
    let mut value = proposal_action_metadata();
    value["proposals"]["actions"][0]["ownerBindingDigest"] = json!(REVISION);
    let parsed = parse(&value);
    assert_eq!(
        parsed.proposal_actions()[0].owner_binding_digest(),
        Some(REVISION)
    );
    for (name, invalid) in [
        ("ownerBindingDigest", json!("not-a-digest")),
        ("party", json!("owner")),
        ("readableInputs", json!([])),
        ("operations", json!(["list"])),
    ] {
        let mut malformed = value.clone();
        malformed["proposals"]["actions"][0][name] = invalid;
        assert!(BRegMetadata::from_slice(&serde_json::to_vec(&malformed).unwrap()).is_err());
    }
}

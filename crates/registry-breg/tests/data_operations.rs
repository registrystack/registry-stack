// SPDX-License-Identifier: Apache-2.0

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::data::{
    execute_export_page, DataError, DataExportCheckpoint, DataExportOutputState, DataExportPlan,
    DataHttpResponse, DataImportCheckpoint, DataImportOperation, DataImportPlan,
    EXPORT_CHECKPOINT_API_VERSION, EXPORT_CHECKPOINT_KIND, IMPORT_CHECKPOINT_API_VERSION,
    IMPORT_CHECKPOINT_KIND, MAX_DATA_EXPORT_PAGE_BYTES, MAX_DATA_HTTP_RESPONSE_BYTES,
};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ENTITY: &str = "entity-canary-9f31";
const PROFILE: &str = "operator-canary";
const PACKAGE: &str = "package-revision-canary";
const SCHEMA: &str = "schema-fingerprint-canary";
const IMPORT_CHECKPOINT: &str = "records.checkpoint.json";
const EXPORT_CHECKPOINT: &str = "export.checkpoint.json";
const WIDE_REGISTRY: &str = "data-contract-wide";
const WIDE_ENTITY: &str = "entity-wide-canary";
const WIDE_DATASET: &str = "wide-dataset";
/// The compiled list query bound every export page is drawn through.
const COMPILED_MAXIMUM_PAGE_SIZE: usize = 100;

fn compiled(allow_data_export: bool) -> registry_breg::CompiledRegistry {
    let source = json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1alpha1",
        "kind": "BRegProject",
        "project": {"id": "data-contract", "version": "1", "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"},
        "recordTypes": {ENTITY: {
            "primaryDataset": "test-dataset",
            "route": "records",
            "mutationMode": "mutable",
            "batch": {"maximumItems": 2, "maximumBytes": 400},
            "fields": [
                {"id": "code", "type": "string", "minimumLength": 2, "maximumLength": 16,
                 "required": true, "classification": "internal"},
                {"id": "count", "type": "int64", "classification": "internal"},
                {"id": "readonly", "type": "text", "maximumLength": 32,
                 "classification": "internal"},
                {"id": "hidden", "type": "string", "maximumLength": 16,
                 "classification": "restricted"}
            ]
        }},
        "accessProfiles": {PROFILE: {
            "principalClaim": "principal",
            "requiredScopes": ["records:write"],
            "permissions": {"records": [{
                "recordType": ENTITY,
                "operations": ["create", "patch", "batch", "list"],
                "readableFields": ["code", "count", "readonly"],
                "writableFields": ["code", "count"],
                "allowDataExport": allow_data_export,
              "rowBoundaries": "unrestricted"
            }]}
        }}
    });
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).unwrap()
}

fn compile_source(source: Value) -> Result<registry_breg::CompiledRegistry, Vec<String>> {
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).map_err(|failure| {
        failure
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.clone())
            .collect()
    })
}

fn create_line(code: &str, count: i64) -> String {
    serde_json::to_string(&json!({
        "operation": "create",
        "data": {"code": code, "count": count}
    }))
    .unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A registry whose exportable field is wide enough that one authorized page
/// can fill the response bound.
fn wide_export_registry() -> registry_breg::CompiledRegistry {
    let source = json!({"datasets":{(WIDE_DATASET): {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1alpha1",
        "kind": "BRegProject",
        "project": {"id": WIDE_REGISTRY, "version": "1", "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"},
        "recordTypes": {WIDE_ENTITY: {
            "primaryDataset": WIDE_DATASET,
            "route": "wide-records",
            "mutationMode": "mutable",
            "fields": [
                {"id": "payload", "type": "text", "maximumLength": 1000000,
                 "classification": "internal"}
            ]
        }},
        "accessProfiles": {PROFILE: {
            "principalClaim": "principal",
            "requiredScopes": "unrestricted",
            "permissions": {"records": [{
                "recordType": WIDE_ENTITY,
                "operations": ["list"],
                "readableFields": ["payload"],
                "writableFields": [],
                "allowDataExport": true,
                "rowBoundaries": "unrestricted"
            }]}
        }}
    });
    compile_source(source).expect("the wide export registry compiles")
}

/// One canonical list response holding `item_count` records of `payload_length`
/// characters each.
fn wide_export_body(payload_length: usize, item_count: usize) -> Vec<u8> {
    let items = (0..item_count)
        .map(|index| {
            json!({
                "recordId": format!("00000000-0000-4000-8000-{index:012}"),
                "revisionId": "1",
                "domainData": {"payload": "x".repeat(payload_length)}
            })
        })
        .collect::<Vec<_>>();
    canonicalize_json(&json!({
        "items": items,
        "meta": {
            "registryId": WIDE_REGISTRY,
            "datasetId": WIDE_DATASET,
            "recordTypeId": WIDE_ENTITY
        },
        "pageInfo": {"nextCursor": Value::Null}
    }))
    .expect("the crafted list response canonicalizes")
}

/// Drive one export page without a runtime. The export executor awaits only its
/// dispatch closure, and the stub below is ready on its first poll.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the stubbed export page never pends"),
    }
}

#[test]
fn data_export_requires_explicit_profile_permission() {
    let ordinary_list = compiled(false);
    assert_eq!(
        DataExportPlan::from_compiled(&ordinary_list, ENTITY, PROFILE, ["code"]),
        Err(DataError::InvalidBinding)
    );

    let base = |operations: Value, readable: Value| {
        json!({"datasets":{"test-dataset": {}},
            "apiVersion": "id.registrystack.org/formats/breg/project/v1alpha1",
            "kind": "BRegProject",
            "project": {"id": "export-contract", "version": "1", "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"},
            "recordTypes": {ENTITY: { "primaryDataset": "test-dataset", "route": "records", "mutationMode": "create-only",
                "fields": [{"id": "code", "type": "string", "maximumLength": 16,
                            "classification": "internal"}]
            }},
            "accessProfiles": {PROFILE: { "principalClaim": "principal", "requiredScopes": "unrestricted",
                "permissions": {"records": [{
                    "rowBoundaries": "unrestricted", "recordType": ENTITY,
                    "operations": operations, "readableFields": readable,
                    "allowDataExport": true
                }]}
            }}
        })
    };
    for invalid in [
        base(json!(["get"]), json!(["code"])),
        base(json!(["list"]), json!([])),
    ] {
        let diagnostics = compile_source(invalid).expect_err("invalid export authority is refused");
        assert!(diagnostics
            .iter()
            .any(|code| code == "breg.access-profile.data-export-invalid"));
    }

    let explicit = compiled(true);
    let plan =
        DataExportPlan::from_compiled(&explicit, ENTITY, PROFILE, ["readonly", "code"]).unwrap();
    assert_eq!(plan.requested_fields(), &["code", "readonly"]);
    assert_eq!(plan.entity_id(), ENTITY);
    assert_eq!(plan.profile_id(), PROFILE);

    let project_profile = json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1alpha1",
        "kind": "BRegProject",
        "project": {"id": "project-export", "version": "1", "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"},
        "accessProfiles": {"project-exporter": { "principalClaim": "principal", "requiredScopes": "unrestricted",
            "permissions": {"records": [{"recordType": ENTITY, "operations": ["list"],
                        "readableFields": ["code"], "allowDataExport": true, "rowBoundaries": "unrestricted"}]}
        }},
        "recordTypes": {ENTITY: { "primaryDataset": "test-dataset", "route": "records", "mutationMode": "create-only",
            "fields": [{"id": "code", "type": "string", "maximumLength": 16,
                        "classification": "internal"}]
        }}
    });
    let project_compiled = compile_source(project_profile).unwrap();
    assert!(
        project_compiled.entities()[ENTITY].access_profiles["project-exporter"].allow_data_export
    );
}

#[test]
fn data_validate_and_chunk_plan_reuse_runtime_rules_and_compiled_batch_bounds() {
    let registry = compiled(true);
    let input = format!(
        "{}\n{}\n{}\n",
        create_line("AA", 1),
        create_line("BB", 2),
        create_line("CC", 3)
    );
    let plan = DataImportPlan::from_jsonl(
        &registry,
        ENTITY,
        DataImportOperation::Create,
        PROFILE,
        input.as_bytes(),
    )
    .unwrap();
    assert_eq!(plan.item_count(), 3);
    assert_eq!(plan.maximum_items(), 2);
    assert_eq!(plan.maximum_bytes(), 400);
    assert_eq!(plan.chunks().len(), 2);
    assert_eq!(plan.chunks()[0].item_range(), 0..2);
    assert_eq!(plan.chunks()[1].item_range(), 2..3);
    for chunk in plan.chunks() {
        assert!(chunk.canonical_body().len() <= plan.maximum_bytes() as usize);
        let body = parse_json_strict(chunk.canonical_body()).unwrap();
        assert!(body["items"].as_array().unwrap().len() <= plan.maximum_items() as usize);
    }

    let invalid_create = [
        json!({"operation":"create","data":{"count":1}}),
        json!({"operation":"create","data":{"code":"A","count":1}}),
        json!({"operation":"create","data":{"code":"AA","count":"1"}}),
        json!({"operation":"create","data":{"code":"AA","readonly":"no"}}),
        json!({"operation":"create","data":{"code":"AA","hidden":"no"}}),
        json!({"operation":"create","data":{"code":"AA","unknown":"no"}}),
    ];
    for item in invalid_create {
        let line = format!("{}\n", serde_json::to_string(&item).unwrap());
        assert_eq!(
            DataImportPlan::from_jsonl(
                &registry,
                ENTITY,
                DataImportOperation::Create,
                PROFILE,
                line.as_bytes(),
            ),
            Err(DataError::InvalidItem)
        );
    }

    let patch = |operation: Value| {
        format!(
            "{}\n",
            serde_json::to_string(&json!({
                "operation":"patch",
                "recordId":"018f06d6-0248-7c7f-8a7e-df9dfbd83d2c",
                "ifMatch":"\"breg-revision\"",
                "patch":[operation]
            }))
            .unwrap()
        )
    };
    for invalid in [
        json!({"op":"remove","path":"/data/code"}),
        json!({"op":"replace","path":"/data/readonly","value":"no"}),
        json!({"op":"replace","path":"/data/hidden","value":"no"}),
        json!({"op":"replace","path":"/data/unknown","value":"no"}),
        json!({"op":"replace","path":"/data/count","value":"one"}),
        json!({"op":"test","path":"/data/hidden","value":"no"}),
        json!({"op":"move","path":"/data/count"}),
    ] {
        assert_eq!(
            DataImportPlan::from_jsonl(
                &registry,
                ENTITY,
                DataImportOperation::Patch,
                PROFILE,
                patch(invalid).as_bytes(),
            ),
            Err(DataError::InvalidItem)
        );
    }

    let duplicate = br#"{"operation":"create","operation":"create","data":{"code":"AA"}}
"#;
    assert_eq!(
        DataImportPlan::from_jsonl(
            &registry,
            ENTITY,
            DataImportOperation::Create,
            PROFILE,
            duplicate,
        ),
        Err(DataError::InvalidItem)
    );
    let oversized = format!("{}\n", create_line(&"X".repeat(600), 1));
    assert_eq!(
        DataImportPlan::from_jsonl(
            &registry,
            ENTITY,
            DataImportOperation::Create,
            PROFILE,
            oversized.as_bytes(),
        ),
        Err(DataError::InvalidItem),
        "field bounds are checked before HTTP body bounds"
    );
    let oversized_valid_field_registry = {
        let source = json!({"datasets":{"test-dataset": {}},
            "apiVersion":"id.registrystack.org/formats/breg/project/v1alpha1", "kind":"BRegProject",
            "project":{"id":"oversize", "version":"1", "defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
            "recordTypes":{ENTITY: {"primaryDataset":"test-dataset","route":"records","mutationMode":"create-only",
                "batch":{"maximumItems":2,"maximumBytes":100},
                "fields":[{"id":"code","type":"text","maximumLength":1000,"required":true,
                           "classification":"internal"}]}},
            "accessProfiles":{PROFILE: {"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"records":[{
                    "recordType":ENTITY,
                    "operations":["create","batch"],"readableFields":["code"],
                    "writableFields":["code"], "rowBoundaries": "unrestricted"}]}}}
        });
        compile_source(source).unwrap()
    };
    assert_eq!(
        DataImportPlan::from_jsonl(
            &oversized_valid_field_registry,
            ENTITY,
            DataImportOperation::Create,
            PROFILE,
            format!(
                "{}\n",
                serde_json::to_string(&json!({
                    "operation":"create", "data":{"code":"X".repeat(200)}
                }))
                .unwrap()
            )
            .as_bytes(),
        ),
        Err(DataError::ItemTooLarge)
    );
}

#[test]
fn data_lifecycle_uses_exact_compiled_api_names() {
    let registry = compile_source(json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1alpha1",
        "kind": "BRegProject",
        "project": {"id": "data-logical-names", "version": "1", "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"},
        "recordTypes": {ENTITY: {
            "primaryDataset": "test-dataset",
            "route": "records",
            "mutationMode": "mutable",
            "batch": {"maximumItems": 2, "maximumBytes": 400},
            "fields": [{
                "id": "record-code",
                "apiName": "publicCode",
                "type": "string",
                "minimumLength": 2,
                "maximumLength": 16,
                "required": true,
                "classification": "internal"
            }]
        }},
        "accessProfiles": {PROFILE: {
            "principalClaim": "principal",
            "requiredScopes": ["records:write"],
            "permissions": {"records": [{
                "recordType": ENTITY,
                "operations": ["create", "patch", "batch", "list"],
                "readableFields": ["record-code"],
                "writableFields": ["record-code"],
                "allowDataExport": true,
              "rowBoundaries": "unrestricted"
            }]}
        }}
    }))
    .unwrap();

    let create = b"{\"operation\":\"create\",\"data\":{\"publicCode\":\"AA\"}}\n";
    let create_plan = DataImportPlan::from_jsonl(
        &registry,
        ENTITY,
        DataImportOperation::Create,
        PROFILE,
        create,
    )
    .unwrap();
    let canonical = parse_json_strict(create_plan.chunks()[0].canonical_body()).unwrap();
    assert_eq!(canonical["items"][0]["data"]["publicCode"], "AA");
    assert!(canonical["items"][0]["data"].get("record-code").is_none());

    let internal_create = b"{\"operation\":\"create\",\"data\":{\"record-code\":\"AA\"}}\n";
    assert_eq!(
        DataImportPlan::from_jsonl(
            &registry,
            ENTITY,
            DataImportOperation::Create,
            PROFILE,
            internal_create,
        ),
        Err(DataError::InvalidItem)
    );

    let patch = b"{\"operation\":\"patch\",\"recordId\":\"018f06d6-0248-7c7f-8a7e-df9dfbd83d2c\",\"ifMatch\":\"\\\"breg-revision\\\"\",\"patch\":[{\"op\":\"replace\",\"path\":\"/data/publicCode\",\"value\":\"BB\"}]}\n";
    DataImportPlan::from_jsonl(
        &registry,
        ENTITY,
        DataImportOperation::Patch,
        PROFILE,
        patch,
    )
    .unwrap();
    let retired_patch = b"{\"operation\":\"patch\",\"recordIdentifier\":\"018f06d6-0248-7c7f-8a7e-df9dfbd83d2c\",\"ifMatch\":\"\\\"breg-revision\\\"\",\"patch\":[{\"op\":\"replace\",\"path\":\"/data/publicCode\",\"value\":\"BB\"}]}\n";
    assert_eq!(
        DataImportPlan::from_jsonl(
            &registry,
            ENTITY,
            DataImportOperation::Patch,
            PROFILE,
            retired_patch,
        ),
        Err(DataError::RetiredRecordIdentifier)
    );

    let mixed_patch = b"{\"operation\":\"patch\",\"recordId\":\"018f06d6-0248-7c7f-8a7e-df9dfbd83d2c\",\"recordIdentifier\":\"retired-value-canary\",\"ifMatch\":\"\\\"breg-revision\\\"\",\"patch\":[{\"op\":\"replace\",\"path\":\"/data/publicCode\",\"value\":\"BB\"}]}\n";
    let failure = DataImportPlan::from_jsonl(
        &registry,
        ENTITY,
        DataImportOperation::Patch,
        PROFILE,
        mixed_patch,
    )
    .expect_err("a retired key is refused even when the current key is supplied");
    assert_eq!(failure, DataError::RetiredRecordIdentifier);
    assert_eq!(
        failure.to_string(),
        "replace recordIdentifier with recordId in the patch item"
    );

    let export = DataExportPlan::from_compiled(&registry, ENTITY, PROFILE, ["publicCode"])
        .expect("the exact compiled API name is exportable");
    assert_eq!(export.requested_fields(), &["publicCode"]);
    assert_eq!(
        DataExportPlan::from_compiled(&registry, ENTITY, PROFILE, ["record-code"]),
        Err(DataError::InvalidBinding)
    );
}

#[test]
fn data_import_checkpoint_and_idempotency_are_exact_and_value_free() {
    let registry = compiled(true);
    let input = format!(
        "{}\n{}\n{}\n",
        create_line("ROW-CANARY-A", 1),
        create_line("ROW-CANARY-B", 2),
        create_line("ROW-CANARY-C", 3)
    );
    let plan = DataImportPlan::from_jsonl(
        &registry,
        ENTITY,
        DataImportOperation::Create,
        PROFILE,
        input.as_bytes(),
    )
    .unwrap();
    let mut checkpoint = DataImportCheckpoint::start(&plan, PACKAGE, SCHEMA).unwrap();
    let import_id = checkpoint.import_id().to_owned();
    let key = checkpoint
        .idempotency_key(&plan, 0, PACKAGE, SCHEMA, &import_id)
        .unwrap();
    assert_eq!(
        key,
        checkpoint
            .idempotency_key(&plan, 0, PACKAGE, SCHEMA, &import_id)
            .unwrap()
    );
    assert_ne!(
        key,
        checkpoint
            .idempotency_key(&plan, 1, PACKAGE, SCHEMA, &import_id)
            .unwrap()
    );
    checkpoint
        .commit_chunk(&plan, PACKAGE, SCHEMA, 0, &import_id)
        .unwrap();
    assert_eq!(checkpoint.completed_chunk_count(), 1);
    assert_eq!(checkpoint.next_item_index(), 2);
    assert!(checkpoint.next_byte_offset() > 0);
    assert!(!checkpoint.is_complete());
    let canonical = checkpoint.canonical_json().unwrap();
    assert_eq!(canonical, checkpoint.canonical_json().unwrap());
    DataImportCheckpoint::from_json(
        IMPORT_CHECKPOINT,
        &canonical,
        &plan,
        PACKAGE,
        SCHEMA,
        &import_id,
    )
    .unwrap();

    for field in [
        "packageRevision",
        "schemaFingerprint",
        "profileId",
        "inputDigest",
        "inputLength",
        "itemCount",
        "maximumItems",
        "maximumBytes",
        "nextItemIndex",
        "nextByteOffset",
        "committedPrefixDigest",
        "completedChunkCount",
        "importId",
    ] {
        let mut substituted = parse_json_strict(&canonical).unwrap();
        substituted[field] = if field == "importId" {
            json!("ce0a5a52-9ed4-4cc8-b71e-5311ed29709e")
        } else {
            match substituted[field] {
                Value::Number(_) => json!(999999),
                _ => json!("SUBSTITUTED-CANARY"),
            }
        };
        let bytes = canonicalize_json(&substituted).unwrap();
        let error = DataImportCheckpoint::from_json(
            IMPORT_CHECKPOINT,
            &bytes,
            &plan,
            PACKAGE,
            SCHEMA,
            &import_id,
        )
        .expect_err("every checkpoint binding is exact");
        let rendered = format!("{error:?} {error}");
        assert!(!rendered.contains("SUBSTITUTED-CANARY"));
        assert!(!rendered.contains(PACKAGE));
        assert!(!rendered.contains(PROFILE));
    }
    let mut unknown = parse_json_strict(&canonical).unwrap();
    unknown["unknownCanary"] = json!(true);
    let Err(DataError::CheckpointDocument(report)) = DataImportCheckpoint::from_json(
        IMPORT_CHECKPOINT,
        &canonicalize_json(&unknown).unwrap(),
        &plan,
        PACKAGE,
        SCHEMA,
        &import_id,
    ) else {
        panic!("an unknown checkpoint member is a document refusal");
    };
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "config.unknown-key")
        .expect("the unknown member is reported");
    assert_eq!(diagnostic.path, "/unknownCanary");
    assert_eq!(
        diagnostic
            .source
            .as_ref()
            .map(|source| source.file.as_str()),
        Some(IMPORT_CHECKPOINT)
    );
    let debug = format!("{plan:?} {checkpoint:?}");
    for canary in [
        "ROW-CANARY",
        ENTITY,
        PROFILE,
        PACKAGE,
        SCHEMA,
        &key,
        &import_id,
    ] {
        assert!(!debug.contains(canary), "Debug leaked canary {canary}");
    }
}

#[test]
fn data_export_checkpoint_refuses_package_profile_projection_or_prefix_substitution() {
    let registry = compiled(true);
    let plan =
        DataExportPlan::from_compiled(&registry, ENTITY, PROFILE, ["readonly", "code"]).unwrap();
    let (checkpoint, resume_state) = DataExportCheckpoint::start(&plan, PACKAGE, SCHEMA).unwrap();
    let first_prefix = concat!(
        r#"{"domainData":{"code":"OUTPUT-ROW-CANARY"},"recordId":"00000000-0000-4000-8000-000000000001","#,
        r#""revisionId":"1"}"#,
        "\n",
    )
    .as_bytes();
    assert_eq!(checkpoint.output_length(), 0);
    assert_eq!(checkpoint.record_count(), 0);
    assert!(!checkpoint.is_complete());
    let canonical = checkpoint.canonical_json().unwrap();
    DataExportCheckpoint::from_json(
        EXPORT_CHECKPOINT,
        &canonical,
        &plan,
        PACKAGE,
        SCHEMA,
        &[],
        &resume_state,
    )
    .unwrap();

    assert_eq!(
        checkpoint.validate_resume(&plan, "other-package", SCHEMA, &[], &resume_state,),
        Err(DataError::CheckpointMismatch)
    );
    let substituted_prefix = concat!(
        r#"{"domainData":{"code":"SUBSTITUTED-PREFIX-CANARY"},"recordId":"00000000-0000-4000-8000-000000000001","#,
        r#""revisionId":"1"}"#,
        "\n",
    )
    .as_bytes();
    assert_eq!(
        checkpoint.validate_resume(&plan, PACKAGE, SCHEMA, substituted_prefix, &resume_state,),
        Err(DataError::CheckpointMismatch)
    );
    for (field, replacement) in [
        ("profileId", json!("other-profile")),
        ("requestedFields", json!(["code"])),
        ("outputPrefixDigest", json!("substituted-prefix")),
        ("recordCount", json!(99)),
        (
            "nextCursor",
            json!("SYNTACTICALLY-VALID-CURSOR-SUBSTITUTION"),
        ),
        ("complete", json!(true)),
    ] {
        let mut substituted = parse_json_strict(&canonical).unwrap();
        substituted[field] = replacement;
        let bytes = canonicalize_json(&substituted).unwrap();
        let error = DataExportCheckpoint::from_json(
            EXPORT_CHECKPOINT,
            &bytes,
            &plan,
            PACKAGE,
            SCHEMA,
            &[],
            &resume_state,
        )
        .expect_err("export resume substitution is refused");
        let rendered = format!("{error:?} {error}");
        for canary in [
            PACKAGE,
            PROFILE,
            "OUTPUT-ROW-CANARY",
            "SYNTACTICALLY-VALID-CURSOR-SUBSTITUTION",
        ] {
            assert!(!rendered.contains(canary));
        }
    }

    let mut forged_terminal = parse_json_strict(&canonical).unwrap();
    forged_terminal["outputLength"] = json!(first_prefix.len());
    forged_terminal["outputPrefixDigest"] = json!(sha256_hex(first_prefix));
    forged_terminal["recordCount"] = json!(1);
    forged_terminal["completedPageCount"] = json!(1);
    forged_terminal["complete"] = json!(true);
    assert_eq!(
        DataExportCheckpoint::from_json(
            EXPORT_CHECKPOINT,
            &canonicalize_json(&forged_terminal).unwrap(),
            &plan,
            PACKAGE,
            SCHEMA,
            first_prefix,
            &resume_state,
        ),
        Err(DataError::CheckpointMismatch),
        "a caller cannot turn an initial or partial checkpoint into terminal authority"
    );
    let debug = format!("{plan:?} {checkpoint:?}");
    for canary in [ENTITY, PROFILE, PACKAGE, SCHEMA, "OUTPUT-ROW-CANARY"] {
        assert!(!debug.contains(canary), "Debug leaked canary {canary}");
    }
}

/// The header an earlier `bregctl` wrote into a checkpoint.
const EARLIER_CHECKPOINT_API_VERSION: &str = "registry.registrystack.org/v1alpha1";

fn checkpoint_refusal_codes(error: DataError, file: &str) -> Vec<(String, String)> {
    let DataError::CheckpointDocument(report) = error else {
        panic!("a checkpoint header refusal is a document refusal, got {error:?}");
    };
    report
        .diagnostics()
        .iter()
        .map(|diagnostic| {
            assert_eq!(
                diagnostic
                    .source
                    .as_ref()
                    .map(|source| source.file.as_str()),
                Some(file),
                "every diagnostic names the checkpoint file as given"
            );
            (diagnostic.code.clone(), diagnostic.suggested_action.clone())
        })
        .collect()
}

#[test]
fn checkpoints_carry_their_header_and_refuse_the_one_an_earlier_bregctl_wrote() {
    let registry = compiled(true);
    let import_plan = DataImportPlan::from_jsonl(
        &registry,
        ENTITY,
        DataImportOperation::Create,
        PROFILE,
        format!("{}\n", create_line("ROW-CANARY-A", 1)).as_bytes(),
    )
    .unwrap();
    let import = DataImportCheckpoint::start(&import_plan, PACKAGE, SCHEMA).unwrap();
    let import_canonical = import.canonical_json().unwrap();
    let import_json = parse_json_strict(&import_canonical).unwrap();
    assert_eq!(import_json["apiVersion"], IMPORT_CHECKPOINT_API_VERSION);
    assert_eq!(import_json["kind"], IMPORT_CHECKPOINT_KIND);
    let read = DataImportCheckpoint::read(IMPORT_CHECKPOINT, &import_canonical).unwrap();
    assert_eq!(read.canonical_json().unwrap(), import_canonical);

    let export_plan =
        DataExportPlan::from_compiled(&registry, ENTITY, PROFILE, ["readonly", "code"]).unwrap();
    let (export, _) = DataExportCheckpoint::start(&export_plan, PACKAGE, SCHEMA).unwrap();
    let export_canonical = export.canonical_json().unwrap();
    let export_json = parse_json_strict(&export_canonical).unwrap();
    assert_eq!(export_json["apiVersion"], EXPORT_CHECKPOINT_API_VERSION);
    assert_eq!(export_json["kind"], EXPORT_CHECKPOINT_KIND);
    assert!(
        export_json.get("nextCursor").is_none(),
        "a checkpoint without a cursor leaves the member out"
    );
    let read = DataExportCheckpoint::read(EXPORT_CHECKPOINT, &export_canonical).unwrap();
    assert_eq!(read.canonical_json().unwrap(), export_canonical);

    for (current, file, earlier_kind, current_kind, fix) in [
        (
            &import_json,
            IMPORT_CHECKPOINT,
            "RegistryDataImportCheckpoint",
            IMPORT_CHECKPOINT_KIND,
            "Finish this import with the bregctl that wrote the checkpoint",
        ),
        (
            &export_json,
            EXPORT_CHECKPOINT,
            "RegistryDataExportCheckpoint",
            EXPORT_CHECKPOINT_KIND,
            "Finish this export with the bregctl that wrote the checkpoint",
        ),
    ] {
        let read = |document: &Value| {
            let bytes = canonicalize_json(document).unwrap();
            if file == IMPORT_CHECKPOINT {
                DataImportCheckpoint::read(file, &bytes).map(|_| ())
            } else {
                DataExportCheckpoint::read(file, &bytes).map(|_| ())
            }
        };

        let mut earlier = current.clone();
        earlier["apiVersion"] = json!(EARLIER_CHECKPOINT_API_VERSION);
        earlier["kind"] = json!(earlier_kind);
        let codes = checkpoint_refusal_codes(read(&earlier).unwrap_err(), file);
        assert!(
            codes.iter().any(|(code, _)| code == "config.wrong-kind"),
            "{codes:?}"
        );

        let mut retired = current.clone();
        retired["apiVersion"] = json!(EARLIER_CHECKPOINT_API_VERSION);
        retired["kind"] = json!(current_kind);
        let codes = checkpoint_refusal_codes(read(&retired).unwrap_err(), file);
        assert!(
            codes
                .iter()
                .any(|(code, action)| code == "config.retired-api-version" && action.contains(fix)),
            "{codes:?}"
        );
    }
}

#[test]
fn checkpoint_counts_are_refused_outside_their_bounds() {
    let registry = compiled(true);
    let import_plan = DataImportPlan::from_jsonl(
        &registry,
        ENTITY,
        DataImportOperation::Create,
        PROFILE,
        format!("{}\n", create_line("ROW-CANARY-A", 1)).as_bytes(),
    )
    .unwrap();
    let import = DataImportCheckpoint::start(&import_plan, PACKAGE, SCHEMA).unwrap();
    let import_json = parse_json_strict(&import.canonical_json().unwrap()).unwrap();
    for (member, value) in [
        ("maximumItems", json!(0)),
        ("maximumItems", json!(101)),
        ("maximumBytes", json!(0)),
        ("itemCount", json!(1_000_001)),
        ("nextByteOffset", json!(256 * 1024 * 1024 + 1)),
    ] {
        let mut changed = import_json.clone();
        changed[member] = value;
        let bytes = canonicalize_json(&changed).unwrap();
        let Err(DataError::CheckpointDocument(report)) =
            DataImportCheckpoint::read(IMPORT_CHECKPOINT, &bytes)
        else {
            panic!("{member} outside its bounds is refused by the reader");
        };
        let found: Vec<_> = report
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect();
        assert_eq!(
            found,
            [("config.out-of-range".to_owned(), format!("/{member}"))],
            "{member}"
        );
    }
}

#[test]
fn the_registered_checkpoint_examples_read() {
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/formats");
    let bytes = std::fs::read(examples.join("import.checkpoint.json"))
        .expect("the import checkpoint example reads");
    let checkpoint = DataImportCheckpoint::read("import.checkpoint.json", &bytes)
        .expect("the import checkpoint example is accepted");
    assert_eq!(checkpoint.canonical_json().unwrap(), bytes);
    let bytes = std::fs::read(examples.join("export.checkpoint.json"))
        .expect("the export checkpoint example reads");
    let checkpoint = DataExportCheckpoint::read("export.checkpoint.json", &bytes)
        .expect("the export checkpoint example is accepted");
    assert_eq!(checkpoint.canonical_json().unwrap(), bytes);
}

/// `bregctl` resumes an interrupted export by discarding at most one page of
/// uncommitted tail, a bound it reads from this crate. Pin the relationship
/// where the page is produced so a page size change fails here instead of
/// silently shortening a resume past a committed record.
#[test]
fn one_export_page_stays_within_the_bound_a_resumed_tail_is_measured_against() {
    assert_eq!(
        MAX_DATA_EXPORT_PAGE_BYTES, MAX_DATA_HTTP_RESPONSE_BYTES,
        "the page bound a resume discards a tail against is the response bound"
    );
    let registry = wide_export_registry();
    let plan = DataExportPlan::from_compiled(&registry, WIDE_ENTITY, PROFILE, ["payload"])
        .expect("the wide export permission compiles");
    let overhead = wide_export_body(0, COMPILED_MAXIMUM_PAGE_SIZE).len();
    let payload_length = (MAX_DATA_HTTP_RESPONSE_BYTES - overhead) / COMPILED_MAXIMUM_PAGE_SIZE;
    let body = wide_export_body(payload_length, COMPILED_MAXIMUM_PAGE_SIZE);
    assert!(
        body.len() <= MAX_DATA_HTTP_RESPONSE_BYTES
            && MAX_DATA_HTTP_RESPONSE_BYTES - body.len() < COMPILED_MAXIMUM_PAGE_SIZE,
        "the crafted response fills the response bound"
    );

    let (mut checkpoint, resume_state) =
        DataExportCheckpoint::start(&plan, PACKAGE, SCHEMA).expect("the export checkpoint starts");
    let output_state = DataExportOutputState::empty();
    let progress = block_on(execute_export_page(
        &plan,
        &mut checkpoint,
        PACKAGE,
        SCHEMA,
        &output_state,
        &resume_state,
        |_request| {
            let body = body.clone();
            async move { DataHttpResponse::new(200, Some("application/json".to_owned()), body) }
        },
    ))
    .expect("a maximal authorized page is accepted")
    .expect("the page carries export progress");
    let (page_bytes, _output_state, _resume_state) = progress.into_parts();
    assert!(
        page_bytes.len() <= MAX_DATA_EXPORT_PAGE_BYTES,
        "a full page appended {} bytes, more than a resume would discard",
        page_bytes.len()
    );
    assert!(
        page_bytes.len() > MAX_DATA_EXPORT_PAGE_BYTES - 16 * 1024,
        "the page has to approach the bound for this to prove anything"
    );
}

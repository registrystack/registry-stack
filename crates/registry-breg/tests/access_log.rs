// SPDX-License-Identifier: Apache-2.0

//! Compiler contract for the governed subject-facing access log.

use registry_breg::{compile_project, parse_project_json, CompileFailure, CompileProfile};
use registry_platform_canonical_json::parse_json_strict;
use serde_json::{json, Value};

fn source() -> Value {
    json!({"datasets":{"people": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "access-log-registry",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://registry.example.test/access-log"
        },
        "recordTypes": {"person": {
            "primaryDataset": "people",
            "route": "people",
            "mutationMode": "mutable",
            "classification": "restricted",
            "fields": [
                {
                    "id": "citizen-id",
                    "type": "string",
                    "minimumLength": 1,
                    "maximumLength": 128,
                    "required": true,
                    "classification": "restricted"
                },
                {
                    "id": "display-name",
                    "type": "string",
                    "maximumLength": 200,
                    "required": true,
                    "classification": "restricted"
                }
            ],
            "accessLog": {
                "subjectField": "citizen-id",
                "trustedIntermediaries": ["evidence-service"],
                "exemptions": {
                    "investigator": {
                        "reason": "active-investigation",
                        "delayDays": 7
                    }
                }
            }
        }},
        "accessProfiles": {
            "subject": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": "unrestricted",
                "permissions": {"records": [{
                    "recordType": "person",
                    "operations": ["get", "list"],
                    "readableFields": ["citizen-id", "display-name"],
                    "rowBoundaries": "unrestricted"
                }]}
            },
            "investigator": {
                "principalClaim": "registry_principal",
                "requiredScopes": "unrestricted",
                "permissions": {"records": [{
                    "recordType": "person",
                    "operations": ["get"],
                    "readableFields": ["display-name"],
                    "rowBoundaries": "unrestricted"
                }]}
            },
            "writer": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:write"],
                "permissions": {"records": [{
                    "recordType": "person",
                    "operations": ["create"],
                    "writableFields": ["citizen-id", "display-name"],
                    "rowBoundaries": "unrestricted"
                }]}
            }
        }
    })
}

fn compile(value: &Value) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    let project = parse_project_json(&serde_json::to_vec(value).unwrap()).expect("source parses");
    compile_project(&project, &[], CompileProfile::Authoring)
}

fn refusal_codes(value: &Value) -> Vec<String> {
    compile(value)
        .expect_err("source must be refused")
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect()
}

fn assert_refused(value: &Value, code: &str) {
    let codes = refusal_codes(value);
    assert!(
        codes.iter().any(|candidate| candidate == code),
        "expected {code}, got {codes:?}"
    );
}

fn add_relationship_reader(value: &mut Value) {
    value["recordTypes"]
        .as_object_mut()
        .unwrap()
        .extend([("case".to_owned(), json!({
            "primaryDataset": "people",
            "route": "cases",
            "mutationMode": "mutable",
            "classification": "restricted",
            "fields": [{
                "id": "case-code", "type": "string", "maximumLength": 64,
                "required": true, "classification": "restricted"
            }],
            "readPaths": [{
                "id": "people", "through": "case-person", "to": "person", "route": "people"
            }]
        })), ("case-person".to_owned(), json!({
            "primaryDataset": "people",
            "route": "case-people",
            "mutationMode": "mutable",
            "classification": "restricted",
            "fields": [
                {"id": "case", "type": "reference", "target": "case", "required": true, "classification": "restricted"},
                {"id": "person", "type": "reference", "target": "person", "required": true, "classification": "restricted"}
            ]
        }))]);
    let profile = json!({

        "principalClaim": "registry_principal",
        "requiredScopes": "unrestricted",
        "permissions": {"records": [{
            "recordType": "case",
            "operations": ["get"],
            "readableFields": ["case-code"],
            "rowBoundaries": "unrestricted",
            "readPaths": [{"path": "people", "readableFields": ["display-name"]}]
        }]}
    });
    value["accessProfiles"]["relationship-investigator"] = profile;
}

#[test]
fn access_log_compiles_governed_defaults_and_policy() {
    let compiled = compile(&source()).expect("access-log policy compiles");
    let policy = compiled.entities()["person"]
        .access_log
        .as_ref()
        .expect("compiled entity carries access-log policy");
    assert_eq!(policy.subject_field, "citizen-id");
    assert_eq!(policy.retention_days, 90);
    assert_eq!(
        policy.trusted_intermediaries,
        ["evidence-service".to_owned()].into()
    );
    assert_eq!(policy.exemptions["investigator"].delay_days, 7);

    let effective = serde_json::to_value(&compiled.entities()["person"]).unwrap();
    assert_eq!(effective["accessLog"]["retentionDays"], 90);
    assert_eq!(
        effective["accessLog"]["exemptions"]["investigator"]["reason"],
        "active-investigation"
    );
}

#[test]
fn generated_openapi_publishes_the_subject_owned_bounded_route() {
    let compiled = compile(&source()).expect("access-log policy compiles");
    let artifact = compiled
        .artifacts()
        .get("generated/openapi.json")
        .expect("OpenAPI is generated");
    let openapi = parse_json_strict(&artifact.bytes).expect("OpenAPI is strict JSON");
    let operation = &openapi["paths"]["/v1/records/people/{record_id}/access-log"]["get"];
    assert_eq!(operation["operationId"], "records.person.get.access-log");
    assert_eq!(operation["x-registry-operation"], "access_log");
    assert_eq!(
        operation["x-registry-responseShape"],
        "BRegSubjectAccessLogV1"
    );
    assert_eq!(operation["security"], json!([{"bearerAuth": []}]));
    assert_eq!(
        operation["x-registry-accessProfiles"],
        json!(["investigator", "subject"])
    );
    assert!(operation["description"]
        .as_str()
        .unwrap()
        .contains("subject field must exactly match the verified principal"));
    let parameters = operation["parameters"].as_array().unwrap();
    let limit = parameters
        .iter()
        .find(|parameter| parameter["name"] == "limit")
        .unwrap();
    assert_eq!(
        limit["schema"],
        json!({"type":"integer", "minimum":1, "maximum":100, "default":50})
    );
    let cursor = parameters
        .iter()
        .find(|parameter| parameter["name"] == "cursor")
        .unwrap();
    assert_eq!(cursor["schema"], json!({"type":"string", "format":"uuid"}));
    assert_eq!(
        operation["responses"]["200"]["headers"]["Cache-Control"]["schema"]["const"],
        "no-store"
    );
    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/SubjectAccessLogPage"
    );
    assert!(operation["responses"]["404"].is_object());
    for (status, code) in [
        ("400", "access-profile.ambiguous"),
        ("403", "profile.not-authorized"),
    ] {
        assert_eq!(
            operation["responses"][status]["content"]["application/problem+json"]["examples"][code]
                ["value"]["code"],
            code
        );
    }
    let schema = &openapi["components"]["schemas"]["SubjectAccessLogPage"];
    assert_eq!(schema["properties"]["events"]["maxItems"], 100);
    assert_eq!(
        schema["properties"]["events"]["items"]["required"],
        json!([
            "id",
            "accessedAt",
            "requester",
            "serviceClient",
            "purpose",
            "operationId",
            "visibleAfter",
            "exemptionReason",
            "accessReason",
            "accessKind"
        ])
    );
    let properties = &schema["properties"]["events"]["items"]["properties"];
    assert_eq!(properties["purpose"]["type"], json!(["string", "null"]));
    assert_eq!(
        properties["accessReason"],
        json!({"type": ["string", "null"], "minLength": 1, "maxLength": 512})
    );
    assert_eq!(
        properties["accessKind"],
        json!({"type": "string", "enum": ["read", "write"]})
    );
}

#[test]
fn generated_openapi_omits_access_log_route_without_entity_opt_in() {
    let mut value = source();
    value["recordTypes"]["person"]
        .as_object_mut()
        .unwrap()
        .remove("accessLog");
    let compiled = compile(&value).expect("ordinary entity compiles");
    let artifact = compiled.artifacts().get("generated/openapi.json").unwrap();
    let openapi = parse_json_strict(&artifact.bytes).unwrap();
    assert!(openapi["paths"]
        .get("/v1/records/people/{record_id}/access-log")
        .is_none());
    assert!(openapi["components"]["schemas"]
        .get("SubjectAccessLogPage")
        .is_none());
}

#[test]
fn subject_field_must_be_bounded_plaintext_text() {
    let mut unknown = source();
    unknown["recordTypes"]["person"]["accessLog"]["subjectField"] = json!("unknown");
    assert_refused(&unknown, "breg.access-log.subject-field-invalid");

    let mut encrypted = source();
    encrypted["recordTypes"]["person"]["fields"][0]["encrypted"] = json!(true);
    assert_refused(&encrypted, "breg.access-log.subject-field-invalid");

    let mut wrong_type = source();
    wrong_type["recordTypes"]["person"]["fields"][0] = json!({
        "id": "citizen-id", "type": "int64", "required": true,
        "classification": "restricted"
    });
    assert_refused(&wrong_type, "breg.access-log.subject-field-invalid");

    let mut too_long = source();
    too_long["recordTypes"]["person"]["fields"][0]["maximumLength"] = json!(513);
    assert_refused(&too_long, "breg.access-log.subject-field-invalid");
}

#[test]
fn optional_subject_field_compiles_with_plaintext_bounds() {
    let mut optional_string = source();
    optional_string["recordTypes"]["person"]["fields"][0]["required"] = json!(false);
    optional_string["recordTypes"]["person"]["fields"][0]["maximumLength"] = json!(255);
    let compiled =
        compile(&optional_string).expect("optional plaintext string subjectField compiles");
    let policy = compiled.entities()["person"]
        .access_log
        .as_ref()
        .expect("compiled access-log policy");
    assert_eq!(policy.subject_field, "citizen-id");

    let mut optional_text = source();
    optional_text["recordTypes"]["person"]["fields"][0] = json!({
        "id": "citizen-id",
        "type": "text",
        "maximumLength": 512,
        "required": false,
        "classification": "restricted"
    });
    let compiled = compile(&optional_text).expect("optional plaintext text subjectField compiles");
    assert_eq!(
        compiled.entities()["person"]
            .access_log
            .as_ref()
            .expect("compiled access-log policy")
            .subject_field,
        "citizen-id"
    );

    let mut optional_encrypted = optional_string.clone();
    optional_encrypted["recordTypes"]["person"]["fields"][0]["encrypted"] = json!(true);
    assert_refused(&optional_encrypted, "breg.access-log.subject-field-invalid");

    let mut optional_too_long = optional_string;
    optional_too_long["recordTypes"]["person"]["fields"][0]["maximumLength"] = json!(513);
    assert_refused(&optional_too_long, "breg.access-log.subject-field-invalid");
}

#[test]
fn retention_and_exemption_delays_are_bounded() {
    for invalid in [0, 3_651] {
        let mut value = source();
        value["recordTypes"]["person"]["accessLog"]["retentionDays"] = json!(invalid);
        assert_refused(&value, "breg.access-log.retention-days-invalid");
    }
    for invalid in [0, 90] {
        let mut value = source();
        value["recordTypes"]["person"]["accessLog"]["exemptions"]["investigator"]["delayDays"] =
            json!(invalid);
        assert_refused(&value, "breg.access-log.exemption-delay-invalid");
    }
}

#[test]
fn trusted_intermediaries_are_explicit_and_bounded() {
    for invalid in ["", "evidence service", "evidence\nservice"] {
        let mut value = source();
        value["recordTypes"]["person"]["accessLog"]["trustedIntermediaries"] = json!([invalid]);
        assert_refused(&value, "breg.access-log.trusted-intermediary-invalid");
    }

    let mut too_many = source();
    too_many["recordTypes"]["person"]["accessLog"]["trustedIntermediaries"] = json!((0..65)
        .map(|index| format!("client-{index}"))
        .collect::<Vec<_>>());
    assert_refused(&too_many, "breg.access-log.trusted-intermediaries-too-many");
}

#[test]
fn exemptions_name_read_profiles_and_bounded_policy_text() {
    let mut unknown = source();
    let exemption = unknown["recordTypes"]["person"]["accessLog"]["exemptions"]
        .as_object_mut()
        .unwrap()
        .remove("investigator")
        .unwrap();
    unknown["recordTypes"]["person"]["accessLog"]["exemptions"]["missing"] = exemption;
    assert_refused(&unknown, "breg.access-log.exemption-profile-invalid");

    let mut nonreader = source();
    let exemption = nonreader["recordTypes"]["person"]["accessLog"]["exemptions"]
        .as_object_mut()
        .unwrap()
        .remove("investigator")
        .unwrap();
    nonreader["recordTypes"]["person"]["accessLog"]["exemptions"]["writer"] = exemption;
    assert_refused(&nonreader, "breg.access-log.exemption-profile-invalid");

    for invalid in ["", " padded", "line\nbreak"] {
        let mut value = source();
        value["recordTypes"]["person"]["accessLog"]["exemptions"]["investigator"]["reason"] =
            json!(invalid);
        assert_refused(&value, "breg.access-log.exemption-reason-invalid");
    }

    let mut too_long = source();
    too_long["recordTypes"]["person"]["accessLog"]["exemptions"]["investigator"]["reason"] =
        json!("x".repeat(257));
    assert_refused(&too_long, "breg.access-log.exemption-reason-invalid");

    let mut hidden_direction = source();
    hidden_direction["recordTypes"]["person"]["accessLog"]["exemptions"]["investigator"]
        ["reason"] = json!("active\u{202e}investigation");
    let report = parse_project_json(&serde_json::to_vec(&hidden_direction).unwrap())
        .expect_err("the source reader refuses hidden text direction");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "config.invalid-value")
        .expect("the DisplayText refusal is retained");
    assert_eq!(
        diagnostic.path,
        "project.recordTypes.person.accessLog.exemptions.investigator.reason"
    );

    let mut directly_constructed =
        parse_project_json(&serde_json::to_vec(&source()).unwrap()).expect("source parses");
    directly_constructed.entities[0]
        .access_log
        .as_mut()
        .unwrap()
        .exemptions
        .get_mut("investigator")
        .unwrap()
        .reason = "active\u{202e}investigation".to_owned();
    let failure = compile_project(&directly_constructed, &[], CompileProfile::Authoring)
        .expect_err("directly constructed hidden text direction is refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.access-log.exemption-reason-invalid"));
}

#[cfg(feature = "schema")]
#[test]
fn exemption_reason_schema_composes_display_text_and_existing_length_bounds() {
    let documents = registry_breg::schema::documents().expect("authoring schemas generate");
    let schema: Value =
        serde_json::from_str(&documents[registry_breg::schema::REGISTRY_PROJECT_SCHEMA_FILE])
            .expect("the project schema is JSON");
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .expect("the project schema compiles");
    let reason = |text: &str| {
        let mut value = source();
        value["recordTypes"]["person"]["accessLog"]["exemptions"]["investigator"]["reason"] =
            json!(text);
        value
    };

    assert!(validator.is_valid(&reason("تحقيق نشط\u{200f}")));
    for refused in [
        reason("active\u{202e}investigation"),
        reason(""),
        reason(&"x".repeat(257)),
    ] {
        assert!(!validator.is_valid(&refused));
    }
}

#[test]
fn relationship_exemptions_bind_the_authority_entity_and_read_path() {
    let mut value = source();
    add_relationship_reader(&mut value);
    value["recordTypes"]["person"]["accessLog"]["exemptions"]["relationship-investigator"] = json!({
        "sourceRecordType": "case",
        "reason": "active-investigation",
        "delayDays": 7
    });
    let compiled = compile(&value).expect("relationship exemption compiles");
    let exemption = &compiled.entities()["person"]
        .access_log
        .as_ref()
        .unwrap()
        .exemptions["relationship-investigator"];
    assert_eq!(exemption.source_entity.as_deref(), Some("case"));

    let mut no_grant = value.clone();
    no_grant["accessProfiles"]["relationship-investigator"]["permissions"]["records"][0]
        ["readPaths"] = json!([]);
    assert_refused(&no_grant, "breg.access-log.exemption-profile-invalid");

    let mut wrong_target = value.clone();
    wrong_target["recordTypes"]["case"]["readPaths"][0]["to"] = json!("case");
    assert_refused(&wrong_target, "breg.access-log.exemption-profile-invalid");

    let mut unknown_source = value;
    unknown_source["recordTypes"]["person"]["accessLog"]["exemptions"]
        ["relationship-investigator"]["sourceRecordType"] = json!("missing");
    assert_refused(&unknown_source, "breg.access-log.exemption-profile-invalid");
}

//! The `credentialStatus` member of an assertion definition: carried into the
//! bundle requirement, refused unless every representation is an SD-JWT VC,
//! and warned about when absent above the long-validity threshold.

use registry_evidence_authoring::{
    compile::{self, CheckedPackRoute},
    project::{self, EvidenceProject},
    Finding,
};
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const DEFINITION: &str = "licence-status";

fn project_value() -> Value {
    json!({
        "project": {"id": "licence-check", "version": "1"},
        "lookups": {"licence-number": {"maximumAggregateBytes": 32, "fields": {"number": {"type": "string", "minimumBytes": 4, "maximumBytes": 32}}}},
        "derivations": {"derive-licence": {"interface": "assertion-derive/v1", "source": "functions/derive.rhai"}},
        "sources": {"licence-record": {"pack": {"id": "synthetic-register", "version": "1"}, "route": "licence", "connection": "synthetic-register", "inputs": {"recordId": {"selector": {"role": "licensee", "profile": "licence-number", "field": "number"}}}, "acquisitionPosture": "record-transformed"}},
        "assertionDefinitions": {DEFINITION: {
            "question": "Does this licence holder hold a current licence?",
            "semantics": {"requirement": "urn:example:requirement:licence-status:v1", "kind": "criterion", "evidenceType": "urn:example:evidence-type:licence-status:v1", "referenceFrameworks": ["urn:example:framework:licence-check:v1"]},
            "purpose": "licence-check",
            "grantCeiling": {"authorities": ["organizational"], "actorKinds": ["service"], "valueOrigins": ["request"], "audiences": ["urn:example:audience:portal"]},
            "subjects": [{"role": "licensee", "selectors": ["licence-number"]}],
            "acquisition": {"source": "licence-record"},
            "derive": {"derivation": "derive-licence"},
            "outputs": {
                "current": {"concept": "urn:example:concept:licence-current:v1", "type": "boolean"}
            },
            "validitySeconds": 300,
            "subjectBinding": "audience-scoped",
            "representations": ["sd-jwt-vc"],
            "credentialStatus": {}
        }}
    })
}

fn project_with(edit: impl FnOnce(&mut Value)) -> EvidenceProject {
    let mut value = project_value();
    edit(&mut value["assertionDefinitions"][DEFINITION]);
    serde_json::from_value(value).expect("project shape")
}

fn scripts() -> BTreeMap<String, String> {
    BTreeMap::from([(
        "functions/derive.rhai".to_owned(),
        "fn derive(facts, selectors, context) { [#{output: \"current\", value: true}] }".to_owned(),
    )])
}

fn sha256_uri(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::new();
    for byte in Sha256::digest(bytes) {
        write!(&mut hex, "{byte:02x}").unwrap();
    }
    format!("sha256:{hex}")
}

fn pack_routes() -> Vec<CheckedPackRoute> {
    let inputs_schema = json!({"type": "object", "additionalProperties": false, "required": ["recordId"], "properties": {"recordId": {"type": "string", "minLength": 4, "maxLength": 32}}});
    let facts_schema = json!({"type": "object", "additionalProperties": false, "properties": {"status": {"type": "string"}}});
    let inputs_bytes = serde_json::to_vec(&inputs_schema).unwrap();
    let facts_bytes = serde_json::to_vec(&facts_schema).unwrap();
    let pack_bytes = serde_json::to_vec(&json!({
        "apiVersion": "id.registrystack.org/formats/adapter/pack/v1alpha1", "kind": "AdapterPack", "id": "synthetic-register", "version": "1", "testedVersions": [],
        "sourceRoutes": [{"id": "licence", "evidence": {
            "inputsSchema": {"path": "schemas/inputs.schema.json", "digest": sha256_uri(&inputs_bytes)},
            "factsSchema": {"path": "schemas/facts.schema.json", "digest": sha256_uri(&facts_bytes)}}}]
    }))
    .unwrap();
    vec![CheckedPackRoute {
        pack: project::PackReference {
            id: LocalId::new("synthetic-register").unwrap(),
            version: "1".to_owned(),
        },
        route: LocalId::new("licence").unwrap(),
        digest: sha256_uri(&pack_bytes),
        inputs_schema,
        facts_schema,
        acquisition_posture: project::AcquisitionPosture::RecordTransformed,
        pack_bytes,
        artifacts: BTreeMap::from([
            ("schemas/inputs.schema.json".to_owned(), inputs_bytes),
            ("schemas/facts.schema.json".to_owned(), facts_bytes),
        ]),
    }]
}

fn compile_project(project: &EvidenceProject) -> Result<compile::CompiledProject, Vec<Finding>> {
    compile::compile_with_pack_routes(project, &scripts(), &pack_routes())
}

fn codes(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|finding| finding.code).collect()
}

#[test]
fn credential_status_compiles_into_the_bundle_requirement() {
    let project = project_with(|_| {});
    assert!(project::validate_project(&project).is_empty());
    let compiled = compile_project(&project).unwrap();
    assert_eq!(
        compiled.model["requirements"][0]["credentialStatus"],
        json!({})
    );
}

#[test]
fn a_definition_without_credential_status_emits_no_member() {
    let project = project_with(|definition| {
        definition
            .as_object_mut()
            .unwrap()
            .remove("credentialStatus");
    });
    let compiled = compile_project(&project).unwrap();
    assert!(compiled.model["requirements"][0]
        .get("credentialStatus")
        .is_none());
}

#[test]
fn a_member_inside_credential_status_is_refused() {
    let mut value = project_value();
    value["assertionDefinitions"][DEFINITION]["credentialStatus"]["listId"] = json!("one");
    assert!(serde_json::from_value::<EvidenceProject>(value).is_err());
}

#[test]
fn credential_status_without_an_sd_jwt_vc_representation_is_refused_naming_the_fix() {
    let project = project_with(|definition| {
        definition["representations"] = json!(["signed-jws"]);
    });
    let findings = project::validate_project(&project);
    assert_eq!(
        codes(&findings),
        ["credential-status-representation"],
        "{findings:?}"
    );
    assert!(findings[0]
        .message
        .contains("offer only sd-jwt-vc and sd-jwt-vc-batch"));
    assert_eq!(
        findings[0].field.to_json_pointer(),
        format!("/assertionDefinitions/{DEFINITION}/credentialStatus")
    );
}

#[test]
fn credential_status_beside_a_representation_that_cannot_be_withdrawn_is_refused() {
    for other in ["signed-jws", "unsigned-json"] {
        let project = project_with(|definition| {
            definition["representations"] = json!([other, "sd-jwt-vc"]);
        });
        let findings = project::validate_project(&project);
        assert_eq!(
            codes(&findings),
            ["credential-status-representation"],
            "{other}: {findings:?}"
        );
        assert!(findings[0]
            .message
            .contains("offer only sd-jwt-vc and sd-jwt-vc-batch"));
    }
}

#[test]
fn credential_status_with_the_batch_representation_is_accepted() {
    let project = project_with(|definition| {
        definition["subjectBinding"] = json!("holder-bound");
        definition["representations"] = json!(["sd-jwt-vc-batch"]);
    });
    assert!(
        !codes(&project::validate_project(&project)).contains(&"credential-status-representation")
    );
}

#[test]
fn long_validity_without_status_starts_above_the_threshold_only() {
    let threshold = 3600;
    assert!(!project::long_validity_without_status(threshold, threshold));
    assert!(project::long_validity_without_status(
        threshold + 1,
        threshold
    ));
}

#[test]
fn the_validity_cap_is_ten_years_and_the_status_threshold_one_year() {
    assert_eq!(project::MAX_VALIDITY_SECONDS, 315_360_000);
    assert_eq!(project::LONG_VALIDITY_THRESHOLD_SECONDS, 31_536_000);
}

fn without_status(validity_seconds: u64) -> EvidenceProject {
    project_with(|definition| {
        definition
            .as_object_mut()
            .unwrap()
            .remove("credentialStatus");
        definition["validitySeconds"] = json!(validity_seconds);
    })
}

#[test]
fn one_year_of_validity_needs_no_credential_status() {
    assert!(project::validate_project(&without_status(31_536_000)).is_empty());
}

/// A long validity without status is the author's choice: the project
/// validation refuses nothing, and the read path warns instead.
#[test]
fn validity_past_one_year_without_credential_status_is_not_refused() {
    for seconds in [31_536_001, 315_360_000] {
        let findings = project::validate_project(&without_status(seconds));
        assert!(findings.is_empty(), "{seconds}: {findings:?}");
    }
}

#[test]
fn ten_years_of_validity_with_credential_status_is_accepted() {
    let project = project_with(|definition| {
        definition["validitySeconds"] = json!(315_360_000);
    });
    assert!(project::validate_project(&project).is_empty());
    let compiled = compile_project(&project).unwrap();
    assert_eq!(
        compiled.model["requirements"][0]["validitySeconds"],
        json!(315_360_000)
    );
}

#[test]
fn validity_past_ten_years_is_refused_by_the_reader() {
    let mut value = project_value();
    value["assertionDefinitions"][DEFINITION]["validitySeconds"] = json!(315_360_001);
    assert!(serde_json::from_value::<EvidenceProject>(value).is_err());
}

fn source_changes() -> Value {
    json!({
        "publisher": "https://registry.example.org",
        "mappingVersion": 2,
        "recordType": "licence",
        "fields": {"number": "licence_number"},
        "statusField": "licence_status",
        "statusValues": {"active": "valid", "suspended": "suspended", "withdrawn": "revoked"}
    })
}

fn project_with_source_changes(edit: impl FnOnce(&mut Value)) -> EvidenceProject {
    project_with(|definition| {
        let mut mapping = source_changes();
        edit(&mut mapping);
        definition["credentialStatus"] = json!({"sourceChanges": mapping});
    })
}

#[test]
fn a_source_change_mapping_compiles_into_the_bundle_requirement() {
    let project = project_with_source_changes(|_| {});
    assert!(project::validate_project(&project).is_empty());
    let compiled = compile_project(&project).unwrap();
    assert_eq!(
        compiled.model["requirements"][0]["credentialStatus"],
        json!({"sourceChanges": source_changes()})
    );
}

#[test]
fn source_change_fields_must_be_exactly_the_lookup_fields() {
    for fields in [
        json!({}),
        json!({"number": "licence_number", "holder": "holder_name"}),
        json!({"licence": "licence_number"}),
    ] {
        let project = project_with_source_changes(|mapping| mapping["fields"] = fields.clone());
        let findings = project::validate_project(&project);
        assert_eq!(
            codes(&findings),
            ["credential-status-source-fields"],
            "{fields}: {findings:?}"
        );
        assert_eq!(
            findings[0].field.to_json_pointer(),
            format!("/assertionDefinitions/{DEFINITION}/credentialStatus/sourceChanges/fields")
        );
    }
}

#[test]
fn empty_status_values_are_refused() {
    let project = project_with_source_changes(|mapping| mapping["statusValues"] = json!({}));
    assert_eq!(
        codes(&project::validate_project(&project)),
        ["credential-status-source-values"]
    );
}

/// A source value is an external identifier bounded at 256 bytes: one of
/// 200 two-byte characters fits the identifier but not the byte bound.
#[test]
fn a_status_value_over_256_bytes_is_refused() {
    let long = "\u{e9}".repeat(200);
    let project = project_with_source_changes(|mapping| {
        mapping["statusValues"] = json!({long.clone(): "revoked"});
    });
    assert_eq!(
        codes(&project::validate_project(&project)),
        ["credential-status-source-values"]
    );
}

/// A control character is refused as the source value is read, as for any
/// external identifier.
#[test]
fn a_status_value_with_a_control_character_is_refused_when_read() {
    let mut value = project_value();
    let mut mapping = source_changes();
    mapping["statusValues"] = json!({"with\u{7}bell": "revoked"});
    value["assertionDefinitions"][DEFINITION]["credentialStatus"] =
        json!({"sourceChanges": mapping});
    assert!(serde_json::from_value::<EvidenceProject>(value).is_err());
}

#[test]
fn a_status_outside_the_three_statuses_is_refused() {
    let mut value = project_value();
    let mut mapping = source_changes();
    mapping["statusValues"]["withdrawn"] = json!("expired");
    value["assertionDefinitions"][DEFINITION]["credentialStatus"] =
        json!({"sourceChanges": mapping});
    assert!(serde_json::from_value::<EvidenceProject>(value).is_err());
}

#[test]
fn a_publisher_that_is_not_an_absolute_uri_is_refused() {
    let project =
        project_with_source_changes(|mapping| mapping["publisher"] = json!("registry example"));
    assert_eq!(
        codes(&project::validate_project(&project)),
        ["credential-status-source-publisher"]
    );
}

#[test]
fn a_definition_with_two_lookups_cannot_map_source_changes() {
    let mut value = project_value();
    value["lookups"]["licence-code"] = json!({"maximumAggregateBytes": 32, "fields": {"number": {"type": "string", "minimumBytes": 4, "maximumBytes": 32}}});
    value["assertionDefinitions"][DEFINITION]["subjects"] =
        json!([{"role": "licensee", "selectors": ["licence-number", "licence-code"]}]);
    value["assertionDefinitions"][DEFINITION]["credentialStatus"] =
        json!({"sourceChanges": source_changes()});
    let project: EvidenceProject = serde_json::from_value(value).expect("project shape");
    assert!(
        codes(&project::validate_project(&project)).contains(&"credential-status-source-subject")
    );
}

/// The authoring schema states the status value bound in bytes, the unit the
/// authoring check and the runtime count in.
#[test]
#[allow(
    clippy::disallowed_macros,
    reason = "the test reads the committed authoring schema at build time, not adopter input"
)]
fn the_authoring_schema_states_the_status_value_bound_in_bytes() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../registry-evidencectl/schemas/authoring/project.schema.json"
    ))
    .expect("the authoring schema is JSON");
    let description = schema["$defs"]["SourceChanges"]["properties"]["statusValues"]["description"]
        .as_str()
        .expect("statusValues is described");
    assert!(description.contains("256 bytes"), "{description}");
}

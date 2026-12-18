//! The `credentialStatus` member of an assertion definition: carried into the
//! bundle requirement, refused without an SD-JWT VC representation, and
//! required above the long-validity threshold.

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
            "representations": ["signed-jws", "sd-jwt-vc"],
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
        .contains("add sd-jwt-vc or sd-jwt-vc-batch"));
    assert_eq!(
        findings[0].field.to_json_pointer(),
        format!("/assertionDefinitions/{DEFINITION}/credentialStatus")
    );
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
fn long_validity_needs_credential_status_above_the_threshold_only() {
    let threshold = 3600;
    assert!(!project::validity_requires_credential_status(
        threshold, threshold
    ));
    assert!(project::validity_requires_credential_status(
        threshold + 1,
        threshold
    ));
}

#[test]
fn the_long_validity_threshold_does_not_exceed_the_validity_cap() {
    // Today both are one year, so the rule cannot fire through a project; a
    // raised cap is a change to MAX_VALIDITY_SECONDS alone.
    const _: () =
        assert!(project::LONG_VALIDITY_THRESHOLD_SECONDS <= project::MAX_VALIDITY_SECONDS);
    let project = project_with(|definition| {
        definition
            .as_object_mut()
            .unwrap()
            .remove("credentialStatus");
        definition["validitySeconds"] = json!(project::MAX_VALIDITY_SECONDS);
    });
    assert!(project::validate_project(&project).is_empty());
}

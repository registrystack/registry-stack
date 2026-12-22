// SPDX-License-Identifier: Apache-2.0
//! A start that follows a BReg event reads what BReg really sends. The event
//! contract exported by the register is the reference when it is installed.
use super::{
    disposition::{action_contract, base_service, install_service},
    run, words,
};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::fs;

const START: &str = "/starts/submitted";

// The data schema that `bregctl generate schemas` writes for a created hook
// projecting one field.
fn event_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["recordType", "recordId", "revision", "trigger", "packageRevision", "values"],
        "properties": {
            "recordType": {"const": "copy-request"},
            "recordId": {"type": "string", "format": "uuid"},
            "revision": {"type": "integer", "format": "int64", "minimum": 1},
            "trigger": {"const": "created"},
            "packageRevision": {"type": "string"},
            "values": {
                "type": "object",
                "additionalProperties": false,
                "required": ["district"],
                "properties": {"district": {"type": "string", "minLength": 1, "maxLength": 64}}
            }
        }
    })
}

fn data_schema(schema: &Value) -> String {
    let bytes = registry_platform_canonical_json::canonicalize_json(schema).unwrap();
    format!(
        "urn:breg:event-schema:copies:copy-request:submitted:{}",
        sha256_uri(&bytes)
    )
}

fn proposal_schema() -> Value {
    serde_json::from_str(include_str!(
        "../../../../products/breg/generated/event-schemas/proposal-lifecycle.schema.json"
    ))
    .unwrap()
}

// The start of the shared service reads the record as BReg sends it.
fn service() -> Value {
    let mut service = base_service();
    service["starts"]["submitted"]["dataSchema"] = json!(data_schema(&event_schema()));
    service
}

fn from_subject(service: &mut Value, reference: &str) {
    let start = &mut service["starts"]["submitted"];
    start["event"] = json!({"type":"object","required":["subject"],"properties":{"subject":{
        "type":"object","required":[reference],"properties":{
            reference:{"title":"Copy request reference","type":"string","format":"uuid"}}}}});
    start["input"]["fields"]["requestId"]["path"] = json!(format!("/subject/{reference}"));
}

fn with_contract(service: &mut Value) {
    service["contracts"]["submitted-event"] =
        json!({"type":"breg","member":"submitted.schema.json"});
}

fn discover(service: &Value, schema: Option<&Value>, success: bool) -> Value {
    let temp = install_service(service, &action_contract());
    if let Some(schema) = schema {
        let bytes = serde_json::to_string_pretty(schema).unwrap();
        let pack = temp.path().join("packs/copies/pack.yaml");
        fs::write(
            temp.path().join("packs/copies/submitted.schema.json"),
            &bytes,
        )
        .unwrap();
        let mut manifest: Value = serde_json::from_slice(&fs::read(&pack).unwrap()).unwrap();
        manifest["members"]["submitted.schema.json"] = json!(sha256_uri(bytes.as_bytes()));
        let manifest = manifest.to_string();
        let dependencies = temp.path().join("dependencies.yaml");
        let mut pins: Value = serde_json::from_slice(&fs::read(&dependencies).unwrap()).unwrap();
        pins["releases"]["copies"]["digest"] = json!(sha256_uri(manifest.as_bytes()));
        fs::write(pack, manifest).unwrap();
        fs::write(dependencies, pins.to_string()).unwrap();
    }
    run(temp.path(), "author", &[], success)
}

// The refusal names the service file, the place inside it and the repair.
fn refused(service: &Value, schema: Option<&Value>, field: &str, parts: &[&str]) {
    let report = discover(service, schema, false);
    let error = &report["diagnostics"][0];
    let file = error["source"]["file"].as_str().unwrap_or_default();
    assert!(file.ends_with("packs/copies/service.yaml"), "{report}");
    assert_eq!(error["path"], field, "{report}");
    let text = words(error);
    for part in parts {
        assert!(text.contains(part), "{part}: {report}");
    }
}

#[test]
fn a_start_reads_the_record_from_the_place_where_the_register_puts_it() {
    let mut service = service();
    discover(&service, None, true);
    with_contract(&mut service);
    discover(&service, Some(&event_schema()), true);
}

#[test]
fn a_hashed_subject_is_never_taken_for_the_record() {
    let path = format!("{START}/input/fields/requestId/path");
    let mut record = service();
    from_subject(&mut record, "recordReference");
    refused(&record, None, &path, &["keyed hash", "/data/recordId"]);
    with_contract(&mut record);
    refused(&record, Some(&event_schema()), &path, &["/data/recordId"]);

    let mut proposal = service();
    proposal["starts"]["submitted"]["dataSchema"] = proposal_schema()["$id"].clone();
    from_subject(&mut proposal, "proposalReference");
    refused(&proposal, None, &path, &["/data/proposalId"]);
}

#[test]
fn a_start_matches_the_event_contract_of_its_register() {
    let schema = event_schema();
    let mut valid = service();
    with_contract(&mut valid);
    let data = "/starts/submitted/event/properties/data";
    let refusal = |change: &dyn Fn(&mut Value), field: &str, parts: &[&str]| {
        let mut service = valid.clone();
        change(service.pointer_mut(data).unwrap());
        refused(&service, Some(&schema), &format!("{data}{field}"), parts);
    };
    // A field that the hook does not project.
    refusal(
        &|data| {
            data["required"] = json!(["recordId", "values"]);
            data["properties"]["values"] = json!({"type":"object","required":["region"],
                "properties":{"region":{"type":"string"}}});
        },
        "/properties/values/required",
        &["region", "district"],
    );
    // A closed object would refuse every event of this register.
    refusal(
        &|data| data["additionalProperties"] = json!(false),
        "/additionalProperties",
        &["packageRevision"],
    );
    // The register promises less than the start expects.
    refusal(
        &|data| {
            data["properties"]["values"] = json!({"type":"object","required":["district"],
                "properties":{"district":{"type":"string","maxLength":8}}});
        },
        "/properties/values/properties/district",
        &["maxLength"],
    );
    // Asking for less than the register promises is fine.
    let mut open = valid.clone();
    open.pointer_mut(data).unwrap()["properties"]["values"] =
        json!({"type":"object","properties":{"district":{"title":"District","type":"string"}}});
    discover(&open, Some(&schema), true);
}

#[test]
fn a_proposal_start_matches_the_lifecycle_contract() {
    let schema = proposal_schema();
    let mut service = service();
    with_contract(&mut service);
    let start = &mut service["starts"]["submitted"];
    start["dataSchema"] = schema["$id"].clone();
    start["event"]["properties"]["data"] = json!({"type":"object","required":["proposalId"],
        "properties":{"proposalId":{"title":"Copy request reference","type":"string","format":"uuid"}}});
    start["input"]["fields"]["requestId"]["path"] = json!("/data/proposalId");
    discover(&service, Some(&schema), true);
    let data = "/starts/submitted/event/properties/data";
    service.pointer_mut(data).unwrap()["required"] = json!(["proposalId", "messageFrom"]);
    refused(
        &service,
        Some(&schema),
        &format!("{data}/required"),
        &["messageFrom"],
    );
}

#[test]
fn an_event_contract_belongs_to_a_start_of_the_service() {
    let mut service = service();
    with_contract(&mut service);
    let mut changed = event_schema();
    changed["properties"]["trigger"] = json!({"const":"patched"});
    let digest = data_schema(&changed);
    let digest = digest.rsplit("sha256:").next().unwrap();
    refused(
        &service,
        Some(&changed),
        "/contracts/submitted-event/member",
        &[digest, "dataSchema"],
    );
    // An unrelated document is neither an Action nor an event contract.
    refused(
        &service,
        Some(&json!({"kind":"Other"})),
        "/contracts/submitted-event/member",
        &["bregctl generate"],
    );
}

// SPDX-License-Identifier: Apache-2.0
//! The facilities register of `fixtures/breg-contracts`, as it describes itself.
use serde_json::{json, Value};

pub const ACTION: &str = "/v1/actions/register-facility";
pub const PROPOSAL: &str = "/v1/actions/correct-address";

/// What the register says about its Actions, as pinned in the project.
pub fn registry() -> Value {
    let contract: Value = serde_json::from_str(include_str!(
        "../fixtures/breg-contracts/facilities.contract.json"
    ))
    .unwrap();
    let revision = |id: &str| {
        let actions = contract["actions"].as_array().unwrap();
        actions.iter().find(|action| action["id"] == id).unwrap()["revision"].clone()
    };
    let text = |id: &str, name: &str, length: u32| {
        json!({"id": id, "apiName": name, "required": true, "nullable": false,
            "classification": "internal",
            "schema": {"type": "string", "minLength": 1, "maxLength": length},
            "fieldType": {"type": "string", "minimumLength": 1, "maximumLength": length}})
    };
    let reference = |id: &str, name: &str, target: &str| {
        json!({"id": id, "apiName": name, "required": true, "nullable": false,
            "classification": "internal", "schema": {"type": "string", "format": "uuid"},
            "fieldType": {"type": "reference", "target": target, "onDelete": "restrict"}})
    };
    json!({"id": "facility-registry", "version": "1", "revision": format!("sha256:{}", "c".repeat(64)),
    "metadataVersion": "2", "recordTypes": [], "operations": [], "actions": [{
        "id": "register-facility", "route": ACTION, "conditionRoute": null,
        "apiName": "registerFacility", "revision": revision("register-facility"), "display": {},
        "execution": {"mode": "immediate"}, "inputMode": "fixed", "maximumInputStringBytes": null,
        "inputs": [
            text("facility-code", "facilityCode", 64), text("name", "name", 200),
            text("address-line", "addressLine", 240), text("city", "city", 120),
            text("postal-code", "postalCode", 24), text("jurisdiction", "jurisdiction", 40),
            reference("operator", "operatorId", "operator")
        ],
        "referenceInputs": [{"input": "operator", "apiName": "operatorId",
            "targetRecordType": "operator"}],
        "requiredConditionKeys": [],
        "resultEffects": [
                {"effect": "facility", "recordType": "facility", "operation": "create"},
                {"effect": "assignment", "recordType": "facility-assignment", "operation": "create"}],
        "access": {"selectedProfile": "writer"},
        "routes": {"invoke": {"method": "POST", "path": ACTION,
            "operationId": "actions.register-facility.invoke", "requiresIdempotencyKey": true,
            "inputSchema": "action-register-facility-invoke-input",
            "responseSchema": "action-register-facility-invoke-response"}},
        "bounds": {"maximumTargets": 16, "maximumFieldMutations": 128,
            "maximumSnapshotBytes": 2_097_152}
    }, {
        "id": "correct-address", "route": PROPOSAL, "conditionRoute": null,
        "apiName": "correctAddress", "revision": revision("correct-address"), "display": {},
        "execution": {"mode": "proposal"}, "inputMode": "fixed", "maximumInputStringBytes": null,
        "inputs": [
            reference("facility", "facilityId", "facility"),
            text("address-line", "addressLine", 240), text("city", "city", 120),
            text("postal-code", "postalCode", 24)
        ],
        "referenceInputs": [{"input": "facility", "apiName": "facilityId",
            "targetRecordType": "facility"}],
        "requiredConditionKeys": [],
        "resultEffects": [{"effect": "facility", "recordType": "facility", "operation": "patch"}],
        "access": {"selectedProfile": "writer"},
        "routes": {"start": {"method": "POST", "path": PROPOSAL,
            "operationId": "actions.correct-address.start", "requiresIdempotencyKey": true,
            "inputSchema": "action-correct-address-invoke-input",
            "responseSchema": "action-correct-address-invoke-response"}},
        "bounds": {"maximumTargets": 16, "maximumFieldMutations": 128,
            "maximumSnapshotBytes": 2_097_152}
    }],
    "proposals": {"method": "GET", "path": "/v1/proposals", "accessProfiles": ["writer"],
        "get": {"method": "GET", "path": "/v1/proposals/{proposal_id}",
            "accessProfiles": ["writer"]},
        "actions": [{"actionId": "correct-address", "accessProfile": "writer",
            "readableInputs": ["address-line"], "operations": ["get", "submit", "cancel"]}]}})
}

/// A draft of the address correction, as the register shows it.
#[allow(dead_code)]
pub fn draft(id: &str) -> Value {
    let link = |method: &str, name: &str, operation: &str| {
        let mut link = json!({"method": method, "path": format!("/v1/proposals/{id}{name}"),
            "accessProfile": "writer", "operation": operation});
        if method == "POST" {
            link["ifMatch"] = json!("\"proposal-revision-1\"");
        }
        link
    };
    let register = registry();
    json!({"id": id, "actionId": "correct-address",
        "actionRevision": register["actions"][1]["revision"],
        "input": {"addressLine": "1 Example Street"}, "submissionVersion": 1, "revision": 1,
        "state": "draft", "turn": "party", "links": {
            "self": link("GET", "", "get"), "submit": link("POST", "/submit", "submit"),
            "cancel": link("POST", "/cancel", "cancel")}})
}

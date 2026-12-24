// SPDX-License-Identifier: Apache-2.0
//! A reviewed BReg disposition runs only after the declared approval decision
//! on the exact unchanged record read, using a pinned generated Action contract.
//! Its receipt proves the disposition only.
use super::{
    officer_decision::{promote, read_yaml, try_example},
    plan, run, save, workflow_file,
};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{fs, path::Path};

pub(super) const RECORD: &str = "00000000-0000-4000-8000-000000000021";
pub(super) const OTHER: &str = "00000000-0000-4000-8000-000000000022";
pub(super) const DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000001";
pub(super) const POLICY_DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
pub(super) const ACTION_REVISION: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";

pub(super) fn action_contract() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/action-contracts/v1",
        "kind": "BRegActionContracts",
        "actions": [
            {
                "id": "record-copy-approval",
                "mode": "immediate",
                "revision": ACTION_REVISION,
                "display": {},
                "input": {
                    "$id": "urn:breg:action:record-copy-approval:invoke-input",
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["input", "preconditions"],
                    "properties": {
                        "input": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["requestId", "proposedCopy", "recipient", "disposition"],
                            "properties": {
                                "requestId": {"type": "string", "format": "uuid"},
                                "proposedCopy": {"type": "string", "minLength": 1, "maxLength": 256},
                                "recipient": {"type": "string", "minLength": 1, "maxLength": 256},
                                "disposition": {"type": "string", "const": "approved"}
                            }
                        },
                        "preconditions": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["requestId"],
                            "properties": {
                                "requestId": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": ["ifMatch"],
                                    "properties": {
                                        "ifMatch": {
                                            "type": "string",
                                            "minLength": 3,
                                            "maxLength": 256,
                                            "pattern": "^\"[\\x21\\x23-\\x7E]+\"$"
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "x-registry-action": "record-copy-approval",
                    "x-registry-requiredConditionKeys": ["requestId"]
                },
                "output": {
                    "$id": "urn:breg:action:record-copy-approval:invoke-response",
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["action", "applicationId", "results"],
                    "properties": {
                        "action": {"const": "record-copy-approval"},
                        "applicationId": {"type": "string", "format": "uuid"},
                        "results": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["copyRequest"],
                            "properties": {
                                "copyRequest": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": ["recordType", "recordId", "revision"],
                                    "properties": {
                                        "recordType": {"const": "copy-request"},
                                        "recordId": {"type": "string", "format": "uuid"},
                                        "revision": {"type": "integer", "format": "int64", "minimum": 1}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        ]
    })
}

pub(super) fn base_service() -> Value {
    let reference = json!({"title": "Copy request reference", "type": "string", "format": "uuid"});
    let digest_schema =
        json!({"title": "Content digest", "type": "string", "pattern": "^sha256:[0-9a-f]{64}$"});
    let line =
        |title: &str| json!({"title": title, "type": "string", "minLength": 1, "maxLength": 256});
    json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/service/v1",
        "kind": "CoordinatorService",
        "contracts": {
            "copies": {
                "type": "breg",
                "member": "actions.contract.json"
            }
        },
        "types": {
            "copy-request-reference": {
                "title": "Copy request reference",
                "type": "object",
                "additionalProperties": false,
                "required": ["requestId"],
                "properties": {"requestId": reference}
            },
            "copy-request": {
                "title": "Proposed copy request",
                "type": "object",
                "additionalProperties": false,
                "required": [
                    "requestId",
                    "version",
                    "contentDigest",
                    "proposedCopy",
                    "recipient",
                    "internalNote"
                ],
                "properties": {
                    "requestId": reference,
                    "version": {"title": "Revision", "type": "string", "pattern": "^[1-9][0-9]*$"},
                    "contentDigest": digest_schema,
                    "proposedCopy": line("Proposed copy"),
                    "recipient": line("Recipient"),
                    "internalNote": line("Internal note")
                }
            }
        },
        "starts": {
            "submitted": {
                "label": "Copy request submitted",
                "source": "copies",
                "eventType": "org.example.copies.submitted.v1",
                "dataSchema": "https://example.invalid/schemas/copies-submitted.v1.json",
                "event": {
                    "type": "object",
                    "required": ["data"],
                    "properties": {
                        "data": {
                            "type": "object",
                            "required": ["recordId"],
                            "properties": {"recordId": reference}
                        }
                    }
                },
                "input": {
                    "type": "fields",
                    "fields": {
                        "requestId": {"type": "input", "path": "/data/recordId"}
                    }
                },
                "produces": "copy-request-reference"
            }
        },
        "operations": {
            "read-copy-request": {
                "uses": "breg.read-record/v1",
                "connection": "copies"
            },
            "decide-copy-request": {
                "uses": "casework.submit-review-request/v1",
                "connection": "review"
            },
            "record-copy-approval": {
                "uses": "breg.invoke-action/v1",
                "connection": "copies",
                "action": {
                    "contract": "copies",
                    "id": "record-copy-approval"
                }
            }
        },
        "offers": {
            "read-request": {
                "label": "Read the proposed copy request",
                "kind": "action",
                "operation": "read-copy-request",
                "inputs": {"reference": "copy-request-reference"},
                "record": {
                    "collection": "copy-requests",
                    "recordType": "copy-request",
                    "idFrom": {"slot": "reference", "field": "requestId"},
                    "facts": {
                        "requestId": "/data/recordId",
                        "version": "/data/revisionId",
                        "contentDigest": "/data/domainData/fingerprint",
                        "proposedCopy": "/data/domainData/proposedCopy",
                        "recipient": "/data/domainData/recipient",
                        "internalNote": "/data/domainData/internalNote"
                    },
                    "produces": "copy-request"
                }
            },
            "decision": {
                "label": "Decide on the proposed copy request",
                "kind": "ask-for-decision",
                "operation": "decide-copy-request",
                "inputs": {"request": "copy-request"},
                "review": {
                    "text": "Decide whether to approve this proposed copy for the named recipient.",
                    "show": {
                        "proposedCopy": {"slot": "request", "field": "proposedCopy"},
                        "recipient": {"slot": "request", "field": "recipient"}
                    },
                    "reference": {"slot": "request", "field": "requestId"},
                    "subject": {
                        "source": "copies",
                        "type": "copy-request",
                        "idFrom": {"slot": "request", "field": "requestId"},
                        "versionFrom": {"slot": "request", "field": "version"},
                        "digestFrom": {"slot": "request", "field": "contentDigest"}
                    },
                    "decisions": {
                        "approved": {"label": "Copy approved"},
                        "rejected": {"label": "Copy refused"},
                        "changes-requested": {"label": "Corrections requested"}
                    },
                    "offices": {
                        "central": {
                            "policy": {
                                "id": "central-copy-decision",
                                "version": "1",
                                "digest": POLICY_DIGEST
                            }
                        }
                    }
                }
            },
            "record-approval": {
                "label": "Record approved disposition",
                "kind": "action",
                "operation": "record-copy-approval",
                "inputs": {"request": "copy-request"},
                "disposition": {
                    "record": "request",
                    "idField": "requestId",
                    "decision": "decision",
                    "onDecision": "approved",
                    "fields": {
                        "proposedCopy": {"fact": "proposedCopy"},
                        "recipient": {"fact": "recipient"},
                        "disposition": {"literal": "approved"}
                    }
                }
            }
        }
    })
}

pub(super) fn install_service(service: &Value, contract: &Value) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("packs/copies");
    fs::create_dir_all(&pack_dir).unwrap();
    let service_bytes = serde_json::to_string_pretty(service).unwrap();
    let contract_bytes = serde_json::to_string_pretty(contract).unwrap();
    let pack = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/pack/v1",
        "kind": "CoordinatorPack",
        "releaseKind": "service",
        "publisher": "records",
        "id": "copies",
        "version": "1.0.0",
        "entry": "service.yaml",
        "members": {
            "service.yaml": sha256_uri(service_bytes.as_bytes()),
            "actions.contract.json": sha256_uri(contract_bytes.as_bytes())
        }
    });
    let pack_bytes = serde_json::to_string_pretty(&pack).unwrap();
    let deps = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/dependencies/v1",
        "kind": "CoordinatorDependencies",
        "releases": {
            "copies": {
                "publisher": "records",
                "id": "copies",
                "version": "1.0.0",
                "digest": sha256_uri(pack_bytes.as_bytes())
            }
        },
        "workLists": {
            "central": {"label": "Central records office"},
            "intake": {"label": "Records intake desk"}
        }
    });
    fs::write(pack_dir.join("service.yaml"), service_bytes).unwrap();
    fs::write(pack_dir.join("actions.contract.json"), contract_bytes).unwrap();
    fs::write(pack_dir.join("pack.yaml"), pack_bytes).unwrap();
    fs::write(
        dir.path().join("dependencies.yaml"),
        serde_json::to_string_pretty(&deps).unwrap(),
    )
    .unwrap();
    dir
}

pub(super) fn installation() -> tempfile::TempDir {
    install_service(&base_service(), &action_contract())
}

pub(super) fn write_files(root: &Path, files: &Value) {
    for (name, body) in files.as_object().unwrap() {
        let target = root.join(name);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(target, body.as_str().unwrap()).unwrap();
    }
}

pub(super) fn standalone(files: &Value) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), files);
    dir
}

fn ending(id: &str, from: &str, exit: &str, label: &str) -> Value {
    json!({
        "id": id,
        "from": from,
        "exit": exit,
        "label": label,
        "meaning": super::meaning(exit),
        "followUp": {"office": "intake", "work": "Follow up the copy request."}
    })
}

pub(super) fn journey() -> Value {
    json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 1_209_600
            },
            {"id": "work-3", "offer": "copies.record-approval", "from": "work-2", "exit": "approved"}
        ],
        "endings": [
            ending("end-1", "work-3", "next", "Approval recorded"),
            ending("end-2", "work-2", "rejected", "Copy refused"),
            ending("end-3", "work-2", "changes-requested", "Corrections requested"),
            ending("end-4", "work-2", "cancelled", "Request cancelled"),
            ending("end-5", "work-2", "superseded", "Newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time")
        ]
    })
}

pub(super) fn example(id: &str, decision: &str, end: &str) -> Value {
    let mut reads = vec![
        json!({
            "id": "work-1",
            "query": {"recordId": RECORD},
            "result": "next",
            "output": {
                "requestId": RECORD,
                "version": "3",
                "contentDigest": DIGEST,
                "proposedCopy": "Certified extract v3",
                "recipient": "recipient-42",
                "internalNote": "do-not-disclose"
            }
        }),
        json!({
            "id": "work-2",
            "query": {
                "proposedCopy": "Certified extract v3",
                "recipient": "recipient-42"
            },
            "result": decision
        }),
    ];
    if decision == "approved" {
        reads.push(json!({
            "id": "work-3",
            "query": {
                "requestId": RECORD,
                "proposedCopy": "Certified extract v3",
                "recipient": "recipient-42",
                "disposition": "approved"
            },
            "result": "next"
        }));
    }
    json!({
        "id": id,
        "start": {"requestId": RECORD},
        "events": {"copies.submitted": {"/data/recordId": RECORD}},
        "reads": reads,
        "ending": end,
        "office": "intake"
    })
}

pub(super) fn examples() -> Vec<Value> {
    vec![
        example("approved", "approved", "end-1"),
        example("rejected", "rejected", "end-2"),
        example("changes", "changes-requested", "end-3"),
        example("cancelled", "cancelled", "end-4"),
        example("superseded", "superseded", "end-5"),
        example("undecided", "pending-at-limit", "end-6"),
    ]
}

#[test]
fn a_reviewed_disposition_records_only_on_the_unchanged_approved_request() {
    let temp = installation();
    let root = temp.path();

    let offered = run(root, "author", &["--draft"], true);
    let activity = offered["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "copies.record-approval")
        .unwrap();
    assert_eq!(activity["kind"], "action");
    assert_eq!(activity["exits"], json!(["next"]));
    assert_eq!(activity["wait"], Value::Null);
    assert!(activity.get("request").is_none() && activity.get("review").is_none());
    assert_eq!(activity["disposition"]["action"], "record-copy-approval");
    assert_eq!(activity["disposition"]["actionRevision"], ACTION_REVISION);
    assert_eq!(activity["disposition"]["recordType"], "copy-request");
    assert_eq!(activity["disposition"]["decision"], "copies.decision");
    assert_eq!(activity["disposition"]["onDecision"], "approved");
    assert_eq!(activity["disposition"]["receiptProves"], "disposition-only");

    let discovered = run(root, "author", &[], true);
    let discovered_activity = discovered["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "copies.record-approval")
        .unwrap();
    assert_eq!(discovered_activity["disposition"], activity["disposition"]);

    let report = plan(root, &journey(), true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    let draft_bindings = &workflow_file(&report)["workflow"]["bindings"];
    assert_eq!(draft_bindings["work-3"]["ifUnchanged"], "work-1");
    let action_input = &draft_bindings["work-3"]["input"]["fields"]["input"]["fields"];
    let fact = |path: &str| json!({"type": "step", "step": "work-1", "path": path});
    assert_eq!(action_input["requestId"], fact("/data/recordId"));
    assert_eq!(
        action_input["proposedCopy"],
        fact("/data/domainData/proposedCopy")
    );
    assert_eq!(
        action_input["recipient"],
        fact("/data/domainData/recipient")
    );
    assert_eq!(
        action_input["disposition"],
        json!({"type": "literal", "value": "approved"})
    );
    assert!(!report["files"]["procedure.bpmn"]
        .as_str()
        .unwrap()
        .contains("result-work-3"));

    save(root, &report);
    let reopened_draft = run(root, "author", &["--draft"], true);
    assert_eq!(reopened_draft["files"], report["files"]);
    assert_eq!(reopened_draft["choices"], report["choices"]);

    for input in examples() {
        let tried = try_example(root, &input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
    }

    let promoted = promote(root, &examples(), true);
    let promoted_workflow = workflow_file(&promoted);
    let contracts = promoted_workflow["contracts"].as_object().unwrap();
    assert_eq!(contracts.len(), 1);
    let (contract_key, contract_decl) = contracts.iter().next().unwrap();
    assert_eq!(contract_decl["type"], "breg");
    let contract_source = contract_decl["source"].as_str().unwrap();
    assert!(contract_source.starts_with("generated/"));
    assert!(promoted["files"].get(contract_source).is_some());
    assert_eq!(
        promoted_workflow["operations"]["work-3"],
        json!({
            "uses": "breg.invoke-action/v1",
            "connection": "copies",
            "action": {"contract": contract_key, "id": "record-copy-approval"}
        })
    );
    assert_eq!(
        promoted_workflow["workflow"]["bindings"]["work-3"]["ifUnchanged"],
        "work-1"
    );
    assert_eq!(
        promoted_workflow["workflow"]["activities"]["work-2"]["outputs"]["approved"],
        json!({"onExit": "approved"})
    );
    assert_eq!(
        promoted_workflow["workflow"]["activities"]["work-3"],
        json!({
            "kind": "action",
            "label": "Record approved disposition",
            "elements": ["work-3"],
            "requires": [{"activity": "work-2", "output": "approved"}]
        })
    );

    // Standalone checked procedure runs natively without packs/ or dependencies.yaml.
    let alone_dir = standalone(&promoted["files"]);
    let explained = run(
        alone_dir.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    assert!(explained.to_string().contains("record-copy-approval"));
    let tests = run(alone_dir.path(), "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().unwrap().len(), 6, "{tests}");
    let package = alone_dir.path().join("package");
    run(
        alone_dir.path(),
        "package",
        &["--output", package.to_str().unwrap()],
        true,
    );

    // Native fixture parity: approved fixture carries the real BReg Action receipt
    // for revision 4 of the reviewed copy-request, with no hidden fact disclosed.
    let approved_fixture = read_yaml(&alone_dir.path().join("fixtures/approved.yaml"));
    let receipt = &approved_fixture["replies"]["work-3"][0]["value"];
    assert_eq!(receipt["action"], "record-copy-approval");
    assert_eq!(receipt["results"]["copyRequest"]["recordId"], RECORD);
    assert_eq!(
        receipt["results"]["copyRequest"]["recordType"],
        "copy-request"
    );
    assert_eq!(receipt["results"]["copyRequest"]["revision"], 4);

    // Checked procedure reopens cleanly alongside the installed service pack.
    let with_pack = installation();
    write_files(with_pack.path(), &promoted["files"]);
    run(
        with_pack.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    run(with_pack.path(), "test", &[], true);
    let revised = run(with_pack.path(), "author", &["--draft"], true);
    let mut expected = report["choices"].clone();
    expected["examples"] = json!(examples());
    assert_eq!(revised["choices"], expected);
    assert_eq!(
        revised["files"]["procedure.bpmn"],
        report["files"]["procedure.bpmn"]
    );
}

fn promoted_files() -> Value {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &journey(), true);
    save(root, &report);
    promote(root, &examples(), true)["files"].clone()
}

fn point<'a>(report: &'a Value, from: &str, exit: &str) -> &'a Value {
    report["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["from"] == from && p["exit"] == exit)
        .unwrap()
}

fn missing_for(point: &Value, offer: &str) -> Vec<String> {
    point["available"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == offer)
        .unwrap()["missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn refuses_wrong_or_missing_contract_import() {
    let mut service = base_service();
    service["contracts"]["copies"]["member"] = json!("missing.json");
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let mut service = base_service();
    service["contracts"]["copies"]["member"] = json!("../actions.contract.json");
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let mut contract = action_contract();
    contract["kind"] = json!("WrongKind");
    let temp = install_service(&base_service(), &contract);
    run(temp.path(), "author", &["--draft"], false);

    let mut service = base_service();
    service["operations"]["record-copy-approval"]["action"]["id"] = json!("unknown-action");
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let mut contract = action_contract();
    contract["actions"][0]["mode"] = json!("proposal");
    let temp = install_service(&base_service(), &contract);
    run(temp.path(), "author", &["--draft"], false);

    let mut contract = action_contract();
    contract["actions"][0]["input"]["properties"]["preconditions"]["required"] =
        json!(["requestId", "extra"]);
    contract["actions"][0]["input"]["properties"]["preconditions"]["properties"]["extra"] = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["ifMatch"],
        "properties": {
            "ifMatch": {
                "type": "string",
                "minLength": 3,
                "maxLength": 256,
                "pattern": "^\"[\\x21\\x23-\\x7E]+\"$"
            }
        }
    });
    contract["actions"][0]["input"]["x-registry-requiredConditionKeys"] =
        json!(["requestId", "extra"]);
    let temp = install_service(&base_service(), &contract);
    run(temp.path(), "author", &["--draft"], false);

    let mut service = base_service();
    service["offers"]["read-request"]["record"]
        .as_object_mut()
        .unwrap()
        .remove("recordType");
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let mut service = base_service();
    service["offers"]["read-request"]["record"]["recordType"] = json!("other-record");
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let files = promoted_files();
    let contract_path = files
        .as_object()
        .unwrap()
        .keys()
        .find(|k| k.starts_with("generated/") && k.ends_with(".contract.json"))
        .unwrap()
        .clone();
    let with_pack = installation();
    write_files(with_pack.path(), &files);
    let tampered = files[&contract_path].as_str().unwrap().replacen(
        "record-copy-approval",
        "tampered-action",
        1,
    );
    fs::write(with_pack.path().join(&contract_path), tampered).unwrap();
    run(with_pack.path(), "author", &["--draft"], false);
}

#[test]
fn refuses_scope_mismatch_and_hidden_facts() {
    let mut service = base_service();
    service["offers"]["record-approval"]["disposition"]["fields"]["proposedCopy"] =
        json!({"fact": "internalNote"});
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let mut service = base_service();
    service["operations"]["record-copy-approval"]["connection"] = json!("other-register");
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let mut service = base_service();
    service["offers"]["answer"] = json!({
        "label": "Ask about the proposed copy request",
        "kind": "ask-for-answer",
        "operation": "decide-copy-request",
        "inputs": {"request": "copy-request"},
        "question": {
            "text": "Should we note anything before proceeding?",
            "show": {
                "proposedCopy": {"slot": "request", "field": "proposedCopy"},
                "recipient": {"slot": "request", "field": "recipient"}
            },
            "reference": {"slot": "request", "field": "requestId"},
            "subject": {
                "source": "copies",
                "type": "copy-request",
                "idFrom": {"slot": "request", "field": "requestId"},
                "versionFrom": {"slot": "request", "field": "version"},
                "digestFrom": {"slot": "request", "field": "contentDigest"}
            },
            "answers": {
                "noted": {"label": "Noted"}
            },
            "offices": {
                "central": {
                    "policy": {
                        "id": "central-copy-question",
                        "version": "1",
                        "digest": POLICY_DIGEST
                    }
                }
            }
        }
    });
    service["offers"]["record-approval"]["disposition"]["decision"] = json!("answer");
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let mut service = base_service();
    service["offers"]["record-approval"]["disposition"]["fields"]["requestId"] =
        json!({"fact": "requestId"});
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);

    let mut service = base_service();
    service["offers"]["record-approval"]["disposition"]["fields"]["disposition"] =
        json!({"literal": "rejected"});
    let temp = install_service(&service, &action_contract());
    run(temp.path(), "author", &["--draft"], false);
}

#[test]
fn refuses_wrong_exit_and_unrelated_approval() {
    let temp = installation();
    let root = temp.path();

    let report = plan(root, &journey(), true);
    assert!(
        missing_for(point(&report, "work-1", "next"), "copies.record-approval")
            .contains(&"decision.approved".to_owned())
    );
    assert!(missing_for(
        point(&report, "work-2", "rejected"),
        "copies.record-approval"
    )
    .contains(&"decision.approved".to_owned()));
    assert!(!missing_for(
        point(&report, "work-2", "approved"),
        "copies.record-approval"
    )
    .contains(&"decision.approved".to_owned()));

    let direct = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.record-approval", "from": "work-1", "exit": "next"}
        ],
        "endings": [ending("end-1", "work-2", "next", "Approval recorded")]
    });
    plan(root, &direct, false);

    for bad_exit in [
        "rejected",
        "changes-requested",
        "cancelled",
        "superseded",
        "pending-at-limit",
    ] {
        let mut choices = journey();
        choices["placements"][2]["exit"] = json!(bad_exit);
        for end in choices["endings"].as_array_mut().unwrap() {
            if end["from"] == "work-2" && end["exit"] == bad_exit {
                end["exit"] = json!("approved");
            }
        }
        plan(root, &choices, false);
    }

    let mut joined = journey();
    joined["joins"] = json!([{"from": "work-2", "exit": "rejected", "to": "work-3"}]);
    joined["endings"]
        .as_array_mut()
        .unwrap()
        .retain(|end| !(end["from"] == "work-2" && end["exit"] == "rejected"));
    plan(root, &joined, false);

    let mut service = base_service();
    let mut other_decision = service["offers"]["decision"].clone();
    other_decision["label"] = json!("Other review decision");
    other_decision["review"]["offices"]["central"]["policy"]["id"] = json!("other-copy-decision");
    other_decision["review"]["offices"]["central"]["policy"]["digest"] =
        json!("sha256:3333333333333333333333333333333333333333333333333333333333333333");
    service["offers"]["other-decision"] = other_decision;
    let other_temp = install_service(&service, &action_contract());
    let mut choices = journey();
    choices["placements"][1]["offer"] = json!("copies.other-decision");
    plan(other_temp.path(), &choices, false);
}

#[test]
fn refuses_rebind_to_different_record_or_revision() {
    let temp = installation();
    let reread = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 1_209_600
            },
            {"id": "work-3", "offer": "copies.read-request", "from": "work-2", "exit": "approved"},
            {
                "id": "work-4",
                "offer": "copies.record-approval",
                "from": "work-3",
                "exit": "next",
                "sources": [{"role": "copy-request", "from": "work-3"}]
            }
        ],
        "endings": [
            ending("end-1", "work-4", "next", "Approval recorded"),
            ending("end-2", "work-2", "rejected", "Copy refused"),
            ending("end-3", "work-2", "changes-requested", "Corrections requested"),
            ending("end-4", "work-2", "cancelled", "Request cancelled"),
            ending("end-5", "work-2", "superseded", "Newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time")
        ]
    });
    plan(temp.path(), &reread, false);

    // Approving work-1, rereading the same target into work-3, then rejecting the
    // second review must invalidate the first approval even when explicitly
    // selecting work-1.
    let reread_reviewed = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800
            },
            {"id": "work-3", "offer": "copies.read-request", "from": "work-2", "exit": "approved"},
            {
                "id": "work-4",
                "offer": "copies.decision",
                "from": "work-3",
                "exit": "next",
                "office": "central",
                "waitSeconds": 1_209_600,
                "sources": [{"role": "copy-request", "from": "work-3"}]
            },
            {
                "id": "work-5",
                "offer": "copies.record-approval",
                "from": "work-4",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-3"}]
            }
        ],
        "endings": [
            ending("end-1", "work-5", "next", "Approval recorded"),
            ending("end-2", "work-2", "rejected", "Copy refused"),
            ending("end-3", "work-2", "changes-requested", "Corrections requested"),
            ending("end-4", "work-2", "cancelled", "Request cancelled"),
            ending("end-5", "work-2", "superseded", "Newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time"),
            ending("end-7", "work-4", "changes-requested", "Second review corrections requested"),
            ending("end-8", "work-4", "cancelled", "Second review cancelled"),
            ending("end-9", "work-4", "superseded", "Second review superseded"),
            ending("end-10", "work-4", "pending-at-limit", "Second review undecided")
        ]
    });
    let report = plan(temp.path(), &reread_reviewed, true);
    let rejected_point = point(&report, "work-4", "rejected");
    assert!(
        missing_for(rejected_point, "copies.record-approval")
            .contains(&"decision.approved".to_owned()),
        "{rejected_point}"
    );
    assert!(
        !rejected_point["destinations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "work-5"),
        "{rejected_point}"
    );

    let mut record_first_after_rejection = reread_reviewed.clone();
    record_first_after_rejection["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "work-6",
            "offer": "copies.record-approval",
            "from": "work-4",
            "exit": "rejected",
            "sources": [{"role": "copy-request", "from": "work-1"}]
        }));
    record_first_after_rejection["endings"]
        .as_array_mut()
        .unwrap()
        .push(ending(
            "end-11",
            "work-6",
            "next",
            "Stale approval recorded",
        ));
    plan(temp.path(), &record_first_after_rejection, false);

    // Even when the second review approves work-3, work-1 is superseded by that later review.
    let mut record_first_after_second_approval = reread_reviewed;
    record_first_after_second_approval["placements"][4]["sources"] =
        json!([{"role": "copy-request", "from": "work-1"}]);
    record_first_after_second_approval["endings"]
        .as_array_mut()
        .unwrap()
        .push(ending(
            "end-11",
            "work-4",
            "rejected",
            "Second review refused",
        ));
    plan(temp.path(), &record_first_after_second_approval, false);

    let files = promoted_files();

    // (a) Rebind requestId to a literal UUID while keeping ifUnchanged: work-1.
    let dir = standalone(&files);
    let mut workflow = read_yaml(&dir.path().join("workflow.yaml"));
    workflow["workflow"]["bindings"]["work-3"]["input"]["fields"]["input"]["fields"]["requestId"] =
        json!({"type": "literal", "value": RECORD});
    fs::write(
        dir.path().join("workflow.yaml"),
        serde_json::to_string_pretty(&workflow).unwrap(),
    )
    .unwrap();
    run(dir.path(), "check", &[], false);

    // (b) Reconnect work-3 in procedure.bpmn from rejected instead of approved.
    let dir = standalone(&files);
    let approved_edge = r#"targetRef="work-3" name="approved"><conditionExpression>approved</conditionExpression></sequenceFlow>"#;
    let rejected_edge = r#"targetRef="end-2" name="rejected"><conditionExpression>rejected</conditionExpression></sequenceFlow>"#;
    let bpmn = files["procedure.bpmn"].as_str().unwrap();
    assert!(bpmn.contains(approved_edge) && bpmn.contains(rejected_edge));
    let swapped = bpmn
        .replace(
            approved_edge,
            r#"targetRef="work-3" name="rejected"><conditionExpression>rejected</conditionExpression></sequenceFlow>"#,
        )
        .replace(
            rejected_edge,
            r#"targetRef="end-2" name="approved"><conditionExpression>approved</conditionExpression></sequenceFlow>"#,
        );
    assert_ne!(swapped, bpmn);
    fs::write(dir.path().join("procedure.bpmn"), swapped).unwrap();
    run(dir.path(), "check", &[], false);

    // (c) Modify workflow.yaml in a checked project alongside packs/.
    let with_pack = installation();
    write_files(with_pack.path(), &files);
    let mut workflow = read_yaml(&with_pack.path().join("workflow.yaml"));
    workflow["workflow"]["activities"]["work-3"]["label"] = json!("Tampered label");
    fs::write(
        with_pack.path().join("workflow.yaml"),
        serde_json::to_string_pretty(&workflow).unwrap(),
    )
    .unwrap();
    run(with_pack.path(), "author", &["--draft"], false);
}

#[test]
fn refuses_wrong_disposition_receipt() {
    let files = promoted_files();
    let mutations: [fn(&mut Value); 5] = [
        |receipt| receipt["results"]["copyRequest"]["recordId"] = json!(OTHER),
        |receipt| receipt["results"]["copyRequest"]["recordType"] = json!("other-type"),
        |receipt| receipt["action"] = json!("other-action"),
        |receipt| receipt["results"]["copyRequest"]["revision"] = json!(3),
        |receipt| receipt["results"]["extra"] = receipt["results"]["copyRequest"].clone(),
    ];

    for mutate in mutations {
        let dir = standalone(&files);
        let path = dir.path().join("fixtures/approved.yaml");
        let mut fixture = read_yaml(&path);
        mutate(&mut fixture["replies"]["work-3"][0]["value"]);
        fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
        run(dir.path(), "test", &[], false);
    }

    let with_pack = installation();
    write_files(with_pack.path(), &files);
    let path = with_pack.path().join("fixtures/approved.yaml");
    let mut fixture = read_yaml(&path);
    fixture["replies"]["work-3"][0]["value"]["results"]["copyRequest"]["revision"] = json!(3);
    fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
    run(with_pack.path(), "author", &["--draft"], false);
}

#[test]
fn superseded_decision_and_consumed_revision_require_current_unconsumed_approval() {
    let discover_missing = |root: &Path, args: &[&str], offer: &str| -> Vec<String> {
        run(root, "author", args, true)["activities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == offer)
            .unwrap()["missing"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    };

    let read_output = || {
        json!({
            "requestId": RECORD,
            "version": "3",
            "contentDigest": DIGEST,
            "proposedCopy": "Certified extract v3",
            "recipient": "recipient-42",
            "internalNote": "do-not-disclose"
        })
    };
    let decision_query = || {
        json!({
            "proposedCopy": "Certified extract v3",
            "recipient": "recipient-42"
        })
    };
    let disposition_query = || {
        json!({
            "requestId": RECORD,
            "proposedCopy": "Certified extract v3",
            "recipient": "recipient-42",
            "disposition": "approved"
        })
    };
    let two_decision_example =
        |id: &str, first: &str, second: Option<&str>, dispose: bool, end: &str| {
            let mut reads = vec![
                json!({
                    "id": "work-1",
                    "query": {"recordId": RECORD},
                    "result": "next",
                    "output": read_output()
                }),
                json!({
                    "id": "work-2",
                    "query": decision_query(),
                    "result": first
                }),
            ];
            if let Some(second_result) = second {
                reads.push(json!({
                    "id": "work-3",
                    "query": decision_query(),
                    "result": second_result
                }));
            }
            if dispose {
                reads.push(json!({
                    "id": "work-4",
                    "query": disposition_query(),
                    "result": "next"
                }));
            }
            json!({
                "id": id,
                "start": {"requestId": RECORD},
                "events": {"copies.submitted": {"/data/recordId": RECORD}},
                "reads": reads,
                "ending": end,
                "office": "intake"
            })
        };

    // Part A: Later same-decision review supersedes earlier approval on the same read.
    let temp = install_service(
        &with_second_office(base_service(), "decision"),
        &action_contract(),
    );
    let root = temp.path();

    let re_reviewed = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800
            },
            {
                "id": "work-3",
                "offer": "copies.decision",
                "from": "work-2",
                "exit": "approved",
                "office": "intake",
                "waitSeconds": 1_209_600
            },
            {"id": "work-4", "offer": "copies.record-approval", "from": "work-3", "exit": "approved"}
        ],
        "endings": [
            ending("end-1", "work-4", "next", "Approval recorded"),
            ending("end-2", "work-2", "rejected", "Copy refused"),
            ending("end-3", "work-2", "changes-requested", "Corrections requested"),
            ending("end-4", "work-2", "cancelled", "Request cancelled"),
            ending("end-5", "work-2", "superseded", "Newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time"),
            ending("end-7", "work-3", "changes-requested", "Second review corrections requested"),
            ending("end-8", "work-3", "cancelled", "Second review cancelled"),
            ending("end-9", "work-3", "superseded", "Second review superseded"),
            ending("end-10", "work-3", "pending-at-limit", "Second review undecided")
        ]
    });
    let report = plan(root, &re_reviewed, true);
    let rejected_point = point(&report, "work-3", "rejected");
    assert!(
        missing_for(rejected_point, "copies.record-approval")
            .contains(&"decision.approved".to_owned()),
        "{rejected_point}"
    );
    assert!(
        !rejected_point["destinations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "work-4"),
        "{rejected_point}"
    );

    let mut placed_after_rejection = re_reviewed.clone();
    placed_after_rejection["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "work-5",
            "offer": "copies.record-approval",
            "from": "work-3",
            "exit": "rejected"
        }));
    placed_after_rejection["endings"]
        .as_array_mut()
        .unwrap()
        .push(ending(
            "end-11",
            "work-5",
            "next",
            "Recorded after rejection",
        ));
    plan(root, &placed_after_rejection, false);

    let mut joined_after_rejection = re_reviewed.clone();
    joined_after_rejection["joins"] =
        json!([{"from": "work-3", "exit": "rejected", "to": "work-4"}]);
    plan(root, &joined_after_rejection, false);

    let missing_a = discover_missing(
        root,
        &[
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.decision=rejected",
        ],
        "copies.record-approval",
    );
    assert!(
        missing_a.contains(&"decision.approved".to_owned()),
        "{missing_a:?}"
    );
    run(
        root,
        "author",
        &[
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.decision=rejected",
            "--after",
            "copies.record-approval=next",
        ],
        false,
    );

    // When the second same decision approves and feeds work-4, promoted requires binds to work-3.
    let mut re_reviewed_closed = re_reviewed.clone();
    re_reviewed_closed["endings"]
        .as_array_mut()
        .unwrap()
        .push(ending(
            "end-11",
            "work-3",
            "rejected",
            "Second review refused",
        ));
    let closed_report = plan(root, &re_reviewed_closed, true);
    save(root, &closed_report);
    let part_a_examples = vec![
        two_decision_example("a-w2-rejected", "rejected", None, false, "end-2"),
        two_decision_example("a-w2-changes", "changes-requested", None, false, "end-3"),
        two_decision_example("a-w2-cancelled", "cancelled", None, false, "end-4"),
        two_decision_example("a-w2-superseded", "superseded", None, false, "end-5"),
        two_decision_example("a-w2-undecided", "pending-at-limit", None, false, "end-6"),
        two_decision_example("a-w3-approved", "approved", Some("approved"), true, "end-1"),
        two_decision_example(
            "a-w3-rejected",
            "approved",
            Some("rejected"),
            false,
            "end-11",
        ),
        two_decision_example(
            "a-w3-changes",
            "approved",
            Some("changes-requested"),
            false,
            "end-7",
        ),
        two_decision_example(
            "a-w3-cancelled",
            "approved",
            Some("cancelled"),
            false,
            "end-8",
        ),
        two_decision_example(
            "a-w3-superseded",
            "approved",
            Some("superseded"),
            false,
            "end-9",
        ),
        two_decision_example(
            "a-w3-undecided",
            "approved",
            Some("pending-at-limit"),
            false,
            "end-10",
        ),
    ];
    let part_a_promoted = promote(root, &part_a_examples, true);
    assert_eq!(
        workflow_file(&part_a_promoted)["workflow"]["activities"]["work-4"]["requires"],
        json!([{"activity": "work-3", "output": "approved"}])
    );

    // Part B: A second disposition cannot claim the same consumed unchanged revision.
    let temp_b = installation();
    let root_b = temp_b.path();
    let consumed_open = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 1_209_600
            },
            {"id": "work-3", "offer": "copies.record-approval", "from": "work-2", "exit": "approved"}
        ],
        "endings": [
            ending("end-2", "work-2", "rejected", "Copy refused"),
            ending("end-3", "work-2", "changes-requested", "Corrections requested"),
            ending("end-4", "work-2", "cancelled", "Request cancelled"),
            ending("end-5", "work-2", "superseded", "Newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time")
        ]
    });
    let report_b = plan(root_b, &consumed_open, true);
    assert!(
        missing_for(point(&report_b, "work-3", "next"), "copies.record-approval")
            .contains(&"decision.approved".to_owned()),
        "{report_b}"
    );

    let mut double_dispose = consumed_open;
    double_dispose["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "work-4",
            "offer": "copies.record-approval",
            "from": "work-3",
            "exit": "next"
        }));
    double_dispose["endings"]
        .as_array_mut()
        .unwrap()
        .push(ending("end-1", "work-4", "next", "Second disposition"));
    plan(root_b, &double_dispose, false);

    let missing_b = discover_missing(
        root_b,
        &[
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.record-approval=next",
        ],
        "copies.record-approval",
    );
    assert!(
        missing_b.contains(&"decision.approved".to_owned()),
        "{missing_b:?}"
    );
    run(
        root_b,
        "author",
        &[
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.record-approval=next",
            "--after",
            "copies.record-approval=next",
        ],
        false,
    );

    // Part C: An unrelated decision on the same read does not invalidate the current approval.
    let mut service = base_service();
    let mut other_decision = service["offers"]["decision"].clone();
    other_decision["label"] = json!("Secondary policy review");
    other_decision["review"]["offices"]["central"]["policy"]["id"] = json!("other-copy-decision");
    other_decision["review"]["offices"]["central"]["policy"]["digest"] =
        json!("sha256:3333333333333333333333333333333333333333333333333333333333333333");
    service["offers"]["other-decision"] = other_decision;
    let other_temp = install_service(&service, &action_contract());
    let other_root = other_temp.path();

    let unrelated_open = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800
            },
            {
                "id": "work-3",
                "offer": "copies.other-decision",
                "from": "work-2",
                "exit": "approved",
                "office": "central",
                "waitSeconds": 604_800
            },
            {"id": "work-4", "offer": "copies.record-approval", "from": "work-3", "exit": "rejected"}
        ],
        "endings": [
            ending("end-1", "work-4", "next", "Approval recorded"),
            ending("end-2", "work-2", "rejected", "Copy refused"),
            ending("end-3", "work-2", "changes-requested", "Corrections requested"),
            ending("end-4", "work-2", "cancelled", "Request cancelled"),
            ending("end-5", "work-2", "superseded", "Newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time"),
            ending("end-7", "work-3", "changes-requested", "Secondary corrections requested"),
            ending("end-8", "work-3", "cancelled", "Secondary review cancelled"),
            ending("end-9", "work-3", "superseded", "Secondary newer version submitted"),
            ending("end-10", "work-3", "pending-at-limit", "Secondary no decision in time")
        ]
    });
    let open = plan(other_root, &unrelated_open, true);
    let dest_entry = point(&open, "work-3", "approved")["destinations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "work-4")
        .unwrap_or_else(|| panic!("expected work-4 destination in {open}"));
    let dest_missing = dest_entry
        .get("missing")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);
    assert_eq!(dest_missing, 0, "{dest_entry}");
    assert!(
        !missing_for(point(&open, "work-3", "rejected"), "copies.record-approval")
            .contains(&"decision.approved".to_owned()),
        "{open}"
    );

    let mut unrelated_joined = unrelated_open;
    unrelated_joined["joins"] = json!([{"from": "work-3", "exit": "approved", "to": "work-4"}]);
    let joined_report = plan(other_root, &unrelated_joined, true);
    save(other_root, &joined_report);

    let part_c_examples = vec![
        two_decision_example("c-w2-rejected", "rejected", None, false, "end-2"),
        two_decision_example("c-w2-changes", "changes-requested", None, false, "end-3"),
        two_decision_example("c-w2-cancelled", "cancelled", None, false, "end-4"),
        two_decision_example("c-w2-superseded", "superseded", None, false, "end-5"),
        two_decision_example("c-w2-undecided", "pending-at-limit", None, false, "end-6"),
        two_decision_example("c-w3-approved", "approved", Some("approved"), true, "end-1"),
        two_decision_example("c-w3-rejected", "approved", Some("rejected"), true, "end-1"),
        two_decision_example(
            "c-w3-changes",
            "approved",
            Some("changes-requested"),
            false,
            "end-7",
        ),
        two_decision_example(
            "c-w3-cancelled",
            "approved",
            Some("cancelled"),
            false,
            "end-8",
        ),
        two_decision_example(
            "c-w3-superseded",
            "approved",
            Some("superseded"),
            false,
            "end-9",
        ),
        two_decision_example(
            "c-w3-undecided",
            "approved",
            Some("pending-at-limit"),
            false,
            "end-10",
        ),
    ];
    for input in &part_c_examples {
        let tried = try_example(other_root, input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
    }
    let promoted = promote(other_root, &part_c_examples, true);
    let promoted_wf = workflow_file(&promoted);
    assert_eq!(
        promoted_wf["workflow"]["activities"]["work-4"]["requires"],
        json!([{"activity": "work-2", "output": "approved"}])
    );
    assert_eq!(
        promoted_wf["workflow"]["bindings"]["work-4"]["ifUnchanged"],
        "work-1"
    );

    let alone_dir = standalone(&promoted["files"]);
    run(
        alone_dir.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    run(alone_dir.path(), "test", &[], true);

    let with_pack = install_service(&service, &action_contract());
    write_files(with_pack.path(), &promoted["files"]);
    run(with_pack.path(), "author", &["--draft"], true);

    let missing_c = discover_missing(
        other_root,
        &[
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.other-decision=rejected",
        ],
        "copies.record-approval",
    );
    assert!(missing_c.is_empty(), "{missing_c:?}");
}

/// The intake desk decides too, under a policy of its own.
fn with_second_office(mut service: Value, offer: &str) -> Value {
    let offices = &mut service["offers"][offer]["review"]["offices"];
    let mut second = offices["central"].clone();
    second["policy"]["id"] = json!("intake-copy-decision");
    offices["intake"] = second;
    service
}

fn service_with_other_decision() -> Value {
    let mut service = base_service();
    let mut other_decision = service["offers"]["decision"].clone();
    other_decision["label"] = json!("Secondary policy review");
    other_decision["review"]["offices"]["central"]["policy"]["id"] = json!("other-copy-decision");
    other_decision["review"]["offices"]["central"]["policy"]["digest"] =
        json!("sha256:3333333333333333333333333333333333333333333333333333333333333333");
    service["offers"]["other-decision"] = other_decision;
    service
}

pub(super) fn service_with_second_subject_and_decision() -> Value {
    let reference = json!({"title": "Copy request reference", "type": "string", "format": "uuid"});
    let mut service = service_with_other_decision();
    service["types"]["copy-request-reference"] = json!({
        "title": "Copy request reference",
        "type": "object",
        "additionalProperties": false,
        "required": ["requestId", "otherRequestId"],
        "properties": {
            "requestId": reference.clone(),
            "otherRequestId": reference.clone()
        }
    });
    service["starts"]["submitted"]["event"] = json!({
        "type": "object",
        "required": ["data"],
        "properties": {
            "data": {
                "type": "object",
                "required": ["recordId", "otherRequestId"],
                "properties": {"recordId": reference.clone(), "otherRequestId": reference}
            }
        }
    });
    service["starts"]["submitted"]["input"]["fields"]["otherRequestId"] =
        json!({"type": "input", "path": "/data/otherRequestId"});

    let mut read_other = service["offers"]["read-request"].clone();
    read_other["label"] = json!("Read the second proposed copy request");
    read_other["record"]["idFrom"] = json!({"slot": "reference", "field": "otherRequestId"});
    service["offers"]["read-other-request"] = read_other;
    service
}

#[test]
fn reread_rejection_blocks_shared_routes_while_preserving_unrelated_subjects_and_decisions() {
    let temp = install_service(
        &service_with_second_subject_and_decision(),
        &action_contract(),
    );
    let root = temp.path();

    let branched = |second_read_offer: &str, second_decision_offer: &str| {
        json!({
            "start": "copies.submitted",
            "limitSeconds": 2_592_000,
            "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
            "placements": [
                {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
                {
                    "id": "work-2",
                    "offer": "copies.decision",
                    "from": "work-1",
                    "exit": "next",
                    "office": "central",
                    "waitSeconds": 604_800
                },
                {
                    "id": "work-3",
                    "offer": "copies.other-decision",
                    "from": "work-2",
                    "exit": "approved",
                    "office": "central",
                    "waitSeconds": 604_800
                },
                {
                    "id": "work-4",
                    "offer": "copies.record-approval",
                    "from": "work-3",
                    "exit": "approved",
                    "sources": [{"role": "copy-request", "from": "work-1"}]
                },
                {"id": "work-5", "offer": second_read_offer, "from": "work-3", "exit": "rejected"},
                {
                    "id": "work-6",
                    "offer": second_decision_offer,
                    "from": "work-5",
                    "exit": "next",
                    "office": "central",
                    "waitSeconds": 604_800,
                    "sources": [{"role": "copy-request", "from": "work-5"}]
                }
            ],
            "endings": [
                ending("end-1", "work-4", "next", "Approval recorded"),
                ending("end-2", "work-2", "rejected", "Copy refused"),
                ending("end-3", "work-2", "changes-requested", "Corrections requested"),
                ending("end-4", "work-2", "cancelled", "Request cancelled"),
                ending("end-5", "work-2", "superseded", "Newer version submitted"),
                ending("end-6", "work-2", "pending-at-limit", "No decision in time"),
                ending("end-7", "work-3", "changes-requested", "Secondary corrections requested"),
                ending("end-8", "work-3", "cancelled", "Secondary review cancelled"),
                ending("end-9", "work-3", "superseded", "Secondary newer version submitted"),
                ending("end-10", "work-3", "pending-at-limit", "Secondary no decision in time"),
                ending("end-11", "work-6", "approved", "Second review approved"),
                ending("end-12", "work-6", "changes-requested", "Second review corrections requested"),
                ending("end-13", "work-6", "cancelled", "Second review cancelled"),
                ending("end-14", "work-6", "superseded", "Second review superseded"),
                ending("end-15", "work-6", "pending-at-limit", "Second review undecided")
            ]
        })
    };

    // Identical reread + same decision rejection invalidates work-1 in suggestions,
    // shared-route previews, joins, and explicit checked plans.
    let same_target = branched("copies.read-request", "copies.decision");
    let report = plan(root, &same_target, true);
    let rejected_point = point(&report, "work-6", "rejected");
    assert!(
        missing_for(rejected_point, "copies.record-approval")
            .contains(&"decision.approved".to_owned()),
        "{rejected_point}"
    );
    assert!(
        !rejected_point["destinations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "work-4"),
        "{rejected_point}"
    );

    let mut joined_same = same_target.clone();
    joined_same["joins"] = json!([{"from": "work-6", "exit": "rejected", "to": "work-4"}]);
    plan(root, &joined_same, false);

    let mut placed_same = same_target;
    placed_same["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "work-7",
            "offer": "copies.record-approval",
            "from": "work-6",
            "exit": "rejected",
            "sources": [{"role": "copy-request", "from": "work-1"}]
        }));
    placed_same["endings"].as_array_mut().unwrap().push(ending(
        "end-16",
        "work-7",
        "next",
        "Stale approval recorded",
    ));
    plan(root, &placed_same, false);

    // Preserving unrelated subjects (different target read, same decision) and
    // independent decisions (identical reread, other decision).
    for (case, second_read, second_decision) in [
        (
            "unrelated-subject",
            "copies.read-other-request",
            "copies.decision",
        ),
        (
            "independent-decision",
            "copies.read-request",
            "copies.other-decision",
        ),
    ] {
        let base = branched(second_read, second_decision);
        let report = plan(root, &base, true);
        let rejected_point = point(&report, "work-6", "rejected");
        assert!(
            !missing_for(rejected_point, "copies.record-approval")
                .contains(&"decision.approved".to_owned()),
            "{case}: {rejected_point}"
        );
        let dest = rejected_point["destinations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == "work-4")
            .unwrap_or_else(|| panic!("{case}: expected work-4 destination in {rejected_point}"));
        let dest_missing = dest
            .get("missing")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        assert_eq!(dest_missing, 0, "{case}: {dest}");

        let mut joined = base.clone();
        joined["joins"] = json!([{"from": "work-6", "exit": "rejected", "to": "work-4"}]);
        let joined_report = plan(root, &joined, true);
        assert_eq!(
            workflow_file(&joined_report)["workflow"]["bindings"]["work-4"]["ifUnchanged"],
            "work-1",
            "{case}"
        );

        let mut record_first = base;
        record_first["placements"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "work-7",
                "offer": "copies.record-approval",
                "from": "work-6",
                "exit": "rejected",
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }));
        record_first["endings"].as_array_mut().unwrap().push(ending(
            "end-16",
            "work-7",
            "next",
            "First approval recorded",
        ));
        let placed_first = plan(root, &record_first, true);
        assert_eq!(
            workflow_file(&placed_first)["workflow"]["bindings"]["work-7"]["ifUnchanged"],
            "work-1",
            "{case}"
        );

        let mut record_second = record_first;
        record_second["placements"][6]["sources"] =
            json!([{"role": "copy-request", "from": "work-5"}]);
        plan(root, &record_second, false);
    }
}

#[test]
fn join_with_consumed_approval_on_one_route_blocks_disposition() {
    let temp = install_service(
        &with_second_office(service_with_other_decision(), "other-decision"),
        &action_contract(),
    );
    let root = temp.path();

    let consumed_on_one_route = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800
            },
            {
                "id": "work-3",
                "offer": "copies.other-decision",
                "from": "work-2",
                "exit": "approved",
                "office": "central",
                "waitSeconds": 604_800
            },
            {"id": "work-4", "offer": "copies.record-approval", "from": "work-3", "exit": "approved"},
            {
                "id": "work-5",
                "offer": "copies.other-decision",
                "from": "work-3",
                "exit": "rejected",
                "office": "intake",
                "waitSeconds": 604_800
            },
            {"id": "work-6", "offer": "copies.record-approval", "from": "work-5", "exit": "approved"}
        ],
        "endings": [
            ending("end-1", "work-6", "next", "Approval recorded"),
            ending("end-2", "work-2", "rejected", "Copy refused"),
            ending("end-3", "work-2", "changes-requested", "Corrections requested"),
            ending("end-4", "work-2", "cancelled", "Request cancelled"),
            ending("end-5", "work-2", "superseded", "Newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time"),
            ending("end-7", "work-3", "changes-requested", "Secondary corrections requested"),
            ending("end-8", "work-3", "cancelled", "Secondary review cancelled"),
            ending("end-9", "work-3", "superseded", "Secondary newer version submitted"),
            ending("end-10", "work-3", "pending-at-limit", "Secondary no decision in time"),
            ending("end-11", "work-5", "rejected", "Follow-up review refused"),
            ending("end-12", "work-5", "changes-requested", "Follow-up corrections requested"),
            ending("end-13", "work-5", "cancelled", "Follow-up review cancelled"),
            ending("end-14", "work-5", "superseded", "Follow-up newer version submitted"),
            ending("end-15", "work-5", "pending-at-limit", "Follow-up no decision in time")
        ]
    });

    let report = plan(root, &consumed_on_one_route, true);
    let after_consume = point(&report, "work-4", "next");
    assert!(
        missing_for(after_consume, "copies.record-approval")
            .contains(&"decision.approved".to_owned()),
        "{after_consume}"
    );
    let destinations = after_consume["destinations"].as_array().unwrap();
    assert!(
        !destinations.iter().any(|d| d["id"] == "work-6"),
        "{after_consume}"
    );
    assert!(
        !destinations.iter().any(|d| d["id"] == "work-5"),
        "{after_consume}"
    );

    let mut direct_join = consumed_on_one_route.clone();
    direct_join["joins"] = json!([{"from": "work-4", "exit": "next", "to": "work-6"}]);
    plan(root, &direct_join, false);

    let mut upstream_join = consumed_on_one_route.clone();
    upstream_join["joins"] = json!([{"from": "work-4", "exit": "next", "to": "work-5"}]);
    plan(root, &upstream_join, false);

    // Joining the consumed route and the unconsumed route at a non-disposition step
    // must still taint downstream placement suggestions and checked plans.
    let mut joined_before_disposition = consumed_on_one_route;
    joined_before_disposition["placements"]
        .as_array_mut()
        .unwrap()
        .retain(|p| p["id"] != "work-6");
    joined_before_disposition["endings"]
        .as_array_mut()
        .unwrap()
        .retain(|e| e["id"] != "end-1");
    joined_before_disposition["joins"] =
        json!([{"from": "work-4", "exit": "next", "to": "work-5"}]);
    let joined_report = plan(root, &joined_before_disposition, true);
    assert!(
        missing_for(
            point(&joined_report, "work-5", "approved"),
            "copies.record-approval"
        )
        .contains(&"decision.approved".to_owned()),
        "{joined_report}"
    );

    let mut dispose_after_join = joined_before_disposition;
    dispose_after_join["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "work-6",
            "offer": "copies.record-approval",
            "from": "work-5",
            "exit": "approved"
        }));
    dispose_after_join["endings"]
        .as_array_mut()
        .unwrap()
        .push(ending("end-1", "work-6", "next", "Approval recorded"));
    plan(root, &dispose_after_join, false);
}

#[test]
fn aliased_different_input_fields_cannot_reuse_earlier_approval_after_same_decision_rejection() {
    let service = service_with_second_subject_and_decision();
    let journey_for = |second_decision_offer: &str| {
        json!({
            "start": "copies.submitted",
            "limitSeconds": 2_592_000,
            "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
            "placements": [
                {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
                {
                    "id": "work-2",
                    "offer": "copies.decision",
                    "from": "work-1",
                    "exit": "next",
                    "office": "central",
                    "waitSeconds": 604_800
                },
                {"id": "work-3", "offer": "copies.read-other-request", "from": "work-2", "exit": "approved"},
                {
                    "id": "work-4",
                    "offer": second_decision_offer,
                    "from": "work-3",
                    "exit": "next",
                    "office": "central",
                    "waitSeconds": 604_800,
                    "sources": [{"role": "copy-request", "from": "work-3"}]
                },
                {
                    "id": "work-5",
                    "offer": "copies.record-approval",
                    "from": "work-4",
                    "exit": "rejected",
                    "sources": [{"role": "copy-request", "from": "work-1"}]
                }
            ],
            "endings": [
                ending("end-1", "work-5", "next", "First approval recorded"),
                ending("end-2", "work-2", "rejected", "First copy refused"),
                ending("end-3", "work-2", "changes-requested", "First corrections requested"),
                ending("end-4", "work-2", "cancelled", "First request cancelled"),
                ending("end-5", "work-2", "superseded", "First newer version submitted"),
                ending("end-6", "work-2", "pending-at-limit", "First no decision in time"),
                ending("end-7", "work-4", "approved", "Second request approved"),
                ending("end-8", "work-4", "changes-requested", "Second corrections requested"),
                ending("end-9", "work-4", "cancelled", "Second request cancelled"),
                ending("end-10", "work-4", "superseded", "Second newer version submitted"),
                ending("end-11", "work-4", "pending-at-limit", "Second no decision in time")
            ]
        })
    };
    let read_output = |id: &str| {
        json!({
            "requestId": id,
            "version": "3",
            "contentDigest": DIGEST,
            "proposedCopy": "Certified extract v3",
            "recipient": "recipient-42",
            "internalNote": "do-not-disclose"
        })
    };
    let decision_query = || {
        json!({
            "proposedCopy": "Certified extract v3",
            "recipient": "recipient-42"
        })
    };
    let make_example =
        |id: &str, other_id: &str, first: &str, second: Option<&str>, dispose: bool, end: &str| {
            let mut reads = vec![
                json!({
                    "id": "work-1",
                    "query": {"recordId": RECORD},
                    "result": "next",
                    "output": read_output(RECORD)
                }),
                json!({
                    "id": "work-2",
                    "query": decision_query(),
                    "result": first
                }),
            ];
            if let Some(second_result) = second {
                reads.push(json!({
                    "id": "work-3",
                    "query": {"recordId": other_id},
                    "result": "next",
                    "output": read_output(other_id)
                }));
                reads.push(json!({
                    "id": "work-4",
                    "query": decision_query(),
                    "result": second_result
                }));
            }
            if dispose {
                reads.push(json!({
                    "id": "work-5",
                    "query": {
                        "requestId": RECORD,
                        "proposedCopy": "Certified extract v3",
                        "recipient": "recipient-42",
                        "disposition": "approved"
                    },
                    "result": "next"
                }));
            }
            json!({
                "id": id,
                "start": {"requestId": RECORD, "otherRequestId": other_id},
                "events": {
                    "copies.submitted": {
                        "/data/recordId": RECORD,
                        "/data/otherRequestId": other_id
                    }
                },
                "reads": reads,
                "ending": end,
                "office": "intake"
            })
        };
    let full_examples = |other_id: &str| {
        vec![
            make_example("w2-rejected", other_id, "rejected", None, false, "end-2"),
            make_example(
                "w2-changes",
                other_id,
                "changes-requested",
                None,
                false,
                "end-3",
            ),
            make_example("w2-cancelled", other_id, "cancelled", None, false, "end-4"),
            make_example(
                "w2-superseded",
                other_id,
                "superseded",
                None,
                false,
                "end-5",
            ),
            make_example(
                "w2-undecided",
                other_id,
                "pending-at-limit",
                None,
                false,
                "end-6",
            ),
            make_example(
                "w4-approved",
                other_id,
                "approved",
                Some("approved"),
                false,
                "end-7",
            ),
            make_example(
                "w4-rejected",
                other_id,
                "approved",
                Some("rejected"),
                true,
                "end-1",
            ),
            make_example(
                "w4-changes",
                other_id,
                "approved",
                Some("changes-requested"),
                false,
                "end-8",
            ),
            make_example(
                "w4-cancelled",
                other_id,
                "approved",
                Some("cancelled"),
                false,
                "end-9",
            ),
            make_example(
                "w4-superseded",
                other_id,
                "approved",
                Some("superseded"),
                false,
                "end-10",
            ),
            make_example(
                "w4-undecided",
                other_id,
                "approved",
                Some("pending-at-limit"),
                false,
                "end-11",
            ),
        ]
    };

    // Part A: Same decision on two different input fields works when UUIDs are distinct,
    // but must refuse before reusing the earlier approval when both hold the same UUID.
    let same_temp = install_service(&service, &action_contract());
    let same_root = same_temp.path();
    let same_plan = plan(same_root, &journey_for("copies.decision"), true);
    save(same_root, &same_plan);
    // The first approval is recorded after the second request was refused. The
    // applicant got one thing and not the other, so only the owner can say.
    assert_eq!(same_plan["proposedMeanings"].get("end-1"), None);
    let why = same_plan["openMeanings"]["end-1"].as_str().unwrap();
    assert!(why.contains("One request was granted and another one refused"));
    assert!(why.ends_with("These fit: \"Granted\", \"Refused\", \"Something else\"."));
    for (meaning, fits) in [
        ("granted", true),
        ("refused", true),
        ("other", true),
        ("closed-without-decision", false),
    ] {
        let mut edit = journey_for("copies.decision");
        edit["endings"][0]["meaning"] = json!(meaning);
        let report = plan(same_root, &edit, true);
        let differs = report["diagnostics"].as_array().unwrap().iter();
        let mut differs = differs.filter(|d| d["code"] == "procedure.ending.meaning-differs");
        assert_eq!(differs.next().is_none(), fits, "{meaning}");
    }
    // An approval of a third request in between hides nothing of the refusal.
    let mut edit = journey_for("copies.decision");
    let steps = edit["placements"].as_array_mut().unwrap();
    let mut third = steps[3].clone();
    third["id"] = json!("work-6");
    third["offer"] = json!("copies.other-decision");
    third["from"] = json!("work-4");
    third["exit"] = json!("rejected");
    steps[4]["from"] = json!("work-6");
    steps[4]["exit"] = json!("approved");
    steps.insert(4, third);
    let report = plan(same_root, &edit, true);
    assert_eq!(report["proposedMeanings"].get("end-1"), None);
    assert_eq!(report["openMeanings"]["end-1"], why);

    let distinct_examples = full_examples(OTHER);
    for input in &distinct_examples {
        let tried = try_example(same_root, input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
    }

    let equal_rejected = make_example(
        "aliased-rejected",
        RECORD,
        "approved",
        Some("rejected"),
        true,
        "end-1",
    );
    let aliased_try = try_example(same_root, &equal_rejected, false);
    assert_eq!(
        aliased_try["diagnostics"][0]["code"], "coordinator.transform.execution",
        "{aliased_try}"
    );

    // Only the independent decision of Part B is free of this warning.
    let warned = promote(same_root, &distinct_examples, false);
    let warned = warned["diagnostics"].as_array().unwrap();
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert_eq!(warned[0]["code"], "procedure.decision.same-record");
    assert_eq!(warned[0]["path"], "/placements/3");
    let promoted = run(same_root, "author", &["--promote"], true);
    let alone = standalone(&promoted["files"]);
    run(
        alone.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    let tests = run(alone.path(), "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().unwrap().len(), 11, "{tests}");

    // Mutate the promoted fixture so otherRequestId equals RECORD: must fail at work-4 input.
    let path = alone.path().join("fixtures/w4-rejected.yaml");
    let mut fixture = read_yaml(&path);
    fixture["source"]["event"]["data"]["otherRequestId"] = json!(RECORD);
    fixture["expect"]["input"]["otherRequestId"] = json!(RECORD);
    fixture["replies"]["work-3"][0]["value"]["data"]["recordId"] = json!(RECORD);
    fixture["replies"]["work-4"][0]["value"]["subject"]["id"] = json!(RECORD);
    fixture["waits"]["wait-work-4"]["value"]["subject"]["id"] = json!(RECORD);
    fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
    let refused = run(alone.path(), "test", &[], false);
    assert_eq!(refused["failed"], 1, "{refused}");
    let diagnostics = refused["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{refused}");
    assert_eq!(
        diagnostics[0]["code"], "coordinator.transform.execution",
        "{refused}"
    );
    assert_eq!(
        diagnostics[0]["path"], "/workflow/bindings/work-4/input",
        "{refused}"
    );

    let with_pack = install_service(&service, &action_contract());
    write_files(with_pack.path(), &promoted["files"]);
    run(with_pack.path(), "author", &["--draft"], true);

    // Part B: An independent decision preserves the earlier approval even when both
    // input fields carry the same UUID.
    let indep_temp = install_service(&service, &action_contract());
    let indep_root = indep_temp.path();
    let indep_plan = plan(indep_root, &journey_for("copies.other-decision"), true);
    save(indep_root, &indep_plan);

    let equal_examples = full_examples(RECORD);
    for input in &equal_examples {
        let tried = try_example(indep_root, input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
    }
    let indep_promoted = promote(indep_root, &equal_examples, true);
    let indep_alone = standalone(&indep_promoted["files"]);
    run(
        indep_alone.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    run(indep_alone.path(), "test", &[], true);
}

#[test]
fn earlier_read_of_same_target_is_spent_after_guarded_write() {
    let temp = install_service(&service_with_other_decision(), &action_contract());
    let root = temp.path();

    let two_reads_base = |extra_placements: Vec<Value>, extra_endings: Vec<Value>| {
        let mut placements = vec![
            json!({"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"}),
            json!({"id": "work-2", "offer": "copies.read-request", "from": "work-1", "exit": "next"}),
            json!({
                "id": "work-3",
                "offer": "copies.decision",
                "from": "work-2",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }),
        ];
        placements.extend(extra_placements);
        let mut endings = vec![
            ending("end-2", "work-3", "rejected", "First copy refused"),
            ending(
                "end-3",
                "work-3",
                "changes-requested",
                "First corrections requested",
            ),
            ending("end-4", "work-3", "cancelled", "First request cancelled"),
            ending(
                "end-5",
                "work-3",
                "superseded",
                "First newer version submitted",
            ),
            ending(
                "end-6",
                "work-3",
                "pending-at-limit",
                "First no decision in time",
            ),
        ];
        endings.extend(extra_endings);
        json!({
            "start": "copies.submitted",
            "limitSeconds": 2_592_000,
            "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
            "placements": placements,
            "endings": endings
        })
    };
    let decision_endings = |step: &str, start_id: usize, prefix: &str| {
        [
            ("rejected", "refused"),
            ("changes-requested", "corrections requested"),
            ("cancelled", "cancelled"),
            ("superseded", "superseded"),
            ("pending-at-limit", "no decision in time"),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (exit, text))| {
            ending(
                &format!("end-{}", start_id + i),
                step,
                exit,
                &format!("{prefix} {text}"),
            )
        })
        .collect::<Vec<_>>()
    };

    // Part A: Read twice before a guarded write; writing work-1 spends work-2 too.
    let linear = two_reads_base(
        vec![
            json!({
                "id": "work-4",
                "offer": "copies.record-approval",
                "from": "work-3",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }),
            json!({
                "id": "work-5",
                "offer": "copies.decision",
                "from": "work-4",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-2"}]
            }),
        ],
        decision_endings("work-5", 7, "Second review"),
    );
    let report = plan(root, &linear, true);
    assert!(
        missing_for(
            point(&report, "work-5", "approved"),
            "copies.record-approval"
        )
        .contains(&"decision.approved".to_owned()),
        "{report}"
    );

    let mut second_write_from_stale = linear;
    second_write_from_stale["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "work-6",
            "offer": "copies.record-approval",
            "from": "work-5",
            "exit": "approved",
            "sources": [{"role": "copy-request", "from": "work-2"}]
        }));
    second_write_from_stale["endings"]
        .as_array_mut()
        .unwrap()
        .push(ending("end-1", "work-6", "next", "Second write recorded"));
    plan(root, &second_write_from_stale, false);

    // Part B: Join where only one route wrote work-1 after reading twice.
    let mut branched_endings = vec![
        ending("end-1", "work-7", "next", "Second read approval recorded"),
        ending(
            "end-7",
            "work-4",
            "changes-requested",
            "Secondary corrections requested",
        ),
        ending("end-8", "work-4", "cancelled", "Secondary review cancelled"),
        ending(
            "end-9",
            "work-4",
            "superseded",
            "Secondary newer version submitted",
        ),
        ending(
            "end-10",
            "work-4",
            "pending-at-limit",
            "Secondary no decision in time",
        ),
    ];
    branched_endings.extend(decision_endings("work-6", 11, "Second review"));
    let branched = two_reads_base(
        vec![
            json!({
                "id": "work-4",
                "offer": "copies.other-decision",
                "from": "work-3",
                "exit": "approved",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }),
            json!({
                "id": "work-5",
                "offer": "copies.record-approval",
                "from": "work-4",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }),
            json!({
                "id": "work-6",
                "offer": "copies.decision",
                "from": "work-4",
                "exit": "rejected",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-2"}]
            }),
            json!({
                "id": "work-7",
                "offer": "copies.record-approval",
                "from": "work-6",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-2"}]
            }),
        ],
        branched_endings,
    );
    let branched_report = plan(root, &branched, true);
    let after_write = point(&branched_report, "work-5", "next");
    let destinations = after_write["destinations"].as_array().unwrap();
    assert!(
        !destinations
            .iter()
            .any(|d| d["id"] == "work-6" || d["id"] == "work-7"),
        "{after_write}"
    );

    let mut join_upstream = branched.clone();
    join_upstream["joins"] = json!([{"from": "work-5", "exit": "next", "to": "work-6"}]);
    plan(root, &join_upstream, false);

    let mut joined_without_write = branched;
    joined_without_write["placements"]
        .as_array_mut()
        .unwrap()
        .retain(|p| p["id"] != "work-7");
    joined_without_write["endings"]
        .as_array_mut()
        .unwrap()
        .retain(|e| e["id"] != "end-1");
    joined_without_write["joins"] = json!([{"from": "work-5", "exit": "next", "to": "work-6"}]);
    let joined_report = plan(root, &joined_without_write, true);
    assert!(
        missing_for(
            point(&joined_report, "work-6", "approved"),
            "copies.record-approval"
        )
        .contains(&"decision.approved".to_owned()),
        "{joined_report}"
    );

    let mut dispose_after_join = joined_without_write;
    dispose_after_join["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "work-7",
            "offer": "copies.record-approval",
            "from": "work-6",
            "exit": "approved",
            "sources": [{"role": "copy-request", "from": "work-2"}]
        }));
    dispose_after_join["endings"]
        .as_array_mut()
        .unwrap()
        .push(ending("end-1", "work-7", "next", "Stale write recorded"));
    plan(root, &dispose_after_join, false);

    // Part C: A fresh read after the guarded write remains usable with a fresh decision.
    let mut fresh_endings = vec![ending("end-1", "work-7", "next", "Fresh write recorded")];
    fresh_endings.extend(decision_endings("work-6", 7, "Fresh review"));
    let fresh_after_write = two_reads_base(
        vec![
            json!({
                "id": "work-4",
                "offer": "copies.record-approval",
                "from": "work-3",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }),
            json!({"id": "work-5", "offer": "copies.read-request", "from": "work-4", "exit": "next"}),
            json!({
                "id": "work-6",
                "offer": "copies.decision",
                "from": "work-5",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-5"}]
            }),
            json!({
                "id": "work-7",
                "offer": "copies.record-approval",
                "from": "work-6",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-5"}]
            }),
        ],
        fresh_endings,
    );
    let fresh_report = plan(root, &fresh_after_write, true);
    assert!(
        !missing_for(
            point(&fresh_report, "work-6", "approved"),
            "copies.record-approval"
        )
        .contains(&"decision.approved".to_owned()),
        "{fresh_report}"
    );
    assert_eq!(
        workflow_file(&fresh_report)["workflow"]["bindings"]["work-7"]["ifUnchanged"],
        "work-5"
    );
}

#[test]
fn get_exposed_role_cannot_leave_stale_breg_approval_usable() {
    let mut service = base_service();
    let reference = json!({"title": "Copy request reference", "type": "string", "format": "uuid"});
    let copy_request = service["types"]["copy-request"].clone();
    service["operations"]["fetch-copy-request"] = json!({
        "uses": "external.get/v1",
        "connection": "directory",
        "path": "copy-requests/lookup",
        "responseSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["status", "body"],
            "properties": {
                "status": {"type": "integer", "const": 200},
                "body": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["state", "requestId", "record"],
                    "properties": {
                        "state": {"type": "string", "enum": ["ready", "missing"]},
                        "requestId": reference,
                        "record": copy_request
                    }
                }
            }
        }
    });
    service["offers"]["fetch-request"] = json!({
        "label": "Fetch copy request summary",
        "kind": "action",
        "operation": "fetch-copy-request",
        "inputs": {"reference": "copy-request-reference"},
        "query": {"requestId": {"slot": "reference", "field": "requestId"}},
        "decision": "/body/state",
        "expose": {
            "onExit": "ready",
            "path": "/body/record",
            "produces": "copy-request"
        }
    });

    let temp = install_service(&service, &action_contract());
    let root = temp.path();

    // Approving work-1 (BReg read), fetching the same role via external.get/v1 into
    // work-3, rejecting work-3 under the same decision, then recording work-1 must fail.
    let stale_after_get_denial = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800
            },
            {"id": "work-3", "offer": "copies.fetch-request", "from": "work-2", "exit": "approved"},
            {
                "id": "work-4",
                "offer": "copies.decision",
                "from": "work-3",
                "exit": "ready",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-3"}]
            },
            {
                "id": "work-5",
                "offer": "copies.record-approval",
                "from": "work-4",
                "exit": "rejected",
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }
        ],
        "endings": [
            ending("end-1", "work-5", "next", "Stale approval recorded"),
            ending("end-2", "work-2", "rejected", "First copy refused"),
            ending("end-3", "work-2", "changes-requested", "First corrections requested"),
            ending("end-4", "work-2", "cancelled", "First request cancelled"),
            ending("end-5", "work-2", "superseded", "First newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "First no decision in time"),
            ending("end-7", "work-3", "missing", "Lookup missing"),
            ending("end-8", "work-4", "approved", "Second review approved"),
            ending("end-9", "work-4", "changes-requested", "Second corrections requested"),
            ending("end-10", "work-4", "cancelled", "Second request cancelled"),
            ending("end-11", "work-4", "superseded", "Second newer version submitted"),
            ending("end-12", "work-4", "pending-at-limit", "Second no decision in time")
        ]
    });
    let refused = plan(root, &stale_after_get_denial, false);
    let finding = &refused["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.pack.contract", "{refused}");
    assert_eq!(
        finding["path"], "/offers/record-approval/disposition/record",
        "{refused}"
    );
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .contains("breg.read-record/v1"),
        "{refused}"
    );

    // An external.get/v1 exposing its own separate role remains valid alongside a disposition.
    service["types"]["copy-request-summary"] = service["types"]["copy-request"].clone();
    service["offers"]["fetch-request"]["expose"]["produces"] = json!("copy-request-summary");
    let valid_temp = install_service(&service, &action_contract());
    run(valid_temp.path(), "author", &["--draft"], true);
}

#[test]
fn branched_write_rejoin_blocks_same_id_while_keeping_no_write_and_distinct_routes() {
    let service = service_with_second_subject_and_decision();
    let read_output = |id: &str| {
        json!({
            "requestId": id,
            "version": "3",
            "contentDigest": DIGEST,
            "proposedCopy": "Certified extract v3",
            "recipient": "recipient-42",
            "internalNote": "do-not-disclose"
        })
    };
    let decision_query = || {
        json!({
            "proposedCopy": "Certified extract v3",
            "recipient": "recipient-42"
        })
    };
    let disposition_query = |id: &str| {
        json!({
            "requestId": id,
            "proposedCopy": "Certified extract v3",
            "recipient": "recipient-42",
            "disposition": "approved"
        })
    };
    let make_example = |id: &str, other_id: &str, reads: Vec<Value>| {
        json!({
            "id": id,
            "start": {"requestId": RECORD, "otherRequestId": other_id},
            "events": {
                "copies.submitted": {
                    "/data/recordId": RECORD,
                    "/data/otherRequestId": other_id
                }
            },
            "reads": reads,
            "ending": "end-1",
            "office": "intake"
        })
    };
    let endings_for = |fork: &str| {
        vec![
            ending("end-1", "work-7", "next", "First record approval recorded"),
            ending(
                "end-2",
                fork,
                "changes-requested",
                "Branch corrections requested",
            ),
            ending("end-3", fork, "cancelled", "Branch review cancelled"),
            ending(
                "end-4",
                fork,
                "superseded",
                "Branch newer version submitted",
            ),
            ending(
                "end-5",
                fork,
                "pending-at-limit",
                "Branch no decision in time",
            ),
            ending("end-6", "work-4", "rejected", "Second record refused"),
            ending(
                "end-7",
                "work-4",
                "changes-requested",
                "Second corrections requested",
            ),
            ending("end-8", "work-4", "cancelled", "Second request cancelled"),
            ending(
                "end-9",
                "work-4",
                "superseded",
                "Second newer version submitted",
            ),
            ending(
                "end-10",
                "work-4",
                "pending-at-limit",
                "Second no decision in time",
            ),
            ending("end-11", "work-6", "rejected", "Rejoined review refused"),
            ending(
                "end-12",
                "work-6",
                "changes-requested",
                "Rejoined corrections requested",
            ),
            ending(
                "end-13",
                "work-6",
                "cancelled",
                "Rejoined request cancelled",
            ),
            ending(
                "end-14",
                "work-6",
                "superseded",
                "Rejoined newer version submitted",
            ),
            ending(
                "end-15",
                "work-6",
                "pending-at-limit",
                "Rejoined no decision in time",
            ),
        ]
    };

    // Case A: Read A before the branch; only Branch 1 reads and writes B, then
    // rejoins at work-6 to review and write pre-branch A.
    let read_b_in_branch = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.other-decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800
            },
            {"id": "work-3", "offer": "copies.read-other-request", "from": "work-2", "exit": "approved"},
            {
                "id": "work-4",
                "offer": "copies.decision",
                "from": "work-3",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-3"}]
            },
            {
                "id": "work-5",
                "offer": "copies.record-approval",
                "from": "work-4",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-3"}]
            },
            {
                "id": "work-6",
                "offer": "copies.decision",
                "from": "work-2",
                "exit": "rejected",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-1"}]
            },
            {
                "id": "work-7",
                "offer": "copies.record-approval",
                "from": "work-6",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }
        ],
        "joins": [{"from": "work-5", "exit": "next", "to": "work-6"}],
        "endings": endings_for("work-2")
    });
    let temp_a = install_service(&service, &action_contract());
    let root_a = temp_a.path();
    let plan_a = plan(root_a, &read_b_in_branch, true);
    save(root_a, &plan_a);

    let branch_a_reads = |other_id: &str| {
        vec![
            json!({"id": "work-1", "query": {"recordId": RECORD}, "result": "next", "output": read_output(RECORD)}),
            json!({"id": "work-2", "query": decision_query(), "result": "approved"}),
            json!({"id": "work-3", "query": {"recordId": other_id}, "result": "next", "output": read_output(other_id)}),
            json!({"id": "work-4", "query": decision_query(), "result": "approved"}),
            json!({"id": "work-5", "query": disposition_query(other_id), "result": "next"}),
            json!({"id": "work-6", "query": decision_query(), "result": "approved"}),
            json!({"id": "work-7", "query": disposition_query(RECORD), "result": "next"}),
        ]
    };
    let same_a = try_example(
        root_a,
        &make_example("write-branch-same", RECORD, branch_a_reads(RECORD)),
        false,
    );
    assert_eq!(
        same_a["diagnostics"][0]["code"], "coordinator.transform.execution",
        "{same_a}"
    );
    let distinct_a = try_example(
        root_a,
        &make_example("write-branch-distinct", OTHER, branch_a_reads(OTHER)),
        true,
    );
    assert_eq!(distinct_a["case"]["outcome"], "end-1", "{distinct_a}");
    let no_write_a = try_example(
        root_a,
        &make_example(
            "no-write-branch-same",
            RECORD,
            vec![
                json!({"id": "work-1", "query": {"recordId": RECORD}, "result": "next", "output": read_output(RECORD)}),
                json!({"id": "work-2", "query": decision_query(), "result": "rejected"}),
                json!({"id": "work-6", "query": decision_query(), "result": "approved"}),
                json!({"id": "work-7", "query": disposition_query(RECORD), "result": "next"}),
            ],
        ),
        true,
    );
    assert_eq!(no_write_a["case"]["outcome"], "end-1", "{no_write_a}");

    // Case B: Both Read A and Read B precede the fork; only Branch 1 writes B.
    // The no-write route must still succeed when A and B carry the same ID.
    let read_b_before_fork = json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.read-other-request", "from": "work-1", "exit": "next"},
            {
                "id": "work-3",
                "offer": "copies.other-decision",
                "from": "work-2",
                "exit": "next",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-1"}]
            },
            {
                "id": "work-4",
                "offer": "copies.decision",
                "from": "work-3",
                "exit": "approved",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-2"}]
            },
            {
                "id": "work-5",
                "offer": "copies.record-approval",
                "from": "work-4",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-2"}]
            },
            {
                "id": "work-6",
                "offer": "copies.decision",
                "from": "work-3",
                "exit": "rejected",
                "office": "central",
                "waitSeconds": 604_800,
                "sources": [{"role": "copy-request", "from": "work-1"}]
            },
            {
                "id": "work-7",
                "offer": "copies.record-approval",
                "from": "work-6",
                "exit": "approved",
                "sources": [{"role": "copy-request", "from": "work-1"}]
            }
        ],
        "joins": [{"from": "work-5", "exit": "next", "to": "work-6"}],
        "endings": endings_for("work-3")
    });
    let temp_b = install_service(&service, &action_contract());
    let root_b = temp_b.path();
    let plan_b = plan(root_b, &read_b_before_fork, true);
    save(root_b, &plan_b);

    let branch_b_reads = |other_id: &str| {
        vec![
            json!({"id": "work-1", "query": {"recordId": RECORD}, "result": "next", "output": read_output(RECORD)}),
            json!({"id": "work-2", "query": {"recordId": other_id}, "result": "next", "output": read_output(other_id)}),
            json!({"id": "work-3", "query": decision_query(), "result": "approved"}),
            json!({"id": "work-4", "query": decision_query(), "result": "approved"}),
            json!({"id": "work-5", "query": disposition_query(other_id), "result": "next"}),
            json!({"id": "work-6", "query": decision_query(), "result": "approved"}),
            json!({"id": "work-7", "query": disposition_query(RECORD), "result": "next"}),
        ]
    };
    let same_b = try_example(
        root_b,
        &make_example("pre-fork-write-same", RECORD, branch_b_reads(RECORD)),
        false,
    );
    assert_eq!(
        same_b["diagnostics"][0]["code"], "coordinator.transform.execution",
        "{same_b}"
    );
    let distinct_b = try_example(
        root_b,
        &make_example("pre-fork-write-distinct", OTHER, branch_b_reads(OTHER)),
        true,
    );
    assert_eq!(distinct_b["case"]["outcome"], "end-1", "{distinct_b}");
    let no_write_b = try_example(
        root_b,
        &make_example(
            "pre-fork-no-write-same",
            RECORD,
            vec![
                json!({"id": "work-1", "query": {"recordId": RECORD}, "result": "next", "output": read_output(RECORD)}),
                json!({"id": "work-2", "query": {"recordId": RECORD}, "result": "next", "output": read_output(RECORD)}),
                json!({"id": "work-3", "query": decision_query(), "result": "rejected"}),
                json!({"id": "work-6", "query": decision_query(), "result": "approved"}),
                json!({"id": "work-7", "query": disposition_query(RECORD), "result": "next"}),
            ],
        ),
        true,
    );
    assert_eq!(no_write_b["case"]["outcome"], "end-1", "{no_write_b}");
}

#[test]
fn wrong_record_type_metadata_never_reaches_the_reviewing_office() {
    let files = promoted_files();

    // Unmodified standalone bundle passes.
    let clean = standalone(&files);
    run(clean.path(), "test", &[], true);

    // Rejecting branch never runs work-3, yet wrong meta.recordTypeId must fail before work-2.
    for (case_name, fixture_name) in [
        ("rejected", "fixtures/rejected.yaml"),
        ("approved", "fixtures/approved.yaml"),
    ] {
        let dir = standalone(&files);
        let path = dir.path().join(fixture_name);
        let mut fixture = read_yaml(&path);
        fixture["replies"]["work-1"][0]["value"]["meta"]["recordTypeId"] =
            json!("wrong-record-type");
        fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
        let refused = run(dir.path(), "test", &[], false);
        assert_eq!(refused["failed"], 1, "{case_name}: {refused}");
        let failed_cases: Vec<_> = refused["fixtures"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["status"] == "failed")
            .map(|case| case["name"].as_str().unwrap())
            .collect();
        assert_eq!(failed_cases, vec![case_name], "{case_name}: {refused}");
        let diagnostics = refused["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{case_name}: {refused}");
        assert_eq!(
            diagnostics[0]["code"], "coordinator.transform.input",
            "{case_name}: {refused}"
        );
        assert_eq!(
            diagnostics[0]["path"], "/workflow/bindings/work-2/input",
            "{case_name}: {refused}"
        );
        let message = diagnostics[0]["message"].as_str().unwrap();
        assert!(
            message.contains(&format!(
                "scenario case {case_name}: Transform request-work-2"
            )) && message.contains("/work_1/meta/recordTypeId")
                && message
                    .contains("/properties/work_1/properties/meta/properties/recordTypeId/const"),
            "{case_name}: {refused}"
        );
        assert!(
            !refused.to_string().contains("wrong-record-type"),
            "{case_name}: {refused}"
        );
    }
}

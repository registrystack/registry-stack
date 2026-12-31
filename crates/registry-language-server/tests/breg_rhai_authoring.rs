// SPDX-License-Identifier: Apache-2.0
//! Direct references from the public address correction plan, through the CLI.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    process::{Command, Stdio},
};

const PROJECT: &str = include_str!("../../../products/breg/examples/facility/registry.yaml");
const PLAN: &str =
    include_str!("../../../products/breg/examples/facility/plans/correct-address.rhai");
const SCRIPT: &str = "plans/correct-address.rhai";

fn position(source: &str, byte: usize) -> Value {
    let prefix = &source[..byte];
    json!({
        "line":prefix.bytes().filter(|b| *b==b'\n').count(),
        "character":prefix.rsplit('\n').next().unwrap().encode_utf16().count()
    })
}

fn query(files: &[(&str, &str)], operation: &str, file: &str, byte: usize) -> Value {
    let source = files.iter().find(|entry| entry.0 == file).unwrap().1;
    let mut cursor = position(source, byte);
    cursor["file"] = json!(file);
    cursor["version"] = json!(7);
    selected(files, operation, json!({"position": cursor}))
}

fn selected(files: &[(&str, &str)], operation: &str, selector: Value) -> Value {
    let sources = files.iter().map(|(path, source)| {
        let digest = Sha256::digest(source.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        json!({"path":path, "role":"source", "version":7, "contentBase64":STANDARD.encode(source), "sha256":digest})
    }).collect::<Vec<_>>();
    let mut input = json!({
        "request":{"protocol":"registry-authoring/v1","scope":"local","operation":operation},
        "snapshot":{"selection":"registry.yaml","basis":"editing","files":sources}
    });
    input["request"]
        .as_object_mut()
        .unwrap()
        .extend(selector.as_object().unwrap().clone());
    let mut process = Command::new(env!("CARGO_BIN_EXE_registry-language-server"))
        .arg("--authoring-snapshot")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn ask(project: &str, source: &str, operation: &str, byte: usize) -> Value {
    query(
        &[("registry.yaml", project), (SCRIPT, source)],
        operation,
        SCRIPT,
        byte,
    )
}

#[test]
fn script_references_match_the_yaml_identity_and_include_native_uses() {
    let files = [("registry.yaml", PROJECT), (SCRIPT, PLAN)];
    for (needle, key) in [("invalid-postal-code", "code"), ("postal-code", "id")] {
        let byte = PLAN.find(needle).unwrap();
        let script = query(&files, "references", SCRIPT, byte);
        let target = json!({"target":script["target"]});
        let definition = selected(&files, "definition", target.clone());
        assert_eq!(definition["target"], script["target"], "{definition}");
        let uses = selected(&files, "references", target);
        assert_eq!(uses["locations"], script["locations"], "{needle}");
        let declared = PROJECT.rfind(&format!("- {key}: {needle}")).unwrap() + key.len() + 4;
        let from_yaml = query(&files, "references", "registry.yaml", declared);
        assert_eq!(from_yaml["locations"], script["locations"], "{needle}");
        if key == "id" {
            assert!(script["locations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l["file"] == "registry.yaml"));
        }
    }
}

#[test]
fn a_mismatched_module_digest_withholds_the_plan_context() {
    let plans =
        &PROJECT[PROJECT.find("actionPlans:").unwrap()..PROJECT.find("\nactions:").unwrap()];
    let module = format!("apiVersion: id.registrystack.org/formats/breg/module/v1\nkind: BRegModule\nid: extra\nversion: 0.1.0\n{plans}");
    let digest = registry_breg::compiler::module_digest_with_assets(
        &registry_breg::contract::parse_module_yaml(module.as_bytes()).unwrap(),
        &[registry_breg::contract::ModuleAssetSource {
            module: Some("extra".into()),
            path: SCRIPT.into(),
            bytes: PLAN.as_bytes().to_owned(),
        }],
    );
    let project = PROJECT.replace(
        plans,
        &format!("modules:\n  extra: {{version: 0.1.0, digest: {digest}}}\n"),
    );
    let path = "modules/extra/plans/correct-address.rhai";
    let check = |plan: &str| {
        query(
            &[
                ("registry.yaml", &project),
                ("modules/extra/module.yaml", &module),
                (path, plan),
            ],
            "definition",
            path,
            plan.find("postal-code").unwrap(),
        )
    };
    assert_eq!(check(PLAN)["target"]["kind"], "action-input");
    let wrong = check(&format!("{PLAN}\n"));
    assert!(wrong["target"].is_null(), "{wrong}");
    assert_eq!(wrong["coverage"]["status"], "unavailable");
}

#[test]
fn correction_plan_destination_is_the_declared_input_effect_refusal_or_record_field() {
    let action = PROJECT.find("  correct-address:").unwrap();
    for (site, kind, owner, name, after) in [
        (
            "[\"postal-code\"]",
            "action-input",
            "correct-address",
            "postal-code",
            action,
        ),
        (
            "id: \"facility-address\"",
            "action-effect",
            "correct-address",
            "facility-address",
            action,
        ),
        (
            "code: \"invalid-postal-code\"",
            "action-refusal",
            "correct-address",
            "invalid-postal-code",
            action,
        ),
        (
            "\"postal-code\": postal_code",
            "field",
            "facility",
            "postal-code",
            0,
        ),
    ] {
        let start = PLAN.find(site).unwrap() + site.find(name).unwrap();
        let reply = ask(PROJECT, PLAN, "definition", start + 1);
        let target = &reply["target"];
        assert_eq!(target["kind"], kind, "{reply}");
        assert_eq!(target["container"], owner);
        assert_eq!(target["key"], name);
        let key = if kind == "action-refusal" {
            "code"
        } else {
            "id"
        };
        let declaration = format!("- {key}: {name}");
        let declared =
            after + PROJECT[after..].find(&declaration).unwrap() + declaration.find(name).unwrap();
        let range = json!({"start": position(PROJECT, declared), "end": position(PROJECT, declared + name.len())});
        assert_eq!(reply["locations"][0]["range"], range);
        assert_eq!(reply["locations"][0]["file"], "registry.yaml");
        let uses = query(
            &[("registry.yaml", PROJECT), (SCRIPT, PLAN)],
            "references",
            "registry.yaml",
            declared + 1,
        );
        assert!(
            uses["locations"].as_array().unwrap().iter().any(|item| {
                item["file"] == SCRIPT
                    && item["range"]["start"] == position(PLAN, start)
                    && item["target"] == *target
            }),
            "{uses}"
        );
        let alternatives = ask(PROJECT, PLAN, "completion", start);
        assert!(
            alternatives["completions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edit| { edit["target"] == *target && edit["insertText"] == name }),
            "{alternatives}"
        );
    }
}

#[test]
fn quoted_completion_edits_only_the_input_contents_in_utf16() {
    let source = PLAN
        .replace("let postal_code", "/* 📦 */ let postal_code")
        .replacen("[\"postal-code\"]", "[\"post\"]", 1)
        .replace('\n', "\r\n");
    let start = source.find("post\"").unwrap();
    let result = ask(PROJECT, &source, "completion", start + 4);
    let edit = &result["completions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["label"] == "postal-code")
        .unwrap();
    assert_eq!(
        edit["range"],
        json!({"start":position(&source,start),"end":position(&source,start+4)})
    );
    assert_eq!(edit["insertText"], "postal-code");
    assert_eq!(edit["target"]["kind"], "action-input");
    let facts = &result["facts"][0];
    let helpers = facts["helpers"].as_array().unwrap();
    assert!(helpers.contains(&json!("join")));
    for absent in ["transform", "derive", "sleep", "today", "evidence::resolve"] {
        assert!(!helpers.contains(&json!(absent)));
    }
    let source = source.replace("[\"post\"]", "[]");
    let at = source.find("[]").unwrap() + 1;
    let result = ask(PROJECT, &source, "completion", at);
    assert!(
        result["completions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["insertText"] == "\"postal-code\""
                && item["range"]
                    == json!({"start":position(&source,at),"end":position(&source,at)})),
        "{result}"
    );
}

#[test]
fn shared_computed_and_unbound_uses_do_not_choose_a_caller() {
    let at = PLAN.find("postal-code").unwrap();
    let shared = PROJECT.replacen(
        "  deactivate-facility:",
        &format!(
            "{}  deactivate-facility:",
            PROJECT[PROJECT.find("  correct-address:").unwrap()
                ..PROJECT.find("  deactivate-facility:").unwrap()]
                .replacen("correct-address:", "review-address:", 1)
                .replace(
                    "facility, address-line, city, postal-code",
                    "facility, postal-code"
                )
        ),
        1,
    );
    let reply = ask(&shared, PLAN, "definition", at);
    assert_eq!(reply["coverage"]["status"], "ambiguous", "{reply}");
    assert!(reply["target"].is_null() && reply["locations"] == json!([]));
    let reply = ask(&shared, PLAN, "completion", at);
    let edits = reply["completions"].as_array().unwrap();
    assert!(edits.iter().any(|edit| edit["label"] == "postal-code"));
    assert!(edits
        .iter()
        .all(|edit| edit["target"].is_null() && edit["label"] != "city"));
    let computed = PLAN.replacen("[\"postal-code\"]", "[\"postal-code\" + suffix]", 1);
    let reply = ask(PROJECT, &computed, "definition", at);
    assert_eq!(reply["coverage"]["status"], "partial", "{reply}");
    assert!(reply["target"].is_null() && reply["locations"] == json!([]));
    for path in ["../plans/correct-address.rhai", "plans/another.rhai"] {
        let reply = ask(&PROJECT.replace(SCRIPT, path), PLAN, "completion", at);
        assert_eq!(reply["completions"], json!([]));
        assert_eq!(reply["facts"], json!([]));
    }
}

#[test]
fn compile_only_findings_identify_direct_return_sites_and_omit_raw_values() {
    let draft = PLAN
        .replace("facility-address", "unknown-effect")
        .replace("invalid-postal-code", "unknown-refusal");
    let answer = ask(PROJECT, &draft, "diagnostics", 0);
    for (name, code) in [
        (
            "unknown-effect",
            "breg.action.plan-literal-effect-undeclared",
        ),
        (
            "unknown-refusal",
            "breg.action.plan-literal-refusal-undeclared",
        ),
    ] {
        let offset = draft.find(name).unwrap();
        let range =
            json!({"start":position(&draft,offset),"end":position(&draft,offset+name.len())});
        assert!(
            answer["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| { d["code"] == code && d["file"] == SCRIPT && d["range"] == range }),
            "{answer}"
        );
        assert!(!answer.to_string().contains(name));
    }
}

#[test]
fn direct_references_survive_a_throw_and_never_follow_a_comment_or_an_unrelated_string() {
    let body = r#"throw "top-level";
fn plan(ctx) {
    throw "entry point";
    // ctx.inputs["postal-code"]
    let unrelated = "postal-code";
    #{effects: [#{id:"facility-address",set:#{"city":ctx.inputs.city}}]}
}"#;
    for (byte, _) in body.match_indices("postal-code") {
        let result = ask(PROJECT, body, "definition", byte);
        assert!(result["target"].is_null());
    }
    let result = ask(PROJECT, body, "hover", body.rfind("city").unwrap());
    assert_eq!(result["target"]["kind"], "action-input");
    assert_eq!(result["target"]["key"], "city");
}

#[test]
fn saved_project_and_snapshot_resolve_the_same_declared_input() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("plans")).unwrap();
    std::fs::write(directory.path().join("registry.yaml"), PROJECT).unwrap();
    std::fs::write(directory.path().join(SCRIPT), PLAN).unwrap();
    let at = PLAN.find("postal-code").unwrap();
    let mut cursor = position(PLAN, at);
    cursor["file"] = json!(SCRIPT);
    cursor["version"] = json!(0);
    let request = json!({
        "protocol":"registry-authoring/v1","scope":"local","operation":"definition","position":cursor
    });
    let mut process = Command::new(env!("CARGO_BIN_EXE_registry-language-server"))
        .arg("--authoring-query")
        .arg("registry.yaml")
        .current_dir(directory.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let saved: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(saved["basis"], "saved");
    assert_eq!(saved["target"]["kind"], "action-input", "{saved}");
    let editing = ask(PROJECT, PLAN, "definition", at);
    assert_eq!(saved["target"], editing["target"]);
    assert_eq!(saved["locations"], editing["locations"]);
}

#[test]
fn only_optional_patch_fields_can_be_cleared() {
    let source = r#"fn plan(ctx){#{effects:[#{id:"facility-address",clear:[""]}]}}"#;
    let at = source.find("\"\"").unwrap() + 1;
    let result = ask(PROJECT, source, "completion", at);
    assert_eq!(result["completions"], json!([]), "{result}");
    let optional = PROJECT.replacen(
        "typeRef: city\n        required: true",
        "typeRef: city\n        required: false",
        1,
    );
    let result = ask(&optional, source, "completion", at);
    let edits = result["completions"].as_array().unwrap();
    assert_eq!(edits.len(), 1, "{result}");
    assert_eq!(edits[0]["label"], "city");
    assert_eq!(edits[0]["target"]["container"], "facility");
}

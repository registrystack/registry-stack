// SPDX-License-Identifier: Apache-2.0
//! Compare the values a step sends with the owner's exported templates.
use serde_json::{json, Value};
use std::{path::Path, process::Command};

const PROJECT: &str = "../../products/flow/examples/issuance";

fn text(maximum: u32) -> Value {
    json!({"type":"string","minLength":1,"maxLength":maximum})
}

fn schema(properties: Value) -> Value {
    let required: Vec<_> = properties.as_object().unwrap().keys().cloned().collect();
    json!({"type":"object","additionalProperties":false,
        "properties":properties,"required":required})
}

fn template(id: &str, version: &str, properties: Value) -> Value {
    json!({"id":id,"version":version,"locales":["en"],"dataSchema":schema(properties)})
}

/// Exports that match the two document steps and the message step.
fn owners() -> [Value; 2] {
    let holder = text(64);
    [
        json!({"apiVersion":"id.registrystack.org/formats/document-generation/template-contracts/v1",
            "kind":"DocumentGenerationTemplateContracts","templates":[
                template("letter", "2", json!({"holder":holder,"registrationNumber":holder})),
                template("licence-pdf", "1", json!({"holder":holder,"registrationNumber":holder,
                    "currentExpiry":{"type":"string","format":"date"}}))]}),
        json!({"apiVersion":"id.registrystack.org/formats/notifications/template-contracts/v1",
            "kind":"NotificationsTemplateContracts","templates":[
                template("ready", "1", json!({"document":text(512)}))]}),
    ]
}

fn check(exports: &[Value], more: &[&str]) -> (Option<i32>, Value) {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_flow"));
    command
        .args(["check", PROJECT, "--format", "json"])
        .args(more);
    for (i, export) in exports.iter().enumerate() {
        let path = dir.path().join(format!("{i}.json"));
        std::fs::write(&path, export.to_string()).unwrap();
        command.arg("--template-contracts").arg(path);
    }
    let result = command.output().unwrap();
    assert!(result.stderr.is_empty());
    let body = serde_json::from_slice(&result.stdout).unwrap();
    (result.status.code(), body)
}

fn finding(body: &Value) -> (&str, &str, &str) {
    // The report also holds the advice on the register action of this project.
    let all: Vec<_> = body["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| !d["code"].as_str().unwrap().starts_with("flow.action."))
        .collect();
    assert_eq!(all.len(), 1, "{all:?}");
    let text = |key: &str| all[0][key].as_str().unwrap();
    (text("code"), text("path"), text("message"))
}

#[test]
fn a_person_reads_which_results_of_the_register_have_no_path() {
    let (exit, body) = check(&[], &["--deny-warnings"]);
    assert_eq!(exit, Some(0), "advice is no reason to refuse a project");
    let advice = body["diagnostics"].as_array().unwrap();
    assert_eq!(advice.len(), 2);
    for (found, result) in advice.iter().zip(["refused", "conflict"]) {
        assert_eq!(
            found["code"],
            format!("flow.action.{result}-without-path").as_str()
        );
        assert_eq!(found["severity"], "warning");
        assert_eq!(found["path"], "/renew");
        assert_eq!(
            found["source"]["file"],
            format!("{PROJECT}/processes/service.bpmn").as_str()
        );
        assert_eq!(found["source"]["line"], 31);
    }
}

#[test]
fn matching_templates_pass_and_the_report_names_what_was_compared() {
    let (exit, body) = check(&owners(), &["--deny-warnings"]);
    assert_eq!(exit, Some(0), "{}", body["diagnostics"]);
    let compared = body["templateContracts"]["compared"].as_array().unwrap();
    assert_eq!(compared.len(), 2);
    assert_eq!(body["templateContracts"]["notCompared"], json!([]));
    // One owner alone leaves the other step unchecked, and the report says so.
    let (exit, body) = check(&owners()[..1], &[]);
    assert_eq!(exit, Some(0));
    assert_eq!(
        body["templateContracts"]["notCompared"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Without the option the report has no such claim.
    let (exit, body) = check(&[], &[]);
    assert_eq!(exit, Some(0));
    assert!(body.get("templateContracts").is_none());
}

#[test]
fn a_value_that_the_template_would_refuse_fails_the_check() {
    let with = |at: &str, value: Value| {
        let mut exports = owners();
        let (parent, key) = at.rsplit_once('/').unwrap();
        exports[0]["templates"][0]["dataSchema"]
            .pointer_mut(parent)
            .unwrap()[key] = value;
        check(&exports, &[])
    };
    for (at, value, words) in [
        ("/properties/holder", text(60), "at most 60"),
        (
            "/properties/holder",
            json!({"type":"string","minLength":4}),
            "at least 4",
        ),
        (
            "/properties/holder",
            json!({"type":"integer"}),
            "JSON type string",
        ),
        (
            "/properties/holder",
            json!({"enum":["first"]}),
            "a fixed list",
        ),
        // The step sends two values, so no name can supply a third.
        (
            "/required",
            json!(["holder", "registrationNumber", "signatory"]),
            "requires signatory",
        ),
        ("/properties", json!({"holder":text(64)}), "does not accept"),
    ] {
        let (exit, body) = with(at, value);
        assert_eq!(exit, Some(1), "{words}");
        let errors: Vec<_> = body["diagnostics"].as_array().unwrap().iter().collect();
        assert!(
            errors.iter().any(|d| d["code"] == "flow.template.mismatch"
                && d["severity"] == "error"
                && d["path"].as_str().unwrap().starts_with("/operations/")
                && d["message"].as_str().unwrap().contains(words)),
            "{words}: {errors:?}"
        );
    }
}

#[test]
fn a_name_that_only_an_installation_can_connect_is_a_warning() {
    let mut exports = owners();
    exports[1]["templates"][0]["dataSchema"] = schema(json!({"attachment":text(512)}));
    let (exit, body) = check(&exports, &[]);
    assert_eq!(exit, Some(0));
    let (code, _, message) = finding(&body);
    assert_eq!(code, "flow.template.renamed");
    assert!(message.contains("document") && message.contains("attachment"));
    assert_eq!(body["ok"], true);
    let (exit, body) = check(&exports, &["--deny-warnings"]);
    assert_eq!(exit, Some(1));
    assert_eq!(body["ok"], false);
}

#[test]
fn an_unknown_template_version_or_locale_fails_the_check() {
    for (member, value, code) in [
        ("version", json!("2"), "flow.template.unknown"),
        ("locales", json!(["fr"]), "flow.template.unknown-locale"),
    ] {
        let mut exports = owners();
        exports[1]["templates"][0][member] = value;
        let (exit, body) = check(&exports, &[]);
        assert_eq!(exit, Some(1));
        assert_eq!(finding(&body).0, code);
    }
}

#[test]
fn an_export_that_cannot_be_trusted_compares_nothing() {
    let [documents, messages] = owners();
    let mut other = documents.clone();
    other["templates"][0]["locales"] = json!(["fr"]);
    let (exit, body) = check(&[documents, other], &[]);
    assert_eq!(exit, Some(1));
    assert_eq!(finding(&body).0, "flow.template.ambiguous");
    assert!(body.get("templateContracts").is_none());

    let mut unknown = messages;
    unknown["kind"] = json!("SomethingElse");
    let (exit, body) = check(&[unknown], &[]);
    assert_eq!(exit, Some(1));
    assert_eq!(finding(&body).0, "flow.template.export-unreadable");

    let missing = Path::new("no-such-export.json");
    let result = Command::new(env!("CARGO_BIN_EXE_flow"))
        .args(["check", PROJECT, "--format", "json", "--template-contracts"])
        .arg(missing)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(3));
}

/// An export is data that a tool wrote, not a file that an author wrote.
#[test]
fn an_export_can_hold_many_large_templates_and_any_text() {
    let mut exports = owners();
    let templates = exports[1]["templates"].as_array_mut().unwrap();
    for i in 0..30 {
        let mut other = template(&format!("other-{i}"), "1", json!({"name": text(60)}));
        other["dataSchema"]["description"] =
            json!(format!("Shown as ${{name}}. {}", "x".repeat(60_000)));
        templates.push(other);
    }
    let (exit, body) = check(&exports, &["--deny-warnings"]);
    assert_eq!(exit, Some(0), "{}", body["diagnostics"]);

    exports[1]["templates"][1]["dataSchema"]["description"] = json!("x".repeat(33 * 1024 * 1024));
    let (exit, body) = check(&exports, &[]);
    assert_eq!(exit, Some(1));
    assert_eq!(finding(&body).0, "flow.template.export-too-large");
    assert!(body.get("templateContracts").is_none());
}

#[test]
fn a_schema_that_is_put_together_from_others_is_not_called_compared() {
    let whole = schema(json!({"document": {"type": "integer"}}));
    for data_schema in [
        json!({"$ref": "#/$defs/values", "$defs": {"values": whole}}),
        json!({"allOf": [whole]}),
        json!({"anyOf": [whole]}),
        json!({"oneOf": [whole]}),
        schema(json!({"document": {"$ref": "#/$defs/number"}})),
    ] {
        let mut exports = owners();
        exports[1]["templates"][0]["dataSchema"] = data_schema.clone();
        let (exit, body) = check(&exports, &[]);
        assert_eq!(exit, Some(0), "{data_schema}: {}", body["diagnostics"]);
        let steps = &body["templateContracts"];
        assert_eq!(
            steps["notCompared"],
            json!(["outbox.deliver"]),
            "{data_schema}"
        );
        assert_eq!(steps["compared"], json!(["press.compose"]), "{data_schema}");
    }
}

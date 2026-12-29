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
    let all = body["diagnostics"].as_array().unwrap();
    assert_eq!(all.len(), 1, "{all:?}");
    let text = |key: &str| all[0][key].as_str().unwrap();
    (text("code"), text("path"), text("message"))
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
    for (member, value) in [("version", json!("2")), ("locales", json!(["fr"]))] {
        let mut exports = owners();
        exports[1]["templates"][0][member] = value;
        let (exit, body) = check(&exports, &[]);
        assert_eq!(exit, Some(1));
        assert_eq!(finding(&body).0, "flow.template.unknown");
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
    assert_eq!(check(&[unknown], &[]).0, Some(1));

    let missing = Path::new("no-such-export.json");
    let result = Command::new(env!("CARGO_BIN_EXE_flow"))
        .args(["check", PROJECT, "--format", "json", "--template-contracts"])
        .arg(missing)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(3));
}

// SPDX-License-Identifier: Apache-2.0
//! The message about a correction, checked and rehearsed without a service.
use registry_coordinator::{definition::Definition, scenarios};
use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

const FIXED: &str = "The office gave no reason.";
const NOTICE: &str = r#"      notice:
        operation: notify
        withoutReason: The office gave no reason.
        input:
          type: fields
          fields:
            senderProfile: {type: literal, value: transactional}
            to: {type: literal, value: {email: permits@example.invalid}}
            template: {type: literal, value: {id: application-correction-asked, version: '1'}}
            locale: {type: literal, value: en}
            data:
              type: fields
              fields:
                reason: {type: step, step: await-review, path: /publicReason}
"#;
const REASON_TEXT: &str = "        withoutReason: The office gave no reason.\n";

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/revise-application")
}

/// The example with `notice` on its wait for the corrected application.
fn load(notice: &str) -> registry_coordinator::Result<Definition> {
    let copy = tempfile::tempdir().unwrap();
    for file in ["functions.rhai", "procedure.bpmn"] {
        fs::copy(project().join(file), copy.path().join(file)).unwrap();
    }
    let yaml = fs::read_to_string(project().join("workflow.yaml")).unwrap();
    let field = "      submittedAtField: submittedAt\n";
    assert_eq!(yaml.matches(field).count(), 1);
    fs::write(
        copy.path().join("workflow.yaml"),
        yaml.replace(field, &format!("{field}{notice}")),
    )
    .unwrap();
    Definition::load(copy.path())
}

fn changed(from: &str, to: &str) -> String {
    assert_eq!(NOTICE.matches(from).count(), 1, "{from:?}");
    NOTICE.replace(from, to)
}

#[test]
fn a_notice_is_part_of_the_behavior_and_its_text_stays_out_of_the_explanation() {
    let without = load("").unwrap();
    assert_eq!(
        without.digest,
        Definition::load(&project()).unwrap().digest,
        "a procedure without a notice keeps its revision"
    );
    assert!(!without.snapshot().unwrap().contains("\"notice\""));

    let with = load(NOTICE).unwrap();
    assert_ne!(with.digest, without.digest);
    let explained = with.explain().unwrap()["correctionWindows"]["read-application"].clone();
    assert_eq!(explained["notice"]["call"]["connection"], "notices");
    assert_eq!(explained["notice"]["withoutReason"], FIXED);
    assert!(explained["notice"].get("input").is_none(), "{explained}");

    let restored = Definition::from_snapshot(&with.snapshot().unwrap()).unwrap();
    assert_eq!(restored.digest, with.digest);
}

#[test]
fn the_reason_needs_a_text_for_a_decision_without_one() {
    let base = "/workflow/bindings/await-revision/notice";
    let unread = changed("path: /publicReason", "path: /subject/version");
    let whole = changed(", path: /publicReason", "");
    let long = format!("        withoutReason: {}\n", "x".repeat(2001));
    for (notice, member) in [
        (NOTICE.replace(REASON_TEXT, ""), "input"),
        (whole.replace(REASON_TEXT, ""), "input"),
        (unread.clone(), "withoutReason"),
        (changed(REASON_TEXT, &long), "withoutReason"),
        (
            changed(REASON_TEXT, "        withoutReason: '  '\n"),
            "withoutReason",
        ),
        (
            changed(
                REASON_TEXT,
                &format!("{REASON_TEXT}        reasonRequired: true\n"),
            ),
            "reasonRequired",
        ),
        (
            changed("operation: notify", "operation: request-review"),
            "operation",
        ),
        // The reviewer's private reason is no member of a decision.
        (
            changed("path: /publicReason", "path: /reason").replace(REASON_TEXT, ""),
            "input/fields/data/fields/reason/path",
        ),
        // A message can read only what every request for a correction has.
        (
            changed("step: await-review, path: /publicReason", "step: notify")
                .replace(REASON_TEXT, ""),
            "input/fields/data/fields/reason",
        ),
    ] {
        let error = load(&notice).err().expect(member);
        assert_eq!(
            error.field.as_deref(),
            Some(format!("{base}/{member}").as_str()),
            "{error}"
        );
    }
    load(&unread.replace(REASON_TEXT, "")).unwrap();
    load(&changed(REASON_TEXT, "        reasonRequired: true\n")).unwrap();
}

fn fixture() -> Value {
    let mut case = Reader::new("fixture.yaml")
        .scan(&fs::read(project().join("fixtures/correct-twice.yaml")).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    let receipt = case["replies"]["notify"][0].clone();
    case["replies"]["await-revision"] = json!([receipt, receipt]);
    case["waits"]["await-review"]["values"][0]["publicReason"] =
        json!("The house number is missing.");
    let message = |reason: &str| {
        json!({"step":"await-revision","connection":"notices","input":{
            "senderProfile":"transactional","to":{"email":"permits@example.invalid"},
            "template":{"id":"application-correction-asked","version":"1"},"locale":"en",
            "data":{"reason":reason}
        }})
    };
    let last = case["expect"]["messages"][0].clone();
    case["expect"]["messages"] = json!([
        message("The house number is missing."),
        message(FIXED),
        last
    ]);
    case
}

fn run(definition: &Definition, case: &Value) -> registry_coordinator::Result<Value> {
    let cases = scenarios::decode(&case.to_string(), "fixture.yaml")?;
    Ok(json!(scenarios::run(definition, &cases.cases[0])?))
}

#[test]
fn a_rehearsal_shows_each_message_with_its_own_reason() {
    let definition = load(NOTICE).unwrap();
    let report = run(&definition, &fixture()).unwrap();
    let sent: Vec<_> = report["reminders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|sent| json!([sent["step"], sent["visit"], sent["status"]]))
        .collect();
    assert_eq!(
        sent,
        [
            json!(["await-revision", 1, "accepted"]),
            json!(["await-revision", 2, "accepted"])
        ]
    );
    assert!(!report.to_string().contains("house number"));

    // A message that is refused changes nothing about the case.
    let mut refused = fixture();
    refused["replies"]["await-revision"][0] = json!({"type":"refused","code":"product-refused"});
    let report = run(&definition, &refused).unwrap();
    assert_eq!(report["reminders"][0]["status"], "refused");
    assert_eq!(report["outcome"], "approved");
}

#[test]
fn a_rehearsal_asks_for_the_reply_and_for_a_required_reason() {
    let definition = load(NOTICE).unwrap();
    let mut silent = fixture();
    silent["replies"]
        .as_object_mut()
        .unwrap()
        .remove("await-revision");
    let error = run(&definition, &silent).unwrap_err();
    assert!(error.code.ends_with("scenario.reminder-reply"), "{error}");

    let required = load(&changed(REASON_TEXT, "        reasonRequired: true\n")).unwrap();
    let error = run(&required, &fixture()).unwrap_err();
    assert!(error.code.ends_with("mapping.path"), "{error}");
}

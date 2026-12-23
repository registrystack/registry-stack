// SPDX-License-Identifier: Apache-2.0
//! A finish step may say what the ending means for the person whose case it
//! is. A version keeps that, and a version without it stays what it was.
use registry_coordinator::definition::Definition;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, process::Command};

/// The revision of `project(None)` from builds that did not know a meaning.
const WITHOUT: &str = "sha256:f42334ff52dce22977bc8c1a6356e378a26ab52c43db5d52e3678a484700c373";

fn project(meaning: Option<&str>) -> Value {
    let mut project = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": "ending-meaning", "version": "1"},
        "workflow": {
            "input": {
                "type": "object",
                "additionalProperties": false,
                "required": ["decision"],
                "properties": {"decision": {"type": "string", "enum": ["approved", "rejected"]}}
            },
            "deadlineSeconds": 60,
            "start": "route",
            "steps": {
                "route": {
                    "type": "choose",
                    "choose": {"type": "input", "path": "/decision"},
                    "cases": {"approved": "approved", "rejected": "rejected"}
                },
                "approved": {"type": "finish", "outcome": "approved"},
                "rejected": {"type": "finish", "outcome": "rejected"}
            },
            "outcomes": {"approved": {"type": "null"}, "rejected": {"type": "null"}}
        }
    });
    if let Some(meaning) = meaning {
        project["workflow"]["steps"]["rejected"]["meaning"] = json!(meaning);
    }
    project
}

fn load(project: &Value) -> registry_coordinator::Result<Definition> {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
    Definition::load(root.path())
}

fn explained(definition: &Definition, id: &str) -> Value {
    let explain = definition.explain().unwrap();
    let steps = explain["steps"].as_array().unwrap();
    steps.iter().find(|step| step["id"] == id).unwrap().clone()
}

#[test]
fn a_version_without_a_meaning_keeps_its_revision_and_states_nothing() {
    let definition = load(&project(None)).unwrap();
    assert_eq!(definition.digest, WITHOUT);
    let snapshot = definition.snapshot().unwrap();
    assert!(!snapshot.contains("\"meaning\""), "{snapshot}");
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(restored.digest, WITHOUT);
    assert!(explained(&restored, "rejected").get("meaning").is_none());
}

#[test]
fn a_version_carries_each_meaning_and_has_a_revision_of_its_own() {
    let mut revisions = BTreeMap::from([(WITHOUT.to_owned(), "")]);
    for meaning in ["granted", "refused", "closed-without-decision", "other"] {
        let definition = load(&project(Some(meaning))).unwrap();
        let snapshot = definition.snapshot().unwrap();
        let restored = Definition::from_snapshot(&snapshot).unwrap();
        assert_eq!(restored.digest, definition.digest);
        assert_eq!(explained(&restored, "rejected")["meaning"], meaning);
        assert!(explained(&restored, "approved").get("meaning").is_none());
        // It is a label. The route is chosen as before.
        let choice = |definition: &Definition| {
            let input = json!({"decision": "rejected"});
            definition.evaluate("route", &input, &BTreeMap::new())
        };
        assert_eq!(choice(&restored).unwrap(), "rejected");
        let twice = revisions.insert(definition.digest.clone(), meaning);
        assert_eq!(twice, None, "{meaning}");
    }
}

#[test]
fn only_the_four_meanings_are_accepted() {
    for wrong in ["Refused", "closed", ""] {
        assert!(load(&project(Some(wrong))).is_err(), "{wrong}");
    }
    let mut misplaced = project(None);
    misplaced["workflow"]["steps"]["route"]["meaning"] = json!("refused");
    assert!(load(&misplaced).is_err());
}

#[test]
fn a_person_reads_the_meaning_in_the_explanation() {
    let root = tempfile::tempdir().unwrap();
    let source = project(Some("closed-without-decision")).to_string();
    fs::write(root.path().join("workflow.yaml"), source).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
    let output = command.arg("explain").arg(root.path()).output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("rejected: finish rejected, meaning Closed without a decision\n"),
        "{text}"
    );
    assert!(text.contains("approved: finish approved\n"), "{text}");
}

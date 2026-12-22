// SPDX-License-Identifier: Apache-2.0
//! A linked activity must preserve both the producer and the successful path.
use registry_coordinator::{
    definition::Definition,
    scenarios::{self, Wait},
};
use serde_json::json;
use std::{fs, path::Path};

fn copy(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let out = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &out);
        } else {
            fs::copy(entry.path(), out).unwrap();
        }
    }
}

fn project() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    copy(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/seed-certification"),
        temp.path(),
    );
    temp
}

fn edit(path: &Path, before: &str, after: &str) {
    let old = fs::read_to_string(path).unwrap();
    assert!(old.contains(before), "{before}");
    fs::write(path, old.replacen(before, after, 1)).unwrap();
}

#[test]
fn duplicate_elements_and_malformed_release_pins_point_to_the_written_value() {
    for (before, after, path, code) in [
        (
            "await-laboratory, laboratory-state",
            "await-laboratory, await-laboratory",
            "elements/2",
            "config.duplicate-item",
        ),
        (
            "id: seed-lab",
            "id: ../seed-lab",
            "pack/id",
            "config.invalid-value",
        ),
        (
            "digest: sha256:",
            "digest: SHA256:",
            "pack/digest",
            "config.invalid-value",
        ),
    ] {
        let dir = project();
        edit(&dir.path().join("workflow.yaml"), before, after);
        let error = Definition::load(dir.path())
            .err()
            .expect("invalid activity");
        let pointer = format!("/workflow/activities/cleaning-check/{path}");
        assert!(
            error.diagnostics.iter().any(|d| d.code == code
                && d.path == pointer
                && d.source
                    .as_ref()
                    .is_some_and(|source| source.line.is_some() && source.column.is_some())),
            "{error}"
        );
    }
}

#[cfg(feature = "schema")]
#[test]
fn activity_schema_enforces_local_pins_and_unique_members() {
    let schema: serde_json::Value =
        serde_json::from_str(&registry_coordinator::authoring::project_schema().unwrap()).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let source = fs::read(project().path().join("workflow.yaml")).unwrap();
    let document = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(&source)
        .unwrap()
        .unwrap()
        .to_json_value();
    assert!(validator.is_valid(&document));
    for (pointer, invalid) in [
        ("/elements/2", "await-laboratory"),
        ("/pack/id", "../seed-lab"),
        ("/pack/digest", "sha256:short"),
    ] {
        let mut changed = document.clone();
        *changed["workflow"]["activities"]["cleaning-check"]
            .pointer_mut(pointer)
            .unwrap() = json!(invalid);
        assert!(!validator.is_valid(&changed), "{pointer}");
    }
    assert_eq!(schema["$defs"]["Cutoff"]["x-registry-member-names"], true);
}

#[test]
fn an_inactive_release_can_be_retained_but_never_supplies_the_selected_definition() {
    let dir = project();
    let releases = dir.path().join("packs/example-seed-network/seed-lab");
    let retained = releases.join("1.0.1");
    let before = Definition::load(dir.path()).unwrap().snapshot().unwrap();
    copy(&releases.join("1.0.0"), &retained);
    edit(
        &retained.join("pack.yaml"),
        "version: \"1.0.0\"",
        "version: \"1.0.1\"",
    );
    let check = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["--format", "json", "check", "--deny-warnings"])
            .arg(dir.path())
            .output()
            .unwrap()
    };
    assert!(check().status.success());
    assert_eq!(
        Definition::load(dir.path()).unwrap().snapshot().unwrap(),
        before
    );
    fs::write(retained.join("unrelated.yaml"), "ignored: false").unwrap();
    let stray = check();
    assert!(!stray.status.success());
    assert!(String::from_utf8_lossy(&stray.stdout).contains("coordinator.project.unread-directory"));
}

#[test]
fn reminder_explains_the_mapping_without_releasing_its_literal_destination() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision");
    let definition = Definition::load(&dir).unwrap();
    let report = definition.explain().unwrap();
    let steps = &report["presentation"]["steps"];
    assert!(steps["request-review"]["procedure"]
        .get("reminder")
        .is_none());
    let notice = &steps["await-review"]["procedure"]["reminder"];
    assert_eq!(notice["seconds"], 604800);
    assert_eq!(notice["recipient"], "notices");
    assert_eq!(notice["operation"], "remind-office");
    for field in ["to.email", "template.id", "template.version"] {
        assert!(
            notice["fields"].as_array().unwrap().contains(&json!(field)),
            "{field}"
        );
    }
    assert!(!report.to_string().contains("permits@example.invalid"));
    assert!(definition
        .snapshot()
        .unwrap()
        .contains("permits@example.invalid"));
}

#[test]
fn the_checker_explains_a_linked_activity_and_the_package_does_not_need_the_publisher() {
    let dir = project();
    let flow = Definition::load(dir.path()).unwrap();
    let snapshot = flow.snapshot().unwrap();
    let proof = flow.explain().unwrap();
    let group = &proof["presentation"]["steps"]["read-laboratory"]["procedure"]["group"];
    assert_eq!(group["kind"], "check-report");
    assert_eq!(group["pack"]["id"], "seed-lab");
    assert_eq!(group["elements"].as_array().unwrap().len(), 4);
    assert_eq!(group["outputs"]["passed-tests"]["onExit"], "satisfactory");
    fs::rename(dir.path().join("packs"), dir.path().join("elsewhere")).unwrap();
    assert!(Definition::load(dir.path()).is_err());
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(restored.digest, flow.digest);
    assert_eq!(
        restored.explain().unwrap()["presentation"],
        proof["presentation"]
    );
}

#[test]
fn a_passing_fixture_cannot_justify_a_missing_proof_on_another_route() {
    let dir = project();
    let xml = dir.path().join("procedure.bpmn");
    edit(&xml, "<bpmn:incoming>Flow_22</bpmn:incoming>", "");
    edit(
        &xml,
        "<bpmn:incoming>Flow_21</bpmn:incoming>",
        "<bpmn:incoming>Flow_21</bpmn:incoming><bpmn:incoming>Flow_22</bpmn:incoming>",
    );
    edit(
        &xml,
        r#"sourceRef="laboratory-finding" targetRef="stopped""#,
        r#"sourceRef="laboratory-finding" targetRef="read-review""#,
    );
    let error = Definition::load(dir.path())
        .err()
        .expect("an adverse finding cannot reach the recommendation");
    assert!(error.code.contains("activity"), "{error}");
}

#[test]
fn the_query_cannot_select_a_different_lot_even_if_the_reply_agrees() {
    let dir = project();
    edit(
        &dir.path().join("workflow.yaml"),
        "lot: {type: step, step: await-assignment, path: /result/lot}",
        "lot: {type: literal, value: lot-7}",
    );
    let error = Definition::load(dir.path())
        .err()
        .expect("the producer is required");
    assert!(error.code.contains("activity"), "{error}");
}

#[test]
fn a_new_request_must_reject_an_earlier_assignment_of_the_same_lot() {
    let dir = project();
    let flow = Definition::load(dir.path()).unwrap();
    let mut fixture = scenarios::load(&dir.path().join("fixtures/certified.yaml")).unwrap();
    let case = &mut fixture.cases[0];
    scenarios::run(&flow, case).unwrap();
    let Wait::Observations { responses } = case.waits.get_mut("await-laboratory").unwrap() else {
        panic!()
    };
    responses.last_mut().unwrap()["body"]["assignment"] = json!("old-assignment");
    let error = scenarios::run(&flow, case).err().expect("stale proof");
    assert!(error.code.ends_with("wait-observation"), "{error}");
}

#[test]
fn a_placement_cannot_query_a_report_other_than_the_one_in_the_release() {
    let dir = project();
    edit(
        &dir.path().join("workflow.yaml"),
        "value: laboratory}",
        "value: other-report}",
    );
    let error = Definition::load(dir.path()).err().expect("another report");
    assert!(error.code.ends_with("procedure.activity"), "{error}");
}

#[test]
fn the_host_checks_report_identity_even_if_the_local_interpreter_does_not() {
    let dir = project();
    let functions = dir.path().join("functions.rhai");
    edit(&functions, "if body.application != query.application || body.revision != query.revision || body.report != query.report", "if false");
    edit(&functions, "if body.lot != query.lot", "if false");
    let flow = Definition::load(dir.path()).unwrap();
    let fixture = dir.path().join("fixtures/certified.yaml");
    for key in ["application", "revision", "report", "lot"] {
        let mut examples = scenarios::load(&fixture).unwrap();
        let case = &mut examples.cases[0];
        scenarios::run(&flow, case).unwrap();
        let Wait::Observations { responses } = case.waits.get_mut("await-laboratory").unwrap()
        else {
            panic!()
        };
        responses.last_mut().unwrap()["body"][key] = json!("another");
        let error = scenarios::run(&flow, case).err().expect(key);
        assert!(error.code.ends_with("wait-observation"), "{error}");
    }
}

#[test]
fn a_private_assignment_cannot_be_sent_in_the_report_path() {
    let dir = project();
    let path = dir.path().join("workflow.yaml");
    let bytes = fs::read_to_string(&path).unwrap();
    let (head, report) = bytes.split_once("    read-laboratory:\n").unwrap();
    let changed = report.replacen(
        "path: {type: literal, value: seed/reports}",
        "path: {type: step, step: await-assignment, path: /result/assignment}",
        1,
    );
    assert_ne!(report, changed);
    fs::write(&path, format!("{head}    read-laboratory:\n{changed}")).unwrap();
    let error = Definition::load(dir.path())
        .err()
        .expect("private data in path");
    assert!(error.code.ends_with("procedure.activity"), "{error}");
}

#[test]
fn a_required_review_cannot_be_substituted_by_a_literal() {
    let dir = project();
    edit(
        &dir.path().join("workflow.yaml"),
        "review: {type: step, step: await-review, path: /result/review}",
        "review: {type: literal, value: review-8}",
    );
    let error = Definition::load(dir.path())
        .err()
        .expect("require the recommended review");
    assert!(error.code.contains("activity"), "{error}");
}

#[test]
fn an_observation_from_an_earlier_assignment_cannot_close_a_wait() {
    let dir = project();
    let flow = Definition::load(dir.path()).unwrap();
    let mut fixture =
        scenarios::load(&dir.path().join("fixtures/pending-laboratory.yaml")).unwrap();
    let case = &mut fixture.cases[0];
    scenarios::run(&flow, case).unwrap();
    let Wait::TimedObservations { responses, .. } = case.waits.get_mut("await-laboratory").unwrap()
    else {
        panic!("a final read must confirm expiry")
    };
    responses.last_mut().unwrap()["body"]["assignment"] = json!("old-assignment");
    let error = scenarios::run(&flow, case)
        .err()
        .expect("stale pending observation");
    assert!(error.code.ends_with("wait-observation"), "{error}");
}

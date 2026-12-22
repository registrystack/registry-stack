// SPDX-License-Identifier: Apache-2.0
//! Exercise the editable source through the shipped project and packaging commands.
use registry_coordinator::definition::Definition;
use serde_json::json;
use serde_json::Value;
use std::path::Path;
use std::process::Command;

fn run(command: &str, project: &Path, args: &[&str]) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", command])
        .arg(project)
        .args(args)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(result.status.success(), "{command} {project:?}: {report}");
    assert_eq!(report["ok"], true);
    report
}

fn example(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples")
        .join(name)
}

#[test]
fn checked_procedures_carry_responsibility_and_can_be_packaged() {
    for name in [
        "permit-decision",
        "seed-certification",
        "revise-application",
    ] {
        let project = example(name);
        let report = run("check", &project, &["--explain"]);
        assert_eq!(
            report["procedureProfile"],
            "https://id.registrystack.org/formats/coordinator/procedure/v1"
        );
        let activities = report["presentation"]["steps"].as_object().unwrap();
        assert!(activities
            .values()
            .any(|step| step["procedure"]["responsible"].is_string()));
        assert!(activities
            .values()
            .any(|step| step["procedure"]["handoverOwner"].is_string()));
        if name == "revise-application" {
            assert_eq!(report["correctionRoutes"]["decide"], "read-application");
            assert!(activities["read-application"]["procedure"]["confirms"]
                .as_str()
                .is_some_and(|text| text.contains("revision")));
        }
        if name == "permit-decision" {
            assert_eq!(report["completionCutoffs"], json!(["await-review"]));
        }
        run("test", &project, &[]);
        let output = tempfile::tempdir().unwrap();
        let package = output.path().join("package");
        run(
            "package",
            &project,
            &["--output", package.to_str().unwrap()],
        );
        assert!(package.is_dir());
    }
}

#[test]
fn both_permit_writes_bind_the_condition_to_the_read_that_supplied_the_review() {
    let project = example("permit-decision");
    let original = Definition::load(&project).unwrap();
    let snapshot = original.snapshot().unwrap();
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    let checks = json!({"approve":"read-application","refuse":"read-application"});
    assert_eq!(restored.explain().unwrap()["unchangedRecords"], checks);

    let mut invalid: Value = serde_json::from_str(&snapshot).unwrap();
    invalid["workflow"]["unchangedRecords"]["approve"] = json!("request-review");
    assert!(Definition::from_snapshot(&invalid.to_string()).is_err());

    let copy = tempfile::tempdir().unwrap();
    let root = copy.path();
    std::fs::create_dir(root.join("generated")).unwrap();
    for name in [
        "procedure.bpmn",
        "functions.rhai",
        "generated/permits.contract.json",
    ] {
        std::fs::copy(project.join(name), root.join(name)).unwrap();
    }
    let yaml = std::fs::read_to_string(project.join("workflow.yaml")).unwrap();
    let guard = "      ifUnchanged: read-application\n";
    let unguarded = yaml.replace(guard, "");
    std::fs::write(root.join("workflow.yaml"), &unguarded).unwrap();
    assert_ne!(original.digest, Definition::load(root).unwrap().digest);
    for wrong in [
        yaml.replace(guard, "      ifUnchanged: digest\n"),
        yaml.replace(guard, "      ifUnchanged: unknown\n"),
        yaml.replace(
            "operation: assess-permit\n",
            &format!("operation: assess-permit\n{guard}"),
        ),
        yaml.replace("path: /data/recordId", "path: /data/revisionId"),
        yaml.replace(
            "uses: breg.read-record/v1\n    connection: permits",
            "uses: breg.read-record/v1\n    connection: other",
        ),
    ] {
        assert_ne!(wrong, yaml);
        std::fs::write(root.join("workflow.yaml"), wrong).unwrap();
        assert!(Definition::load(root).is_err());
    }
}

#[test]
fn a_permit_receipt_must_identify_the_record_that_was_reviewed() {
    let project = example("permit-decision");
    let definition = Definition::load(&project).unwrap();
    let fixture = project.join("fixtures/reply-on-day-ten.yaml");
    let original = registry_platform_yaml::Reader::new("fixture.yaml")
        .scan(&std::fs::read(fixture).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    let rehearse = |case: &Value| {
        let cases = registry_coordinator::scenarios::decode(&case.to_string(), "fixture.yaml")?;
        registry_coordinator::scenarios::run(&definition, &cases.cases[0])
    };
    assert_eq!(
        rehearse(&original).unwrap().outcome.as_deref(),
        Some("approved")
    );
    for (field, value) in [
        ("recordId", json!("00000000-0000-4000-8000-000000000017")),
        ("revision", json!(1)),
        ("revision", json!(3)),
    ] {
        let mut wrong = original.clone();
        wrong["replies"]["approve"][0]["value"]["results"]["decided-application"][field] = value;
        let error = rehearse(&wrong).err().expect("unrelated or stale receipt");
        assert_eq!(error.code, "scenario.reply");
        assert!(
            error.message.contains("next revision"),
            "unexpected message: {}",
            error.message
        );
        assert!(!error.to_string().contains("00000000-0000"));
    }

    // An unguarded Action (no ifUnchanged) is unaffected by the guarded +1 rule.
    let copy = tempfile::tempdir().unwrap();
    let root = copy.path();
    std::fs::create_dir(root.join("generated")).unwrap();
    for name in [
        "procedure.bpmn",
        "functions.rhai",
        "generated/permits.contract.json",
    ] {
        std::fs::copy(project.join(name), root.join(name)).unwrap();
    }
    let yaml = std::fs::read_to_string(project.join("workflow.yaml")).unwrap();
    let unguarded = yaml.replace("      ifUnchanged: read-application\n", "");
    assert_ne!(unguarded, yaml);
    std::fs::write(root.join("workflow.yaml"), unguarded).unwrap();
    let unguarded_definition = Definition::load(root).unwrap();
    let mut jumped = original;
    jumped["replies"]["approve"][0]["value"]["results"]["decided-application"]["revision"] =
        json!(3);
    let cases =
        registry_coordinator::scenarios::decode(&jumped.to_string(), "fixture.yaml").unwrap();
    assert_eq!(
        registry_coordinator::scenarios::run(&unguarded_definition, &cases.cases[0])
            .unwrap()
            .outcome
            .as_deref(),
        Some("approved")
    );
}

fn correction_example() -> (Definition, Value) {
    let project = example("revise-application");
    let fixture = registry_platform_yaml::Reader::new("correct-twice.yaml")
        .scan(&std::fs::read(project.join("fixtures/correct-twice.yaml")).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    (Definition::load(&project).unwrap(), fixture)
}

#[test]
fn corrections_can_follow_the_planners_closed_decision_status() {
    let original = example("revise-application");
    let dir = tempfile::tempdir().unwrap();
    let read = |file| std::fs::read_to_string(original.join(file)).unwrap();
    let write = |file, text| std::fs::write(dir.path().join(file), text).unwrap();
    // A decision admits only the statuses in its office policy. An answer
    // belongs to a different kind of review and has no exit here.
    let diagram = read("procedure.bpmn")
        .lines()
        .filter(|line| !line.contains("id=\"Answer\""))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("<bpmn:incoming>Answer</bpmn:incoming>", "")
        .replace("<bpmn:outgoing>Answer</bpmn:outgoing>", "");
    let (before, edge) = diagram
        .split_once("<bpmndi:BPMNEdge id=\"Answer_di\"")
        .unwrap();
    let (_, after) = edge.split_once("</bpmndi:BPMNEdge>").unwrap();
    write("procedure.bpmn", format!("{before}{after}"));
    let mut project = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(read("workflow.yaml").as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    let statuses = json!({"type":"string","enum":["approved","rejected","changes-requested","cancelled","superseded"]});
    project["transforms"]["decision"] = json!({
        "runtime":"rhai", "source":"functions.rhai","entrypoint":"decision",
        "inputs":{"status":statuses}, "output":statuses
    });
    let choice = &mut project["workflow"]["bindings"]["decide"]["choose"];
    *choice = json!({"type":"transform","transform":"decision","inputs":{"status":choice}});
    let save = |project: &Value| write("workflow.yaml", serde_norway::to_string(project).unwrap());
    save(&project);
    let source = read("functions.rhai");
    write(
        "functions.rhai",
        format!("{source}\nfn decision(args) {{ args.status }}\n"),
    );
    let definition = Definition::load(dir.path()).unwrap();
    let restored = Definition::from_snapshot(&definition.snapshot().unwrap()).unwrap();
    let answer = [(
        "await-review".to_owned(),
        json!({"status":"answered","outcome":"approved"}),
    )]
    .into();
    let refusal = restored
        .evaluate("decide", &json!({}), &answer)
        .expect_err("an answer named approved cannot decide a correction");
    assert_eq!(refusal.code, "transform.input");
    let cases = registry_coordinator::scenarios::decode(
        &read("fixtures/correct-twice.yaml"),
        "correct-twice.yaml",
    )
    .unwrap();
    let run = registry_coordinator::scenarios::run(&restored, &cases.cases[0]).unwrap();
    assert_eq!(run.outcome.as_deref(), Some("approved"));

    // Snapshot validation must enforce the same rule even without the
    // authored activity grouping. A function cannot substitute an approval.
    project["workflow"]
        .as_object_mut()
        .unwrap()
        .remove("activities");
    save(&project);
    Definition::load(dir.path()).unwrap();
    for body in [
        r#""approved""#,
        r#"if args.status == "changes-requested" { "approved" } else { args.status }"#,
    ] {
        write(
            "functions.rhai",
            format!("{source}\nfn decision(args) {{ {body} }}\n"),
        );
        let error = Definition::load(dir.path()).err().expect("changed status");
        assert_eq!(error.code, "coordinator.definition.correction");
    }

    // A correction that can never be requested must not pass validation.
    write(
        "functions.rhai",
        format!("{source}\nfn decision(args) {{ args.status }}\n"),
    );
    project["transforms"]["decision"]["inputs"]["status"]["enum"]
        .as_array_mut()
        .unwrap()
        .remove(2);
    save(&project);
    let error = Definition::load(dir.path())
        .err()
        .expect("missing changes-requested");
    assert_eq!(error.code, "coordinator.definition.correction");
}

#[test]
fn a_draft_or_withdrawal_cannot_be_sent_for_review() {
    let (definition, fixture) = correction_example();
    let mut record = fixture["replies"]["read-application"][0]["value"].clone();
    for status in ["draft", "withdrawn"] {
        record["data"]["domainData"]["status"] = json!(status);
        let error = definition
            .evaluate_function("review-request", &json!({"record":record}), true)
            .expect_err("only a submitted revision may start a review");
        assert_eq!(error.code, "transform.execution");
    }
}

#[test]
fn approval_notice_identifies_the_exact_revision_reviewed() {
    let (definition, fixture) = correction_example();
    let result = &fixture["waits"]["await-review"]["values"][2];
    let notice = definition
        .evaluate_function("notice-request", &json!({"result":result}), true)
        .unwrap();
    assert_eq!(
        notice["data"]["applicationReference"],
        result["subject"]["id"]
    );
    assert_eq!(notice["data"]["reviewedRevision"], "3");
    assert_eq!(notice["data"]["reviewResult"], result["resultId"]);
    assert_eq!(notice["template"]["id"], "application-revision-approved");
}

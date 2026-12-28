// SPDX-License-Identifier: Apache-2.0
use serde_json::Value;
use std::{
    path::Path,
    process::{Command, Output},
};

const OFFICE: &str = "../../products/flow/examples/waiting-room";
const SUPPLIER: &str = "../../products/flow/examples/classification";
const CALENDAR: &str = "../registry-flow-core/tests/fixtures/calendar-start";

fn run(args: &[&str], code: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?} {output:?}");
    output
}

fn report(args: &[&str], code: i32) -> Value {
    let output = run(&[args, &["--format", "json"]].concat(), code);
    assert!(output.stderr.is_empty());
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        body["apiVersion"],
        "id.registrystack.org/formats/flow/report/v1alpha2"
    );
    assert_eq!(body["ok"], code == 0);
    body
}

#[test]
fn inspect_previews_each_calendar_from_the_given_instant_without_changing_the_plan() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let project = root.join("project");
    registry_flow_core::load(CALENDAR)
        .unwrap()
        .save_sources(&project)
        .unwrap();
    let manifest = project.join("flow.yaml");
    let mut yaml = std::fs::read_to_string(&manifest).unwrap();
    yaml.push_str("  visits:\n    file: processes/visits.bpmn\n    schedule: {id: site_visits, weekdays: [sunday], at: '02:30', timezone: America/New_York, lateStartMinutes: 0}\n    asService: {role: licence-reader, products: [register]}\n");
    std::fs::write(manifest, yaml).unwrap();
    let batch = std::fs::read_to_string(project.join("processes/weekly_check.bpmn")).unwrap();
    std::fs::write(
        project.join("processes/visits.bpmn"),
        batch.replace("weekly_check", "visits"),
    )
    .unwrap();
    let checked = registry_flow_core::load(&project).unwrap();
    let path = project.to_str().unwrap();
    let before = report(&["inspect", path], 0);
    assert!(before.get("schedulePreviews").is_none());
    let start = "2026-03-08T03:00:00-04:00";
    let args = [
        "inspect",
        path,
        "--from",
        start,
        "--at",
        "weekly_check",
        "due",
    ];
    let preview = report(&args, 0);
    assert!(preview["authoring"]["at"].is_object());
    assert_eq!(preview["plan"], before["plan"]);
    assert_eq!(preview["digest"], checked.digest().unwrap());
    let schedules = &preview["schedulePreviews"];
    assert_eq!(schedules.as_object().unwrap().len(), 2);
    for process in ["weekly_check", "visits"] {
        let expected = checked
            .plan
            .schedule(process)
            .unwrap()
            .preview(start.parse().unwrap())
            .unwrap();
        assert_eq!(schedules[process], serde_json::json!(expected));
        assert_eq!(expected.slots.len(), 10);
    }
    let local = &schedules["visits"];
    assert_eq!(local["slots"][0]["instant"], "2026-03-08T07:00:00Z");
    assert_eq!(local["transitions"].as_array().unwrap().len(), 2);
    assert_eq!(
        schedules["weekly_check"]["transitions"],
        serde_json::json!([])
    );
    let text = String::from_utf8(run(&args, 0).stdout).unwrap();
    for term in [
        "due_licences",
        "site_visits",
        "America/New_York",
        "Asia/Manila",
        "Next 10",
        "366 days",
        "2026-03-08T07:00:00Z",
        "2026-11-01T06:00:00Z",
        "cutoff",
        "offline",
    ] {
        assert!(text.contains(term), "{term} in {text}");
    }
    assert_eq!(
        registry_flow_core::load(&project).unwrap().sources(),
        checked.sources()
    );
    let pkg = root.join("package");
    assert_eq!(
        report(&["build", path, "--output", pkg.to_str().unwrap()], 0)["digest"],
        preview["digest"]
    );
}

#[test]
fn inspect_explains_the_preview_flag_and_rejects_an_ambiguous_clock() {
    let help = String::from_utf8(run(&["inspect", "--help"], 0).stdout).unwrap();
    assert!(help.contains("--from <INSTANT>") && help.contains("RFC3339"));
    let normal = String::from_utf8(run(&["inspect", CALENDAR], 0).stdout).unwrap();
    assert!(normal.contains("due_licences") && normal.contains("--from"));
    for bad in [
        "CANARY",
        "2027-01-04",
        "2027-01-04T08:00:00",
        "2027-02-29T08:00:00Z",
        "2027-01-04T08:00:00+0800",
        "2027-01-04T08:00:00 UTC",
        "2027-1-4T08:00:00Z",
    ] {
        let body = report(&["inspect", CALENDAR, "--from", bad], 1);
        assert!(body.get("schedulePreviews").is_none());
        assert!(!body.to_string().contains("CANARY"));
        let diagnostic = &body["diagnostics"][0];
        assert_eq!(diagnostic["code"], "flow.schedule.from");
        assert!(diagnostic["message"].as_str().unwrap().contains("--from"));
    }
    let plain = report(&["inspect", OFFICE, "--from", "2027-01-04T00:00:00Z"], 1);
    assert_eq!(plain["diagnostics"][0]["code"], "flow.schedule.none");
    assert!(plain.get("schedulePreviews").is_none());
}

#[test]
fn owner_summary_is_separate_from_operator_inspection() {
    let report = report(&["summary", OFFICE], 0);
    for key in ["plan", "objects", "examples", "trace"] {
        assert!(report.get(key).is_none());
    }
    let root = &report["summary"]["services"]["accept"];
    assert_eq!(root["maximumRequests"], 0);
    assert_eq!(root["roles"][0], "intake");
    assert!(report["summary"]["services"].get("classify").is_none());
    let output = run(&["summary", OFFICE], 0);
    let text = String::from_utf8(output.stdout).unwrap();
    for phrase in ["intake", "accepted", "referred", "classify", "14 days"] {
        assert!(text.contains(phrase), "{phrase}: {text}");
    }
    let operator = String::from_utf8(run(&["inspect", OFFICE], 0).stdout).unwrap();
    for term in [
        "Callable",
        "acceptedFinding",
        "1209600 seconds",
        "sha256:",
        "maximum requests",
    ] {
        assert!(operator.contains(term), "{term} in {operator}");
    }
}

#[test]
fn callable_starter_and_opt_in_trace() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("classification");
    let root = output.to_str().unwrap();
    report(&["init", root, "--template", "classification"], 0);
    let tested = report(&["test", root], 0);
    assert!(tested.get("trace").is_none());
    let trace = report(&["test", root, "--trace"], 0);
    assert_eq!(trace["trace"].as_object().unwrap().len(), 2);
    assert!(Path::new(root).join("flow.yaml").exists());
    let summary = report(&["summary", SUPPLIER], 0);
    assert_eq!(summary["summary"]["services"].as_object().unwrap().len(), 0);
    assert!(summary["summary"]["procedures"].get("classify").is_some());
}

#[test]
fn owner_review_names_effects_exposure_and_authority_without_values() {
    let project = "../../products/flow/examples/permit";
    let body = report(&["summary", project], 0);
    let service = &body["summary"]["services"]["permit_issue"];
    assert_eq!(service["maximumRequests"], 3);
    assert_eq!(service["recipients"]["permits-office"], 1);
    assert_eq!(service["recipients"]["events"], 2);
    let text = String::from_utf8(run(&["summary", project], 0).stdout).unwrap();
    for word in [
        "permits-office",
        "permit-worker",
        "casework.municipal",
        "breg.events",
        "fee_band",
        "issued",
        "cancel",
    ] {
        assert!(text.contains(word), "{word} in {text}");
    }
}

#[test]
fn owner_comparison_is_explicit_and_includes_called_definitions() {
    let dir = tempfile::tempdir().unwrap();
    let project = registry_flow_core::load(OFFICE).unwrap();
    project.save_sources(dir.path()).unwrap();
    let path = dir.path().join("processes/classify.bpmn");
    let bytes = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        path,
        bytes.replace("id=\"pass\"", "id=\"pass\" name=\"Sensitive_Label\""),
    )
    .unwrap();
    let next = dir.path().to_str().unwrap();
    let body = report(&["summary", next, "--against", OFFICE], 0);
    let changes = body["summary"]["changes"].to_string();
    assert!(
        changes.contains("classify") && changes.contains("accept"),
        "{changes}"
    );
    assert!(!body.to_string().contains("Sensitive_Label"));
    let same = report(&["summary", OFFICE, "--against", OFFICE], 0);
    assert_eq!(same["summary"]["changes"], serde_json::json!([]));
}

#[test]
fn import_is_an_explicit_pin_in_a_new_project_only() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("review.flowpkg");
    let path = source.to_str().unwrap();
    let export = ["procedure", "export", SUPPLIER, "--output", path];
    let digest = report(&export, 0)["digest"].clone();
    let bytes = std::fs::read(path).unwrap();
    report(&export, 1);
    assert_eq!(std::fs::read(path).unwrap(), bytes);

    let input = temp.path().join("pending");
    registry_flow_core::load(OFFICE)
        .unwrap()
        .save_sources(&input)
        .unwrap();
    let manifest = input.join("flow.yaml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let unresolved = format!(
        "{}connections: {{office: desk.incoming}}\n",
        text.split_once("  classify:").unwrap().0
    );
    std::fs::write(&manifest, &unresolved).unwrap();
    std::fs::remove_file(input.join("processes/classify.bpmn")).unwrap();
    let import = |destination: &Path, code| {
        report(
            &[
                "procedure",
                "import",
                manifest.to_str().unwrap(),
                "--source",
                path,
                "--process",
                "classify",
                "--alias",
                "classify",
                "--output",
                destination.to_str().unwrap(),
            ],
            code,
        )
    };
    let existing = temp.path().join("existing");
    std::fs::create_dir(&existing).unwrap();
    for location in [
        &existing,
        &input,
        &input.join("new"),
        &input.join("processes/new"),
    ] {
        import(location, 1);
    }
    let draft = temp.path().join("draft");
    let approved = import(&draft, 0);
    import(&draft, 1);
    assert_eq!(std::fs::read_to_string(&manifest).unwrap(), unresolved);
    assert!(!input.join("vendor").exists());
    assert_eq!(
        std::fs::read(draft.join("vendor/classify.flowpkg")).unwrap(),
        bytes
    );
    let tested = report(&["test", draft.to_str().unwrap(), "--trace"], 0);
    assert_eq!(tested["digest"], approved["digest"]);
    assert_eq!(
        tested["plan"]["composition"]["imports"]["classify"]["digest"],
        digest
    );
    assert!(tested["trace"].to_string().contains("assess"));
    let inspected = report(
        &[
            "inspect",
            draft.to_str().unwrap(),
            "--at",
            "accept",
            "assess",
        ],
        0,
    );
    let mut children = inspected["authoring"]["activities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|choice| choice["reference"] == "classify");
    let child = children.next().unwrap();
    assert!(children.next().is_none());
    assert_eq!(child["kind"], "call");
    assert_eq!(child["element"], "callActivity");
    assert_eq!(child["source"], "vendor/classify.flowpkg");
    assert_eq!(child["digest"], digest);
    assert!(child["syntax"]
        .as_str()
        .unwrap()
        .contains(r#"calledElement="classify""#));
    for outcome in ["pass", "refer"] {
        assert!(child["description"].as_str().unwrap().contains(outcome));
    }
}

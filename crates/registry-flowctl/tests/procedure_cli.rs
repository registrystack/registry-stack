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
fn revisit_needs_the_question_on_every_route_to_the_repeat_outcome() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let package = temp.path().join("package");
    let mut files = registry_flow_core::load("../../products/flow/examples/renewal-sites")
        .unwrap()
        .sources()
        .clone();
    for (name, bytes) in &mut files {
        let text = std::str::from_utf8(bytes).unwrap();
        *bytes = match name.as_str() {
            "flow.yaml" => text.replace(
                "        name: {type: string",
                "        category: {type: code, codes: [retail, professional], basis: confirmed}\n        name: {type: string",
            ),
            "processes/service.bpmn" => text.replace(
                r#"<flow:input name="name" from="site.name"/>"#,
                r#"<flow:input name="name" from="site.name"/>
        <flow:input name="category" from="read.category"/>"#,
            ),
            "processes/inspect_site.bpmn" => text.replace(
                "<flow:repeat",
                r#"<flow:input name="category" from="start.category"/>
        <flow:repeat"#,
            ),
            "contracts/providers/casework.licensing.json" => {
                let mut provider: Value = serde_json::from_str(text).unwrap();
                // All variants of this operation share one recovery contract.
                for variant in provider["operations"]["ask"].as_array_mut().unwrap() {
                    variant["enforcesExpiry"] = true.into();
                }
                provider.to_string()
            }
            "processes/visit.bpmn" => text.replace(
                r#"<sequenceFlow id="entry" sourceRef="begin" targetRef="ask"/>"#,
                r#"<boundaryEvent id="limit" attachedToRef="ask" cancelActivity="true">
      <timerEventDefinition><timeDuration>PT1H</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <exclusiveGateway id="required" default="bypass"/>
    <sequenceFlow id="entry" sourceRef="begin" targetRef="required"/>
    <sequenceFlow id="inspect" sourceRef="required" targetRef="ask">
      <conditionExpression xsi:type="bpmn:tFormalExpression">start.category = "retail"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="bypass" sourceRef="required" targetRef="missing"/>
    <sequenceFlow id="expiry" sourceRef="limit" targetRef="missing"/>"#,
            ),
            _ if name.starts_with("examples/") => text.replace(
                r#""policy": "visit""#,
                r#""policy": "visit", "deadlineSeconds": 3600"#,
            ),
            _ => continue,
        }.into_bytes();
    }
    let mut expired: Value = serde_json::from_slice(&files["examples/unavailable.json"]).unwrap();
    let events = expired["events"].as_array_mut().unwrap();
    events.last_mut().unwrap()["response"] = serde_json::json!({"status":"expired"});
    events.insert(events.len() - 1, serde_json::json!({"advanceSeconds":3600}));
    files.insert(
        "examples/expired.json".into(),
        serde_json::to_vec(&expired).unwrap(),
    );
    registry_flow_core::load_sources(files)
        .unwrap()
        .save_sources(&project)
        .unwrap();
    let path = project.to_str().unwrap();
    let check = ["check", path];
    let build = ["build", path, "--output", package.to_str().unwrap()];
    let file = project.join("processes/visit.bpmn");
    let valid = std::fs::read_to_string(&file).unwrap();
    let merged = valid
        .replace(r#"targetRef="revisit""#, r#"targetRef="retry""#)
        .replace(
            "</process>",
            r#"<exclusiveGateway id="retry" gatewayDirection="Converging"/>
    <sequenceFlow id="again" sourceRef="retry" targetRef="revisit"/>
  </process>"#,
        );
    for (route, source) in [("expiry", "limit"), ("bypass", "required")] {
        let edge = format!(r#"id="{route}" sourceRef="{source}" targetRef="missing""#);
        let broken = merged.replace(&edge, &edge.replace("missing", "retry"));
        std::fs::write(&file, &broken).unwrap();
        for command in [&check[..], &build[..]] {
            let body = report(command, 1);
            let d = &body["diagnostics"][0];
            assert_eq!(d["code"], "flow.repeat.answer", "{d}");
            assert_eq!(d["file"], "processes/visit.bpmn");
            assert_eq!(d["objectId"], route);
            let line = d["source"]["line"].as_u64().unwrap() as usize;
            assert!(broken.lines().nth(line - 1).unwrap().contains(route));
            let message = d["message"].as_str().unwrap();
            assert!(message.contains("ask") && message.contains("revisit"));
            assert!(d["suggestedAction"].as_str().unwrap().contains(route));
            assert!(!package.exists());
        }
    }
    std::fs::write(file, valid).unwrap();
    let checked = report(&check, 0);
    let outputs = checked["plan"]["composition"]["returns"]["visit"]
        .as_object()
        .unwrap();
    assert_eq!(outputs.keys().collect::<Vec<_>>(), ["outcome"]);
    report(&build, 0);
    let tested = report(&["test", path], 0);
    assert_eq!(
        tested["examples"]["examples/expired.json"]["end"],
        "incomplete"
    );
    assert_eq!(tested["examples"]["examples/revisit.json"]["end"], "done");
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
    yaml.push_str("  visits:\n    file: processes/visits.bpmn\n    callers: {schedule: {id: site_visits, weekdays: [sunday], at: '02:30', timezone: America/New_York, lateStartMinutes: 0}}\n    asService: {role: licence-reader, products: [register]}\n");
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

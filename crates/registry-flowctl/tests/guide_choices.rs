// SPDX-License-Identifier: Apache-2.0
//! Discover choices through the CLI and check the advertised selections in native files.
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::Path, process::Command};

const EXAMPLES: &str = "../../products/flow/examples";

fn run(home: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .env("HOME", home)
        .current_dir(home)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{args:?}"
    );
    String::from_utf8(output.stdout).unwrap()
}

fn report(home: &Path, args: &[&str]) -> Value {
    let output = run(home, &[args, &["--format", "json"]].concat());
    let body: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(body["projectStatus"], "valid");
    body
}

fn copy(source: &Path, destination: &Path) {
    fs::create_dir(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let path = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &path);
        } else {
            fs::copy(entry.path(), path).unwrap();
        }
    }
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

// These fixtures use a flow: prefix and double-quoted BPMN IDs. Replace only
// the selected tag, retaining its checked inputs, source roles and routes.
fn apply_selection(bpmn: &mut String, id: &str, tag: &str, row: &Value) {
    let node = bpmn.find(&format!(r#"id="{id}""#)).unwrap();
    let start = node + bpmn[node..].find(&format!("<flow:{tag} ")).unwrap();
    let end = start + bpmn[start..].find('>').unwrap();
    let syntax = row["syntax"].as_str().unwrap();
    if bpmn[start..end].ends_with('/') {
        bpmn.replace_range(start..=end, syntax);
    } else {
        bpmn.replace_range(start..end, syntax.strip_suffix("/>").unwrap());
    }
}

// Independently account for the original tuples, even when two share an alias.
fn exports(project: &Path, plan: &Value, guide: &Value) {
    let mut count = 0;
    let rows = guide["activities"].as_array().unwrap();
    for (alias, contract) in plan["contracts"].as_object().unwrap() {
        let provider = contract["provider"].as_str().unwrap();
        let source = format!("contracts/providers/{provider}.json");
        let raw = read(&project.join(&source));
        for (key, variants) in raw["operations"].as_object().into_iter().flatten() {
            let reference = format!("{alias}.{key}");
            for operation in variants.as_array().unwrap() {
                count += 1;
                let settings = operation.get("settings").cloned().unwrap_or(json!({}));
                let mut matching = rows.iter().filter(|row| {
                    row["reference"] == reference && row["operation"]["settings"] == settings
                });
                let row = matching
                    .next()
                    .unwrap_or_else(|| panic!("missing {reference}"));
                assert!(matching.next().is_none(), "duplicate {reference}");
                assert_eq!(row["source"], source);
                assert_eq!(row["provider"], provider);
                assert_eq!(row["version"], raw["version"]);
                assert_eq!(row["digest"], plan["providerDigests"][alias]);
                assert_eq!(row["kind"], operation["activity"]);
                assert!(contract["operations"][key]
                    .as_array()
                    .unwrap()
                    .contains(&row["operation"]));
            }
        }
    }
    assert_eq!(
        rows.iter()
            .filter(|row| row.get("operation").is_some())
            .count(),
        count
    );
}

fn exercise(project: &Path, report: &Value, seen: &mut BTreeSet<String>) {
    let guide = &report["authoring"];
    let plan = &report["plan"];
    exports(project, plan, guide);
    let choices = guide["activities"].as_array().unwrap();
    let starts = guide["starts"].as_array().unwrap();
    let mut untried: Vec<_> = choices
        .iter()
        .filter(|row| row.get("operation").is_some())
        .collect();
    for row in choices.iter().chain(starts) {
        assert!(!row["description"].as_str().unwrap().trim().is_empty());
        assert!(row["syntax"].as_str().unwrap().starts_with('<'));
        assert!(project.join(row["source"].as_str().unwrap()).is_file());
    }
    for (process, definition) in plan["processes"].as_object().unwrap() {
        let origin = definition["definition"]["file"].as_str().unwrap();
        let package = origin.split_once('#');
        let mut bpmn = if let Some((archive, inside)) = package {
            read(&project.join(archive))["sources"][inside]
                .as_str()
                .unwrap()
                .to_owned()
        } else {
            fs::read_to_string(project.join(origin)).unwrap()
        };
        for (id, step) in definition["steps"].as_object().unwrap() {
            assert_eq!(guide["processes"][process][id], step["outgoing"]);
            let reference = &step["reference"];
            let kind = step["kind"].as_str().unwrap();
            let local = match kind {
                "request" if reference == "scheduled" => {
                    // The project declares its own calendar. No product offers it.
                    assert!(plan["composition"]["schedules"][process].is_object());
                    continue;
                }
                "event" | "request" => {
                    let row = starts
                        .iter()
                        .find(|r| r["reference"] == *reference && r["kind"] == kind)
                        .unwrap();
                    assert_eq!(row["element"], "startEvent");
                    let (alias, key) = reference.as_str().unwrap().split_once('.').unwrap();
                    if alias != "local" {
                        assert_eq!(
                            row["trigger"],
                            plan["contracts"][alias][format!("{kind}s")][key]
                        );
                    }
                    apply_selection(&mut bpmn, id, kind, row);
                    continue;
                }
                "user" | "service" => {
                    let row = choices
                        .iter()
                        .find(|r| {
                            r["reference"] == *reference
                                && r["operation"]["settings"] == step["settings"]
                        })
                        .unwrap();
                    assert_eq!(row["element"], format!("{kind}Task"));
                    untried.retain(|candidate| *candidate != row);
                    seen.insert(row["kind"].as_str().unwrap().to_owned());
                    apply_selection(&mut bpmn, id, "call", row);
                    continue;
                }
                "callable" => continue,
                "fork" | "join" => {
                    // A parallel gateway is structural. Its paired endpoint
                    // and all outgoing edges must survive discovery.
                    let peer = &definition["steps"][reference.as_str().unwrap()];
                    assert_eq!(peer["reference"], id.as_str());
                    assert_eq!(peer["kind"], if kind == "fork" { "join" } else { "fork" });
                    let direction = if kind == "fork" {
                        "Diverging"
                    } else {
                        "Converging"
                    };
                    assert!(bpmn.contains(&format!(
                        r#"<parallelGateway id="{id}" gatewayDirection="{direction}""#
                    )));
                    continue;
                }
                "call" | "decide" => {
                    let named = choices
                        .iter()
                        .find(|r| r["kind"] == kind && r["reference"] == *reference)
                        .unwrap();
                    let file = if kind == "call" {
                        &plan["processes"][reference.as_str().unwrap()]["definition"]["file"]
                    } else {
                        apply_selection(&mut bpmn, id, "decision", named);
                        &plan["decisions"][reference.as_str().unwrap()]["file"]
                    };
                    if let Some((archive, inside)) = file.as_str().unwrap().split_once('#') {
                        let pin = &plan["composition"]["imports"][reference.as_str().unwrap()];
                        assert_eq!(named["source"], archive);
                        assert_eq!(pin["file"], archive);
                        assert_eq!(named["digest"], pin["digest"]);
                        assert!(read(&project.join(archive))["sources"][inside].is_string());
                    } else {
                        assert_eq!(&named["source"], file);
                    }
                    kind
                }
                "local" if step["local"].get("prepare").is_some() => "prepare",
                "local" if step["local"].get("each").is_some() => "each-local",
                "split" | "merge" => "route",
                "timer" => "owner-expiry",
                "end" | "wait" => kind,
                _ => panic!("missing discovery check for {kind}"),
            };
            assert!(choices.iter().any(|r| r["kind"] == local), "{local}");
        }
        if let Some((archive, inside)) = package {
            // Keep the approved pin byte-identical. The supplier itself goes
            // through the independent native edit below as a standalone project.
            assert_eq!(
                bpmn.split_whitespace().collect::<String>(),
                read(&project.join(archive))["sources"][inside]
                    .as_str()
                    .unwrap()
                    .split_whitespace()
                    .collect::<String>()
            );
        } else {
            fs::write(project.join(origin), bpmn).unwrap();
        }
    }
    assert!(
        untried.is_empty(),
        "add checked inputs for every exported tuple in {project:?}"
    );
}

fn meaning(mut report: Value) -> Value {
    let mut plan = report["plan"].take();
    if let Some(composition) = plan.get_mut("composition") {
        // Even a space before "/>" changes the BPMN source digest. Compare
        // the definition names and every other part of the checked plan.
        let definitions = composition["definitions"].as_object().unwrap();
        composition["definitions"] = json!(definitions.keys().collect::<Vec<_>>());
    }
    plan
}

#[test]
fn all_advertised_call_tuples_pass_the_native_checker_with_their_reviewed_inputs() {
    let home = tempfile::tempdir().unwrap();
    let mut seen = BTreeSet::new();
    let mut examples = fs::read_dir(EXAMPLES)
        .unwrap()
        .map(|d| d.unwrap().path())
        .filter(|p| p.join("flow.yaml").is_file())
        .collect::<Vec<_>>();
    // Some owner operations ship in integration projects instead of
    // standalone examples. Include their reviewed inputs in the same check.
    examples.extend([
        Path::new("tests/fixtures/evidence").to_owned(),
        Path::new("tests/fixtures/proposal").to_owned(),
        Path::new("../../products/flow/integration/http_requests/search").to_owned(),
        Path::new("../../products/flow/integration/http_requests/submit").to_owned(),
    ]);
    examples.sort();
    for source in examples {
        let name = source.file_name().unwrap().to_str().unwrap();
        let project = home.path().join(name);
        copy(&source, &project);
        let before = report(home.path(), &["inspect", name]);
        exercise(&project, &before, &mut seen);
        let after = report(home.path(), &["check", name]);
        assert!(
            meaning(before) == meaning(after),
            "changed checked plan in {name}"
        );
    }
    let schema = read(Path::new(
        "../../products/flow/generated/authoring/provider.v1alpha2.schema.json",
    ));
    let expected = schema["$defs"]["Activity"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(seen, expected);
}

const BREG: &str = "contracts/providers/breg.events.json";

fn connect(home: &Path) {
    // This export predates components. Check the original authoring choices
    // with a project of the same version as the provider.
    let project = home.join("draft");
    copy(&Path::new(EXAMPLES).join("blank"), &project);
    fs::create_dir_all(project.join("contracts/providers")).unwrap();
    fs::copy(
        Path::new(EXAMPLES).join("permit").join(BREG),
        project.join(BREG),
    )
    .unwrap();
    let manifest = project.join("flow.yaml");
    let text = fs::read_to_string(&manifest).unwrap();
    fs::write(manifest, text + "\nconnections: {register: breg.events}\n").unwrap();
}

#[test]
fn one_named_export_is_discoverable_before_adding_any_call() {
    let home = tempfile::tempdir().unwrap();
    connect(home.path());
    let project = home.path().join("draft");
    let view = report(home.path(), &["inspect", "draft"]);
    let guide = &view["authoring"];
    exports(&project, &view["plan"], guide);
    assert_eq!(guide["processes"]["request"]["start"], json!(["finish"]));
    let starts = guide["starts"].as_array().unwrap();
    assert_eq!(starts.len(), 2);
    let event = starts.iter().find(|row| row["kind"] == "event").unwrap();
    assert_eq!(event["reference"], "register.application_submitted");
    assert_eq!(event["source"], BREG);
    assert_eq!(event["version"], "3");
    assert_eq!(event["trigger"]["version"], "1");
    assert_eq!(event["digest"], view["plan"]["providerDigests"]["register"]);
    let activities = guide["activities"].as_array().unwrap();
    for kind in ["call", "wait", "prepare", "each-local"] {
        assert!(activities.iter().any(|a| a["kind"] == kind), "{kind}");
    }
    assert!(activities.iter().any(|a| a["reference"] == "register.read"
        && a["operation"]["settings"] == json!({"projection":"permit_review"})));
}

#[test]
fn changing_the_start_exposes_the_confirmed_fields_on_the_named_edge() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    connect(home);
    let project = home.join("draft");
    let before = run(home, &["inspect", "draft"]);
    let manifest = project.join("flow.yaml");
    let text = fs::read_to_string(&manifest).unwrap();
    fs::write(
        manifest,
        text.replace("    callers: {machine: {roles: [intake]}}", ""),
    )
    .unwrap();
    fs::rename(
        project.join("contracts/requests/request.schema.json"),
        home.join("request.schema.json"),
    )
    .unwrap();
    let source = project.join("processes/request.bpmn");
    let text = fs::read_to_string(&source)
        .unwrap()
        .replace(
            "<process ",
            r#"<message id="submission" name="Application submitted"/><process "#,
        )
        .replace(
            r#"<flow:request ref="local.request"/></extensionElements>"#,
            r#"<flow:event ref="register.application_submitted" version="1"/></extensionElements>
      <messageEventDefinition messageRef="submission"/>"#,
        );
    fs::write(&source, &text).unwrap();
    let path = project.join("examples/received.json");
    let mut example = read(&path);
    example["input"] = json!({"recordId":"fixture:draft","revision":1});
    fs::write(path, serde_json::to_vec(&example).unwrap()).unwrap();

    let args = ["inspect", "draft", "--at", "request", "finish"];
    let inspected = report(home, &args);
    let at = &inspected["authoring"]["at"];
    assert_eq!(at["edge"], true);
    assert_eq!(at["complete"], true);
    assert_eq!(at["id"], "finish");
    assert_eq!(at["references"].as_object().unwrap().len(), 2);
    for (field, kind) in [
        ("start.recordId", "reference"),
        ("start.revision", "integer"),
    ] {
        assert_eq!(at["references"][field]["type"], kind);
        assert_eq!(at["references"][field]["basis"], "confirmed");
    }
    let after = run(home, &args);
    assert_eq!(fs::read_to_string(source).unwrap(), text);
    assert_eq!(
        report(home, &["check", "draft"])["digest"],
        inspected["digest"]
    );
    assert!(before.contains("register.application_submitted"));
    assert!(after.contains("start.recordId") && after.contains("start.revision"));
    for (output, point) in [(before, "start"), (after, "finish")] {
        assert!(
            [".", "draft"]
                .iter()
                .any(|name| output.contains(&format!("flow inspect {name} --at request {point}"))),
            "missing a copyable command for request/{point}"
        );
    }
}

#[test]
fn blank_project_supplies_copyable_event_and_edge_commands() {
    let home = tempfile::tempdir().unwrap();
    connect(home.path());
    for (point, reference) in [
        ("start", "register.application_submitted"),
        ("finish", "register.read"),
    ] {
        let output = run(home.path(), &["inspect", "draft", "--at", "request", point]);
        let command = format!("flow inspect . --at request {point} --scaffold {reference}");
        assert!(
            output.lines().any(|s| s.trim() == command),
            "{command} missing"
        );
    }
}

#[test]
fn an_event_preview_groups_the_manifest_bpmn_and_independent_example_without_writes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    connect(home);
    let supplied = report(home, &["check", "draft"]);
    let options = [
        "inspect",
        "draft",
        "--at",
        "request",
        "start",
        "--scaffold",
        "register.application_submitted",
    ];
    let result = report(home, &options);
    assert_eq!(result["digest"], supplied["digest"]);
    let proposals = result["authoring"]["drafts"]
        .as_array()
        .expect("grouped drafts");
    assert_eq!(proposals.len(), 1);
    let event = &proposals[0];
    assert_eq!(event["complete"], false);
    assert!(event["diff"].is_null());
    let text = run(home, &options);
    for marker in [
        "flow.yaml",
        "processes/request.bpmn",
        "examples/received.json",
        "messageEventDefinition",
        "register.application_submitted",
        "callers",
        "request.schema.json",
        "recordId",
        "revision",
    ] {
        assert!(
            event.to_string().contains(marker),
            "missing {marker} in event proposal"
        );
        assert!(text.contains(marker), "missing {marker} in event guidance");
    }
    assert_eq!(
        report(home, &["check", "draft"])["digest"],
        supplied["digest"]
    );
}

#[test]
fn a_review_replacement_retains_each_route_with_no_example_payloads() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    run(home, &["init", "desk", "--template", "permit"]);
    let supplied = report(home, &["check", "desk"]);
    let options = [
        "inspect",
        "desk",
        "--at",
        "permit_issue",
        "review",
        "--scaffold",
        "offices.review",
    ];
    let result = report(home, &options);
    let text = run(home, &options);
    let proposals = result["authoring"]["drafts"]
        .as_array()
        .expect("grouped drafts");
    let draft = proposals
        .iter()
        .find(|r| r.to_string().contains("street_event"))
        .unwrap();
    let rendered = draft.to_string();
    for marker in [
        "read.application",
        "read.venue",
        "read.day",
        "fee.band",
        "approved",
        "rejected",
        "superseded",
        "withdrawn",
        "receipt",
        "publicReason",
    ] {
        assert!(
            rendered.contains(marker),
            "missing {marker} in review proposal"
        );
        assert!(text.contains(marker), "missing {marker} in review guidance");
    }
    for raw in ["fixture:clerk-8", "East Hall", "fixture:approval-1"] {
        assert!(!rendered.contains(raw) && !text.contains(raw));
    }
    assert_eq!(result["digest"], supplied["digest"]);
    assert_eq!(
        report(home, &["check", "desk"])["digest"],
        supplied["digest"]
    );
}

#[test]
fn a_complete_selection_applies_to_a_copy_and_runs_the_independent_examples() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let project = home.join("draft");
    copy(
        Path::new("../registry-flow-core/tests/fixtures/notify"),
        &project,
    );
    let provider = project.join("contracts/providers/partner.local_office.json");
    let mut definition = read(&provider);
    let operations = definition["operations"]["notify"].as_array_mut().unwrap();
    let mut extra = operations[0].clone();
    extra["settings"] = json!({"action":"record_change","version":"2"});
    operations.push(extra);
    fs::write(provider, serde_json::to_vec(&definition).unwrap()).unwrap();
    let before = report(home, &["check", "draft"]);
    let options = [
        "inspect",
        "draft",
        "--at",
        "notify",
        "send",
        "--scaffold",
        "receiver.notify",
    ];
    let result = report(home, &options);
    let drafts = result["authoring"]["drafts"]
        .as_array()
        .expect("grouped drafts");
    assert_eq!(drafts.len(), 2);
    let resolved = drafts
        .iter()
        .find(|d| d["settings"]["version"] == "2")
        .unwrap();
    assert_eq!(resolved["complete"], true, "{resolved}");
    let patch = resolved["diff"].as_str().unwrap();
    assert!(run(home, &options).contains(patch));
    assert!(!patch.contains("examples/"));
    let copy_dir = home.join("proposed");
    copy(&project, &copy_dir);
    let file = home.join("change.patch");
    fs::write(&file, patch).unwrap();
    assert!(Command::new("git")
        .current_dir(&copy_dir)
        .arg("apply")
        .arg(&file)
        .status()
        .unwrap()
        .success());
    let after = report(home, &["test", "proposed"]);
    assert!(after["simulation"]["passed"].as_u64().unwrap() > 0);
    assert_ne!(after["digest"], before["digest"]);
    assert_eq!(
        report(home, &["check", "draft"])["digest"],
        before["digest"]
    );
}

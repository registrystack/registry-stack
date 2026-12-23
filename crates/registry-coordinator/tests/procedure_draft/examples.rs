// SPDX-License-Identifier: Apache-2.0
use super::{assigned, installation, meaning, plan, run, save};
use serde_json::{json, Value};
use std::{fs, path::Path};

#[path = "restored.rs"]
mod restored;
#[path = "reuse.rs"]
mod reuse;
#[path = "revisions.rs"]
pub(super) mod revisions;
#[cfg(feature = "postgres-test")]
#[path = "runtime.rs"]
pub(crate) mod runtime;

#[test]
fn a_preview_must_be_readable_before_an_office_can_save_it() {
    let dir = installation();
    let root = dir.path();
    let good = assigned();
    let original = plan(root, &good, true);
    save(root, &original);
    for field in ["office work", "prediction"] {
        let mut edit = good.clone();
        let literal = json!("${APPLICATION}");
        if field == "office work" {
            edit["endings"][0]["followUp"]["work"] = literal;
        } else {
            edit["examples"] = json!(examples());
            edit["examples"][0]["reads"][0]["query"]["application"] = literal;
        }
        let refusal = plan(root, &edit, false);
        assert!(refusal.get("files").is_none());
        assert_eq!(
            run(root, "author", &["--draft"], true)["files"],
            original["files"]
        );
    }
}

pub(super) fn examples() -> Vec<Value> {
    let journey = json!({"route":"R11","stop":"S7","planRevision":"2"});
    let mut examples = vec![json!({
        "id":"missing","start":{"application":"application-21"},
        "events":{"district.submitted":{"/subject/recordReference":"application-21"}},
        "reads":[{"id":"work-1","query":{"application":"application-21"},"result":"incomplete"}],
        "ending":"end-1","office":"transport"
    })];
    for (index, (result, office)) in [
        ("served", "placements"),
        ("conditional", "accessibility"),
        ("unserved", "transport"),
        ("withheld", "transport"),
        ("pending-at-limit", "transport"),
    ]
    .into_iter()
    .enumerate()
    {
        examples.push(json!({
            "id":result,"start":{"application":"application-21"},
        "events":{"district.submitted":{"/subject/recordReference":"application-21"}},
            "reads":[{"id":"work-1","query":{"application":"application-21"},"result":"selected","output":journey},
                     {"id":"work-2","query":journey,"result":result,"pending":usize::from(index==1)}],
            "ending":format!("end-{}",index+2),"office":office
        }));
    }
    examples
}

#[test]
fn a_valid_but_unguided_event_keeps_the_draft_editable() {
    let temp = installation();
    let root = temp.path();
    super::replace_service(root, |s| {
        s.replace("subject", "causation")
            .replace("recordReference", "parent")
    });
    let preview = plan(root, &assigned(), true);
    assert_eq!(preview["rehearsalBlocker"], "event-fields");
    assert!(preview.get("exampleFields").is_none());
    save(root, &preview);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["rehearsalBlocker"], "event-fields");
    let mut repaired = assigned();
    repaired["start"] = json!("district.received");
    let ready = plan(root, &repaired, true);
    assert!(ready.get("rehearsalBlocker").is_none());
    assert_eq!(
        ready["exampleFields"]["event"]["application"],
        "/data/newApplication"
    );
}

#[test]
fn a_guided_event_uses_the_permitted_producer_uri_from_the_source_contract() {
    let temp = installation();
    let root = temp.path();
    super::replace_service(root, |s| {
        s.replace(
            "        subject:",
            "        source: {enum: [relative, 'urn:example:district']}\n        subject:",
        )
    });
    save(root, &plan(root, &assigned(), true));
    example(root, &examples()[0], true);
    let promoted = promote(root, &examples(), true);
    assert!(promoted["files"]["fixtures/missing.yaml"]
        .as_str()
        .unwrap()
        .contains("source: urn:example:district"));
}

#[test]
fn guided_events_obey_unmapped_revision_and_child_envelope_constraints() {
    let temp = installation();
    let root = temp.path();
    super::replace_service(root, |s| {
        s.replace(
        "        subject:",
        "        causation: {required: [parent], properties: {hop: {const: 2}}}\n        subject:",
    ).replace("            recordReference:", "            recordRevision: {enum: [-1, 4]}\n            recordReference:")
    });
    let ready = plan(root, &assigned(), true);
    assert!(ready.get("rehearsalBlocker").is_none());
    save(root, &ready);
    let promoted = promote(root, &examples(), true);
    let source = promoted["files"]["fixtures/missing.yaml"].as_str().unwrap();
    assert!(source.contains("recordRevision: 4"));
    assert!(source.contains("hop: 2"));
    assert!(source.contains("parent:"));
}

fn example(root: &Path, input: &Value, success: bool) -> Value {
    fs::write(root.join("example.json"), input.to_string()).unwrap();
    let report = run(root, "author", &["--example"], success);
    for private in ["application-21", "planRevision", "R11", "S7"] {
        assert!(!report.to_string().contains(private), "{report}");
    }
    report
}

#[test]
fn field_examples_require_independent_predictions_and_use_the_saved_inputs() {
    let temp = installation();
    let root = temp.path();
    let draft = plan(root, &assigned(), true);
    save(root, &draft);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["exampleFields"]["start"], json!(["application"]));
    let offers = reopened["exampleFields"]["activities"].as_array().unwrap();
    assert!(offers.iter().any(|o| o["id"] == "district.selection"
        && o["output"]["exit"] == "selected"
        && o["output"]["fields"] == json!(["planRevision", "route", "stop"])
        && o["echo"] == true));
    for input in examples() {
        let report = example(root, &input, true);
        assert_eq!(report["capability"], "procedure-example/v1");
        assert_eq!(report["case"]["status"], "passed");
        assert_eq!(report["case"]["outcome"], input["ending"]);
        assert_eq!(report["case"]["followUp"], input["office"]);
    }
    let mut good = examples()[2].clone();
    for (pointer, bad) in [
        ("/office", json!("transport")),
        ("/ending", json!("end-5")),
        ("/reads/0/result", json!("incomplete")),
        ("/reads/1/query/stop", json!("S10")),
        ("/reads/1/pending", json!(25)),
        ("/start/application", json!("changed")),
        ("/reads/1/id", json!("work-1")),
        ("/reads/0/output/route", json!("R1")),
    ] {
        let mut changed = good.clone();
        *changed.pointer_mut(pointer).unwrap() = bad;
        example(root, &changed, false);
    }
    good["reads"][1]["echo"] = json!({"route":"R11","stop":"S7","planRevision":"8"});
    example(root, &good, false);
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        draft["files"]
    );
}

// The value that a finding's line and column lead to in the owner's file.
fn value_at(text: &str, source: &Value) -> Value {
    let line = source["line"].as_u64().unwrap() as usize;
    let column = source["column"].as_u64().unwrap() as usize;
    let start: usize = text
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum();
    let rest = &text[start + column - 1..];
    let mut values = serde_json::Deserializer::from_str(rest).into_iter::<Value>();
    values.next().unwrap().unwrap()
}

#[test]
fn a_refused_prediction_leads_to_its_field_in_the_owners_file() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &assigned(), true));
    // Tools that read the report keep their stable paths. A person is given
    // the field as it is written in the file.
    for (field, bad, stable) in [
        ("/reads/1/pending", json!(25), "/expect/reads/1/pending"),
        ("/reads/1", json!("S10"), "/expect/reads/1"),
        ("/ending", json!("end-5"), "/expect/outcome/value"),
        ("/office", json!("transport"), "/expect/followUp"),
        ("/start", json!("changed"), "/expect/input"),
    ] {
        let mut cases = examples();
        let edited = match field {
            "/reads/1" => "/reads/1/query/stop",
            "/start" => "/start/application",
            other => other,
        };
        *cases[2].pointer_mut(edited).unwrap() = bad;
        let wrong = cases[2].pointer(field).unwrap().clone();
        let found = |report: &Value, path: &str| {
            let findings = report["diagnostics"].as_array().unwrap();
            let finding = findings.iter().find(|finding| finding["path"] == path);
            finding.unwrap_or_else(|| panic!("{path}: {report}"))["source"].clone()
        };
        let read = |mode: &str| {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
                .arg("author")
                .args([root.as_os_str(), mode.as_ref()])
                .output()
                .unwrap();
            assert!(!output.status.success());
            String::from_utf8(output.stderr).unwrap()
        };
        let shown = |source: &Value, path: &str| {
            let at = |key: &str| source[key].as_u64().unwrap();
            let file = source["file"].as_str().unwrap();
            format!(" {file}:{}:{} {path}\n", at("line"), at("column"))
        };

        let text = serde_json::to_string_pretty(&cases[2]).unwrap();
        fs::write(root.join("example.json"), &text).unwrap();
        let source = found(&run(root, "author", &["--example"], false), stable);
        assert_eq!(source["file"], "example.json", "{field}");
        assert_eq!(value_at(&text, &source), wrong, "{field}");
        let human = read("--example");
        assert!(human.contains(&shown(&source, field)), "{human}");

        let collection =
            json!({"project":{"id":"journey-check","label":"Check the journey"},"examples":cases});
        let text = serde_json::to_string_pretty(&collection).unwrap();
        fs::write(root.join("examples.json"), &text).unwrap();
        let path = format!("/examples/2{field}");
        let source = found(&run(root, "author", &["--promote"], false), &path);
        assert_eq!(source["file"], "examples.json", "{field}");
        assert_eq!(value_at(&text, &source), wrong, "{field}");
        assert_eq!(collection.pointer(&path), Some(&wrong));
        let human = read("--promote");
        assert!(human.contains(&shown(&source, &path)), "{human}");
    }
}

fn promote(root: &Path, examples: &[Value], success: bool) -> Value {
    fs::write(
        root.join("examples.json"),
        json!({"project":{"id":"journey-check","label":"Check the journey"},"examples":examples})
            .to_string(),
    )
    .unwrap();
    run(root, "author", &["--promote"], success)
}

#[test]
fn checked_files_require_distinct_ending_names_without_deny_warnings() {
    let temp = installation();
    let root = temp.path();
    let mut choices = assigned();
    choices["endings"][0]["label"] = json!("Straße");
    choices["endings"][1]["label"] = json!("STRASSE");
    save(root, &plan(root, &choices, true));
    assert!(promote(root, &examples(), false).get("files").is_none());
}

#[test]
fn keep_predictions_with_open_routes_and_block_unreviewed_replacement() {
    let temp = installation();
    let root = temp.path();
    let mut partial = assigned();
    partial["endings"].as_array_mut().unwrap().truncate(4);
    let mut saved_example = examples()[2].clone();
    saved_example["reads"][1]["query"]["stop"] = json!("S4");
    partial["examples"] = json!([saved_example]);
    let report = plan(root, &partial, true);
    save(root, &report);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], partial);
    partial["endings"] = assigned()["endings"].clone();
    save(root, &plan(root, &partial, true));
    assert!(promote(root, &examples(), false).get("files").is_none());
    partial["examples"] = json!([examples()[2]]);
    save(root, &plan(root, &partial, true));
    promote(root, &examples(), true);
    partial["examples"][0]["reads"][1]["query"]["stop"] = json!("");
    plan(root, &partial, false);
}

#[test]
fn guide_uses_declared_event_constants_and_flags_single_result_gateways() {
    let temp = installation();
    let root = temp.path();
    super::replace_service(root, |s| {
        s.replace(
            "required: [recordReference]",
            "required: [recordReference, recordRevision]",
        )
        .replace(
            "            recordReference:",
            "            recordRevision: {type: integer, const: 3}\n            recordReference:",
        )
    });
    save(root, &plan(root, &assigned(), true));
    example(root, &examples()[1], true);
    let fresh = installation();
    super::replace_service(fresh.path(), |s| {
        s.replace(
            "served, conditional, unserved, withheld, pending",
            "served, pending",
        )
    });
    let mut draft = assigned();
    draft["endings"].as_array_mut().unwrap().drain(2..5);
    assert_eq!(
        plan(fresh.path(), &draft, true)["rehearsalBlocker"],
        "result-minimum"
    );
}

#[test]
fn promotion_keeps_native_subject_selection_and_project_identity() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &assigned(), true));
    let report = promote(root, &examples(), true);
    let mut project = super::workflow_file(&report);
    assert_eq!(project["project"]["id"], "journey-check");
    assert_eq!(
        project["workflow"]["activities"]["work-2"]["subject"],
        json!({"step":"work-1","output":"journey"})
    );
    let output = tempfile::tempdir().unwrap();
    for name in ["functions.rhai", "procedure.bpmn"] {
        fs::write(
            output.path().join(name),
            report["files"][name].as_str().unwrap(),
        )
        .unwrap();
    }
    project["workflow"]["bindings"]["work-2"]["input"]["fields"]["query"]["fields"]["route"] =
        json!({"type":"literal","value":"R11"});
    fs::write(
        output.path().join("workflow.yaml"),
        serde_norway::to_string(&project).unwrap(),
    )
    .unwrap();
    let diagnostic = run(output.path(), "check", &[], false);
    assert!(diagnostic["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "coordinator.procedure.activity"));
    let human = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .arg("author")
        .arg(root)
        .arg("--promote")
        .output()
        .unwrap();
    let message = String::from_utf8(human.stdout).unwrap();
    assert!(
        human.status.success()
            && message.contains("6 examples")
            && message.contains("No files changed")
            && message.contains("--format json")
    );
}

fn promote_repeated_reports() -> Value {
    let temp = installation();
    let root = temp.path();
    let mut choice = assigned();
    choice["placements"].as_array_mut().unwrap().push(json!({
        "id":"work-3","offer":"district.assessment","from":"work-2","exit":"conditional","waitSeconds":43200
    }));
    let mut tests = examples();
    let first = tests.remove(2);
    let extra = choice["endings"].as_array_mut().unwrap().remove(2);
    for (i, result) in [
        "served",
        "conditional",
        "unserved",
        "withheld",
        "pending-at-limit",
    ]
    .iter()
    .enumerate()
    {
        let id = format!("end-{}", 7 + i);
        let mut end = extra.clone();
        end["id"] = json!(id);
        end["from"] = json!("work-3");
        end["label"] = json!(if i == 0 {
            "Wait for report".to_string()
        } else {
            format!("Final check {i}")
        });
        end["exit"] = json!(result);
        end["meaning"] = json!(meaning(result));
        choice["endings"].as_array_mut().unwrap().push(end);
        let mut case = first.clone();
        case["id"] = json!(format!("follow-{i}"));
        case["ending"] = json!(id);
        case["reads"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"work-3","result":result,
            "query":{"route":"R11","stop":"S7","planRevision":"2"}}));
        tests.push(case);
    }
    save(root, &plan(root, &choice, true));
    let promoted = promote(root, &tests, true);
    assert_eq!(promoted["diagnostics"], json!([]));
    promoted
}

#[test]
fn repeated_reports_keep_an_independent_subject_and_distinct_labels() {
    let promoted = promote_repeated_reports();
    let generated = super::workflow_file(&promoted);
    assert_eq!(
        generated["workflow"]["activities"]["work-3"]["subject"]["step"],
        "work-1"
    );
    assert_eq!(
        generated["workflow"]["bindings"]["work-3"]["operation"],
        "work-2"
    );
}

fn install_wide_catalogue(root: &Path) {
    use registry_platform_config::sha256_uri;
    use registry_platform_yaml::Reader;

    let district = |name: &str| {
        Reader::new(name)
            .scan(&fs::read(root.join("packs/district").join(name)).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value()
    };
    // Retain the single projected request field and declare 57 more roles.
    let mut service = district("service.yaml");
    let mut offer = service["offers"]["selection"].clone();
    let schema = service["types"]["application-reference"].clone();
    for n in 1..58 {
        let role = format!("reference-{n}");
        service["types"][&role] = schema.clone();
        offer["inputs"][&role] = json!(role);
    }
    service["offers"] = json!({});
    for n in 0..8 {
        service["offers"][format!("choice-{n}")] = offer.clone();
    }
    let service = serde_norway::to_string(&service).unwrap();
    let mut pack = district("pack.yaml");
    pack["id"] = json!("additional-services");
    pack["members"]["service.yaml"] = json!(sha256_uri(service.as_bytes()));
    let manifest = serde_norway::to_string(&pack).unwrap();
    let pin = json!({"publisher":pack["publisher"],"id":pack["id"],"version":pack["version"],
        "digest":sha256_uri(manifest.as_bytes())});
    let dependencies = root.join("dependencies.yaml");
    let mut pins = fs::read_to_string(&dependencies).unwrap();
    for n in 0..31 {
        let alias = format!("extra-{n}");
        let directory = root.join("packs").join(&alias);
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("service.yaml"), &service).unwrap();
        fs::write(directory.join("pack.yaml"), &manifest).unwrap();
        pins.push_str(&format!("  {alias}: {pin}\n"));
    }
    fs::write(dependencies, pins).unwrap();
}

#[test]
fn a_wide_catalogue_limits_the_picker_but_keeps_the_checked_procedure_runnable() {
    let promoted = promote_repeated_reports();
    let checked = installation();
    let root = checked.path();
    fs::create_dir(root.join("fixtures")).unwrap();
    for (name, body) in promoted["files"].as_object().unwrap() {
        fs::write(root.join(name), body.as_str().unwrap()).unwrap();
    }
    let draft = run(root, "author", &["--draft"], true);
    assert_eq!(draft["points"].as_array().unwrap().len(), 13);
    let original = run(root, "check", &["--deny-warnings"], true);

    // With 248 additional offers, the picker can display only 12 points.
    install_wide_catalogue(root);
    let refused = run(root, "author", &["--draft"], false);
    assert_eq!(
        refused["diagnostics"][0]["code"],
        "coordinator.procedure.draft"
    );
    assert_eq!(
        refused["diagnostics"][0]["message"],
        "The proposed route has too many activity choices to display together."
    );
    assert!(refused.get("files").is_none());
    let verified = run(root, "check", &["--deny-warnings"], true);
    assert!(verified["workflowRevision"].is_string());
    assert_eq!(verified["workflowRevision"], original["workflowRevision"]);
    let cases = run(root, "test", &[], true);
    assert_eq!(cases["passed"], 10);
    assert_eq!(cases["failed"], 0);
    let output = tempfile::tempdir().unwrap();
    let package = output.path().join("checked");
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        true,
    );
    assert!(package.join("definition.json").is_file());
}

#[test]
fn changing_just_the_selected_supplier_invalidates_the_original_prediction() {
    let temp = installation();
    let root = temp.path();
    let mut choices = assigned();
    choices["placements"].as_array_mut().unwrap().insert(
        1,
        json!({
            "id":"work-3","offer":"district.selection","from":"work-1","exit":"selected"
        }),
    );
    choices["placements"][2]["from"] = json!("work-3");
    choices["placements"][2]["sources"] = json!([{"role":"journey-selection","from":"work-1"}]);
    choices["endings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"end-7","label":"New selection missing",
        "from":"work-3","exit":"incomplete"}));
    let mut input = examples()[1].clone();
    input["reads"].as_array_mut().unwrap().insert(1,json!({"id":"work-3","result":"selected",
        "query":{"application":"application-21"},"output":{"route":"R11","stop":"S7","planRevision":"3"}}));
    save(root, &plan(root, &choices, true));
    assert_eq!(example(root, &input, true)["diagnostics"], json!([]));
    choices["placements"][2]["sources"][0]["from"] = json!("work-3");
    save(root, &plan(root, &choices, true));
    example(root, &input, false);
    input["reads"][2]["query"]["planRevision"] = json!("3");
    example(root, &input, true);
}

#[test]
fn observation_budget_covers_the_first_check_and_the_final_poll() {
    let temp = installation();
    let root = temp.path();
    super::replace_service(root, |s| {
        s.replace("intervalSeconds: 21600", "intervalSeconds: 900")
    });
    let mut choice = assigned();
    choice["placements"][1]["waitSeconds"] = json!(127 * 900);
    let within = plan(root, &choice, true);
    assert!(within.get("rehearsalBlocker").is_none());
    save(root, &within);
    example(root, &examples()[5], true);
    choice["placements"][1]["waitSeconds"] = json!(127 * 900 + 1);
    let too_long = plan(root, &choice, true);
    assert_eq!(too_long["rehearsalBlocker"], "observation-limit");
    save(root, &too_long);
    assert_eq!(
        run(root, "author", &["--draft"], true)["rehearsalBlocker"],
        "observation-limit"
    );
}

#[test]
fn promotion_also_checks_the_next_editable_draft_size() {
    let temp = installation();
    let root = temp.path();
    let start = "x".repeat(64);
    let content = "s".repeat(256);
    let mut placements = Vec::new();
    let mut endings = Vec::new();
    let mut reads = Vec::new();
    let mut tests = Vec::new();
    let mut from = "start".to_owned();
    for i in 1..=20 {
        let id = format!("work-{i}");
        placements.push(json!({"id":id,"from":from,"exit":if i==1 {"next"} else {"selected"},"offer":"district.selection"}));
        let end = format!("end-{i}");
        endings.push(
            json!({"id":end,"from":id,"exit":"incomplete","label":format!("Fix number {i}")}),
        );
        reads.push(json!({"id":id,"result":"incomplete","query":{"application":start}}));
        tests.push(json!({"id":format!("missing-{i}"),"start":{"application":start},"events":{"district.submitted":{"/subject/recordReference":start}},"reads":reads,"ending":end}));
        reads[i - 1]["result"] = json!("selected");
        reads[i - 1]["output"] = json!({"route":content,"stop":content,"planRevision":content});
        from = id;
    }
    endings.push(json!({"id":"end-21","from":from,"exit":"selected","label":"Ready"}));
    for i in 21..=64 {
        tests.push(json!({"id":format!("ready-{i}"),"start":{"application":start},"events":{"district.submitted":{"/subject/recordReference":start}},"reads":reads,"ending":"end-21"}));
    }
    let mut choices = json!({"start":"district.submitted","limitSeconds":86400,"placements":placements,"endings":endings});
    save(root, &plan(root, &choices, true));
    choices["examples"] = json!(tests);
    assert!(choices.to_string().len() < 1024 * 1024);
    assert!(
        serde_norway::to_string(&json!({"draft":choices}))
            .unwrap()
            .len()
            > 1024 * 1024
    );
    let report = promote(root, &tests, false);
    assert!(report.to_string().contains("1 MiB"));
    assert!(report.get("files").is_none());
}

#[test]
fn checked_wait_uses_the_worker_poll_floor() {
    let temp = installation();
    let root = temp.path();
    super::replace_service(root, |s| {
        s.replace("intervalSeconds: 21600", "intervalSeconds: 1")
    });
    let mut choices = assigned();
    choices["limitSeconds"] = json!(10);
    choices["placements"][1]["waitSeconds"] = json!(2);
    plan(root, &choices, false);
}

#[test]
fn last_observation_can_settle_at_the_first_poll_after_the_timer() {
    let temp = installation();
    let root = temp.path();
    let mut choices = assigned();
    choices["placements"][1]["waitSeconds"] = json!(30000);
    save(root, &plan(root, &choices, true));
    let mut input = examples()[1].clone();
    input["reads"][1]["pending"] = json!(2);
    example(root, &input, true);
    input["reads"][1]["pending"] = json!(3);
    example(root, &input, false);
    example(root, &examples()[5], true);
}

#[test]
fn the_first_report_response_is_the_opening_read() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &assigned(), true));
    let result = promote(root, &examples(), true);
    for (case, findings, elapsed) in [
        ("served", vec!["served"], 0),
        ("conditional", vec!["pending", "conditional"], 21600),
        ("withheld", vec!["withheld"], 0),
        ("pending-at-limit", vec!["pending"; 5], 86400),
    ] {
        let path = format!("fixtures/{case}.yaml");
        let fixture = registry_platform_yaml::Reader::new(&path)
            .scan(result["files"][&path].as_str().unwrap().as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        assert_eq!(fixture["replies"]["work-1"][0]["type"], "success");
        assert!(fixture["replies"].get("work-2").is_none(), "{case}");
        let wait = &fixture["waits"]["wait-work-2"];
        assert_eq!(wait["type"], "observations");
        let actual = wait["responses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|response| response["body"]["finding"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(actual, findings, "{case}");
        assert_eq!(fixture["expect"]["workflowElapsedSeconds"], elapsed);
    }
}

#[test]
fn checked_source_requires_every_ending_and_runs_without_the_planner() {
    let temp = installation();
    let root = temp.path();
    let draft = plan(root, &assigned(), true);
    save(root, &draft);
    let mut tests = examples();
    for negative in [&tests[..5], &[]] {
        let failure = promote(root, negative, false);
        assert!(failure.get("files").is_none());
    }
    let mut duplicated = tests.clone();
    duplicated[1]["id"] = duplicated[0]["id"].clone();
    promote(root, &duplicated, false);
    duplicated[0]["id"] = json!("case-a");
    duplicated[1]["id"] = json!("case_a");
    let collision = promote(root, &duplicated, false);
    assert!(collision.get("files").is_none());
    tests[2]["office"] = json!("placements");
    promote(root, &tests, false);
    let result = promote(root, &examples(), true);
    assert_eq!(result["capability"], "procedure-checked/v1");
    assert!(!root.join("workflow.yaml").exists());
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        draft["files"]
    );
    let clean = tempfile::tempdir().unwrap();
    let output = clean.path();
    fs::create_dir(output.join("fixtures")).unwrap();
    let files = result["files"].as_object().unwrap();
    assert_eq!(files.len(), 9);
    for (path, text) in files {
        assert!(
            matches!(
                path.as_str(),
                "workflow.yaml" | "procedure.bpmn" | "functions.rhai"
            ) || examples()
                .iter()
                .any(|e| path == &format!("fixtures/{}.yaml", e["id"].as_str().unwrap()))
        );
        fs::write(output.join(path), text.as_str().unwrap()).unwrap();
    }
    let checked = run(output, "check", &["--explain", "--deny-warnings"], true);
    assert_eq!(checked["procedureCases"].as_array().unwrap().len(), 6);
    assert_eq!(checked["workflow"], "journey-check");
    assert_eq!(checked["presentation"]["label"], "Check the journey");
    let cases = run(output, "test", &[], true);
    assert_eq!(cases["fixtures"].as_array().unwrap().len(), 6);
    let package = tempfile::tempdir().unwrap();
    let destination = package.path().join("package");
    run(
        output,
        "package",
        &["--output", destination.to_str().unwrap()],
        true,
    );
    assert!(destination.join("definition.json").is_file());
}

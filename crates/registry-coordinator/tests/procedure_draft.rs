// SPDX-License-Identifier: Apache-2.0
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

#[path = "procedure_draft/archives.rs"]
mod archives;
#[path = "procedure_draft/calendar.rs"]
mod calendar;
#[path = "procedure_draft/cautions.rs"]
mod cautions;
#[path = "procedure_draft/changed_installation.rs"]
mod changed_installation;
#[path = "procedure_draft/correction.rs"]
mod correction;
#[path = "procedure_draft/decision_answers.rs"]
mod decision_answers;
#[path = "procedure_draft/disposition.rs"]
mod disposition;
#[path = "procedure_draft/editor_facts.rs"]
mod editor_facts;
#[path = "procedure_draft/ending_meanings.rs"]
mod ending_meanings;
#[path = "procedure_draft/endings.rs"]
mod endings;
#[path = "procedure_draft/examples.rs"]
mod examples;
#[path = "procedure_draft/installation_check.rs"]
mod installation_check;
#[path = "procedure_draft/late_steps.rs"]
mod late_steps;
#[path = "procedure_draft/lost_reply.rs"]
mod lost_reply;
#[path = "procedure_draft/observations.rs"]
mod observations;
#[path = "procedure_draft/office_policies.rs"]
mod office_policies;
#[path = "procedure_draft/officer_answer.rs"]
mod officer_answer;
#[path = "procedure_draft/officer_decision.rs"]
mod officer_decision;
#[path = "procedure_draft/order.rs"]
mod order;
#[path = "procedure_draft/order_approval.rs"]
mod order_approval;
#[path = "procedure_draft/overdue_work.rs"]
mod overdue_work;
#[path = "procedure_draft/owner_question.rs"]
mod owner_question;
#[path = "procedure_draft/problems.rs"]
mod problems;
#[path = "procedure_draft/providers.rs"]
mod providers;
#[path = "procedure_draft/record_read.rs"]
mod record_read;
#[path = "procedure_draft/register_event.rs"]
mod register_event;
#[path = "procedure_draft/rehearsal.rs"]
mod rehearsal;
#[path = "procedure_draft/reminders.rs"]
mod reminders;
#[path = "procedure_draft/repairs.rs"]
mod repairs;
#[path = "procedure_draft/repeated_checks.rs"]
mod repeated_checks;
#[path = "procedure_draft/report_samples.rs"]
mod report_samples;
#[path = "procedure_draft/required_cases.rs"]
mod required_cases;
#[path = "procedure_draft/same_office.rs"]
mod same_office;
#[path = "procedure_draft/saving.rs"]
mod saving;
#[path = "procedure_draft/service_function.rs"]
mod service_function;
#[path = "procedure_draft/starter_policies.rs"]
mod starter_policies;
#[path = "procedure_draft/suppliers.rs"]
mod suppliers;
#[path = "procedure_draft/timed_decision.rs"]
mod timed_decision;
#[path = "procedure_draft/unconfirmed.rs"]
mod unconfirmed;
#[path = "procedure_draft/water.rs"]
mod water;

fn installation() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/journey-office");
    fs::create_dir_all(dir.path().join("packs/district")).unwrap();
    for name in [
        "dependencies.yaml",
        "packs/district/pack.yaml",
        "packs/district/service.yaml",
    ] {
        fs::copy(source.join(name), dir.path().join(name)).unwrap();
    }
    dir
}

#[track_caller]
fn run(root: &Path, cmd: &str, args: &[&str], success: bool) -> Value {
    let r = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", cmd])
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        r.status.success(),
        success,
        "{} {}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    let report: Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(report["ok"], success);
    if !success {
        assert!(!report["diagnostics"].as_array().unwrap().is_empty());
    }
    if cmd == "author" {
        report_samples::check_texts(&args.join(" "), root, &report);
    }
    report
}

// A portable procedure still tells the owner who handles the deadline.
// The answering office comes only from a verified local installation.
fn check_explained_offices(
    installed: &Path,
    files: &Value,
    step_id: &str,
    (office, label): (&str, &str),
    (desk, desk_label, work): (&str, &str, &str),
) {
    let portable = tempfile::tempdir().unwrap();
    fs::create_dir(portable.path().join("fixtures")).unwrap();
    for (name, body) in files.as_object().unwrap() {
        fs::write(portable.path().join(name), body.as_str().unwrap()).unwrap();
    }

    let check = |root: &Path, verified: bool| {
        let report = run(root, "check", &["--deny-warnings", "--explain"], true);
        let steps = report["steps"].as_array().unwrap();
        let step = steps.iter().find(|step| step["id"] == step_id).unwrap();
        let expected = verified.then(|| json!({"id":office,"label":label}));
        for entry in [
            &step["presentation"],
            &report["presentation"]["steps"][step_id],
        ] {
            assert_eq!(entry.pointer("/procedure/group/office"), expected.as_ref());
        }
        for step in steps {
            let group = &step["presentation"]["procedure"]["group"];
            if !matches!(
                group["kind"].as_str(),
                Some("ask-for-answer" | "ask-for-decision")
            ) {
                assert!(group.get("office").is_none());
                assert!(
                    report["presentation"]["steps"][step["id"].as_str().unwrap()]
                        .pointer("/procedure/group/office")
                        .is_none()
                );
            }
        }
        let deadline = &report["deadlineFollowUp"];
        assert_eq!(deadline["office"], desk);
        assert_eq!(deadline["officeLabel"], desk_label);
        assert_eq!(deadline["work"], work);

        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["check", "--deny-warnings", "--explain"])
            .arg(root)
            .output()
            .unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        if verified {
            assert!(text.contains(&format!("  Office: {label} ({office})\n")));
        } else {
            assert!(!text.contains("  Office: "));
        }
        assert!(text.contains(&format!("Deadline work list: {desk_label} ({desk})\n")));
        report["workflowRevision"].clone()
    };
    assert_eq!(check(installed, true), check(portable.path(), false));
}

fn refuse_unverified_installation(root: &Path) {
    let original = fs::read(root.join("workflow.yaml")).unwrap();
    for command in ["check", "test"] {
        let result = run(root, command, &[], false);
        assert!(result["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "coordinator.procedure.draft"));
    }
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("unchecked");
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        false,
    );
    assert!(!package.exists());
    assert_eq!(fs::read(root.join("workflow.yaml")).unwrap(), original);
}

fn plan(root: &Path, choices: &Value, success: bool) -> Value {
    fs::write(root.join("choices.json"), choices.to_string()).unwrap();
    run(root, "author", &["--plan"], success)
}

/// What a finding says, and the identifiers that it lists beside the text.
fn words(finding: &Value) -> String {
    let related = finding["related"].as_array().into_iter().flatten();
    let ids = related.map(|place| place["message"].as_str().unwrap());
    let text = format!("{} {}", finding["message"], finding["suggestedAction"]);
    ids.fold(text, |text, id| format!("{text} {id}"))
}

fn save(root: &Path, report: &Value) {
    fs::create_dir_all(root.join("draft")).unwrap();
    for name in ["workflow.yaml", "procedure.bpmn"] {
        fs::write(
            root.join("draft").join(name),
            report["files"][name].as_str().unwrap(),
        )
        .unwrap();
    }
}

fn workflow_file(report: &Value) -> Value {
    registry_platform_yaml::Reader::new("draft/workflow.yaml")
        .scan(
            report["files"]["workflow.yaml"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn choices() -> Value {
    json!({"start":"district.submitted","placements":[
        {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
        {"id":"work-2","offer":"district.assessment","from":"work-1","exit":"selected"}
    ]})
}

fn missing(report: &Value, from: &str, exit: &str, offer: &str) -> Value {
    report["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["from"] == from && p["exit"] == exit)
        .unwrap()["available"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == offer)
        .unwrap()["missing"]
        .clone()
}

#[test]
fn installed_office_defaults_do_not_select_an_ending() {
    let temp = installation();
    let empty = run(temp.path(), "author", &["--draft"], true);
    assert_eq!(empty["offices"].as_array().map(Vec::len), Some(4));
    assert_eq!(empty["choices"], json!({"start":null,"placements":[]}));
}

#[test]
fn projections_are_native_mappings_and_missing_evidence_never_becomes_an_input() {
    let temp = installation();
    let root = temp.path();
    let edit = choices();
    let report = plan(root, &edit, true);
    let reads = &report["activities"];
    assert_eq!(
        reads[0]["request"],
        json!({"path":"stops/assessment","query":[
            {"parameter":"planRevision","role":"journey-selection","field":"planRevision"},
            {"parameter":"route","role":"journey-selection","field":"route"},
            {"parameter":"stop","role":"journey-selection","field":"stop"}
        ]})
    );
    assert_eq!(
        reads[1]["request"],
        json!({"path":"applications/selection","query":[
            {"parameter":"application","role":"application-reference","field":"application"}
        ]})
    );
    let discovery = run(root, "author", &[], true);
    for i in 0..2 {
        assert_eq!(discovery["activities"][i]["request"], reads[i]["request"]);
    }
    let bindings = |candidate: &Value| {
        let yaml = workflow_file(candidate);
        yaml["workflow"]["bindings"].clone()
    };
    let calls = bindings(&report);
    assert_eq!(
        calls["work-1"]["input"],
        json!({"type":"fields","fields":{
            "path":{"type":"literal","value":"applications/selection"},
            "query":{"type":"fields","fields":{"application":{"type":"input","path":"/application"}}}
        }})
    );
    assert_eq!(
        calls["work-2"]["input"],
        json!({"type":"fields","fields":{
            "path":{"type":"literal","value":"stops/assessment"},
            "query":{"type":"fields","fields":{
                "route":{"type":"step","step":"work-1","path":"/body/journey/route"},
                "stop":{"type":"step","step":"work-1","path":"/body/journey/stop"},
                "planRevision":{"type":"step","step":"work-1","path":"/body/journey/planRevision"}
            }}
        }})
    );
    save(root, &report);
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        report["files"]
    );
    let mut missing = edit;
    missing["start"] = json!("district.registered");
    let unresolved = bindings(&plan(root, &missing, true));
    for id in ["work-1", "work-2"] {
        assert!(unresolved[id].get("input").is_none());
    }
    missing["start"] = json!("district.submitted");
    missing["placements"][1]["exit"] = json!("incomplete");
    let partial = bindings(&plan(root, &missing, true));
    assert_eq!(partial["work-1"], calls["work-1"]);
    assert!(partial["work-2"].get("input").is_none());
}

#[test]
fn a_wide_inventory_advertises_the_limit_before_an_edit_can_exceed_it() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| {
        let results = (0..63)
            .map(|n| format!("option{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut header = text
            .split_once("offers:\n")
            .unwrap()
            .0
            .replace("[selected, incomplete]", &format!("[selected, {results}]"));
        header.push_str("offers:\n");
        for n in 0..256 {
            header.push_str(&format!("  choice{n}:\n    label: Choice {n}\n    kind: action\n    operation: read-selection\n    inputs: {{request: application-reference}}\n    query: {{application: {{slot: request, field: application}}}}\n    decision: /body/state\n"));
        }
        header
    });
    let blank = run(root, "author", &["--draft"], true);
    let capacity = blank["maxPoints"].as_u64().unwrap();
    assert!((129..193).contains(&capacity));
    // An extra slot for the same role cannot add another missing role to the picker.
    // Keep the same usable capacity when those slots are declared.
    replace_service(root, |text| {
        text.replace(
            "{request: application-reference}",
            "{request: application-reference, second: application-reference}",
        )
    });
    let repeated = run(root, "author", &["--draft"], true);
    assert_eq!(repeated["maxPoints"], blank["maxPoints"]);
    let mut edit = json!({"start":"district.submitted","placements":[
        {"id":"work-1","offer":"district.choice1","from":"start","exit":"next"},
        {"id":"work-2","offer":"district.choice2","from":"work-1","exit":"selected"}
    ]});
    let fits = plan(root, &edit, true);
    assert_eq!(fits["points"].as_array().unwrap().len(), 129);
    assert_eq!(blank["maxPoints"], fits["maxPoints"]);
    save(root, &fits);
    edit["placements"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"work-3","offer":"district.choice3","from":"work-2","exit":"selected"}));
    plan(root, &edit, false);
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        fits["files"]
    );
}

/// The meaning that the owner of these procedures confirms for an ending.
fn meaning(exit: &str) -> &'static str {
    match exit {
        "approved" | "next" | "paid" | "served" => "granted",
        "not-acceptable" | "rejected" => "refused",
        "cancelled"
        | "closed-without-answer"
        | "correction-overdue"
        | "pending-at-limit"
        | "superseded" => "closed-without-decision",
        _ => "other",
    }
}

fn assigned() -> Value {
    let mut edit = choices();
    edit["limitSeconds"] = json!(432000);
    edit["deadlineFollowUp"] =
        json!({"office":"transport","work":"Check the outstanding journey."});
    edit["placements"][1]["waitSeconds"] = json!(86400);
    edit["endings"] = json!([
        {"id":"end-1","from":"work-1","exit":"incomplete","label":"Incomplete selection","meaning":"other","followUp":{"office":"transport","work":"Ask the family to complete their selection."}},
        {"id":"end-2","from":"work-2","exit":"served","label":"Seat review","meaning":"granted","followUp":{"office":"placements","work":"Review available seats."}},
        {"id":"end-3","from":"work-2","exit":"conditional","label":"Access & seat <review>","meaning":"other","followUp":{"office":"accessibility","work":"Check access before seat review."}},
        {"id":"end-4","from":"work-2","exit":"unserved","label":"Change stop","meaning":"other","followUp":{"office":"transport","work":"Arrange a different journey."}},
        {"id":"end-5","from":"work-2","exit":"withheld","label":"Check publication","meaning":"other","followUp":{"office":"transport","work":"Check publication with the source."}},
        {"id":"end-6","from":"work-2","exit":"pending-at-limit","label":"Still pending","meaning":"closed-without-decision","followUp":{"office":"transport","work":"Check the outstanding report."}}
    ]);
    edit
}

#[test]
fn equal_service_labels_do_not_make_another_installations_inputs_available() {
    let temp = installation();
    let root = temp.path();
    let pins = root.join("dependencies.yaml");
    let source = fs::read_to_string(&pins).unwrap();
    let (_, release) = source.split_once("  district:\n").unwrap();
    fs::write(&pins, format!("{source}  north:\n{release}")).unwrap();
    fs::create_dir(root.join("packs/north")).unwrap();
    for name in ["service.yaml", "pack.yaml"] {
        fs::copy(
            root.join("packs/district").join(name),
            root.join("packs/north").join(name),
        )
        .unwrap();
    }
    let report = plan(root, &choices(), true);
    assert_eq!(
        missing(&report, "start", "next", "north.selection"),
        json!(["application-reference"])
    );
    assert_eq!(
        missing(&report, "work-1", "selected", "north.assessment"),
        json!(["journey-selection"])
    );
    assert_eq!(
        missing(&report, "work-1", "selected", "district.assessment"),
        json!([])
    );
}

fn replace_service(root: &Path, edit: impl FnOnce(&str) -> String) {
    use sha2::{Digest, Sha256};
    let source = root.join("packs/district/service.yaml");
    let original = fs::read_to_string(&source).unwrap();
    let mut changed = edit(&original);
    assert_ne!(original, changed);
    fs::write(source, &changed).unwrap();
    for name in ["packs/district/pack.yaml", "dependencies.yaml"] {
        let text = fs::read_to_string(root.join(name)).unwrap();
        let (prefix, _) = text.rsplit_once("sha256:").unwrap();
        changed = format!("{prefix}sha256:{}\n", hex::encode(Sha256::digest(changed)));
        fs::write(root.join(name), &changed).unwrap();
    }
}

#[test]
fn only_a_direct_read_can_supply_fields_from_its_initial_reply() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| {
        text.replace("kind: action", "kind: check-report")
        .replace("[selected, incomplete]", "[selected, incomplete, pending]")
        .replace("  read-assessment:", "    completions:\n      publication: {type: bounded-poll, intervalSeconds: 60, pendingResult: pending}\n  read-assessment:")
    });
    let mut edit = choices();
    edit["placements"][0]["waitSeconds"] = json!(3600);
    let report = plan(root, &edit, false);
    assert!(report["files"].is_null());
}

#[test]
fn report_message_binds_the_installed_completion_name_and_parameter_alias() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| {
        text.replace("      report:", "      publication:")
            .replace("      route: {slot:", "      routeCode: {slot:")
    });
    let report = plan(root, &assigned(), true);
    let xml = report["files"]["procedure.bpmn"].as_str().unwrap();
    assert!(xml.contains(r#"<message id="work-2.publication"/>"#));
    assert!(xml.contains(r#"messageRef="work-2.publication""#));
    let workflow = workflow_file(&report);
    let query = &workflow["workflow"]["bindings"]["work-2"]["input"]["fields"]["query"]["fields"];
    assert_eq!(query["routeCode"]["path"], "/body/journey/route");
    assert!(query.get("route").is_none());
    save(root, &report);
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        report["files"]
    );
}

#[test]
fn a_get_reply_can_only_expose_fields_from_its_native_body() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| text.replace("body", "payload"));
    let report = plan(root, &choices(), false);
    assert!(report["files"].is_null());
}

#[test]
fn an_exposure_must_leave_room_for_the_projected_field_before_offering_it() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| {
        text.replace("journey:", &format!("{}:", "a".repeat(250)))
            .replace("[journey]", &format!("[{}]", "a".repeat(250)))
            .replace("/body/journey", &format!("/body/{}", "a".repeat(250)))
    });
    run(
        root,
        "author",
        &[
            "--start",
            "district.submitted",
            "--after",
            "district.selection=selected",
        ],
        false,
    );
    run(root, "author", &["--draft"], false);
}

#[test]
fn review_lists_required_input_fields_only_once_without_optional_contact_data() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| {
        text.replacen(
            "      application: {type: string",
            "      contact: {type: string}\n      application: {type: string",
            1,
        )
        .replace(
            "inputs: {request: application-reference}",
            "inputs: {request: application-reference, copy: application-reference}",
        )
    });
    let report = plan(root, &choices(), true);
    assert_eq!(
        report["activities"][1]["inputs"],
        json!([{"role":"application-reference","fields":["application"]}])
    );
}

#[test]
fn a_wait_is_local_to_one_report_and_the_procedure_keeps_its_own_clock() {
    let temp = installation();
    let root = temp.path();
    let mut edit = choices();
    edit["limitSeconds"] = json!(432000);
    edit["placements"][1]["waitSeconds"] = json!(86400);
    edit["placements"].as_array_mut().unwrap().push(json!({
        "id":"work-3","from":"work-2","exit":"pending-at-limit",
        "offer":"district.assessment","waitSeconds":21600
    }));
    let preview = plan(root, &edit, true);
    let assessment = &preview["activities"][0];
    assert_eq!(assessment["connection"], "authority");
    assert_eq!(
        assessment["inputs"],
        json!([{"role":"journey-selection","fields":["planRevision","route","stop"]}])
    );
    assert_eq!(
        assessment["wait"],
        json!({"intervalSeconds":21600,"pendingExit":"pending-at-limit"})
    );
    assert_eq!(
        assessment["exits"],
        json!([
            "served",
            "conditional",
            "unserved",
            "withheld",
            "pending-at-limit"
        ])
    );
    let xml = preview["files"]["procedure.bpmn"].as_str().unwrap();
    assert!(xml.contains("<timeDuration>P1D</timeDuration>"));
    assert!(xml.contains("<timeDuration>PT6H</timeDuration>"));
    assert!(xml.contains(r#"attachedToRef="wait-work-2""#));
    assert!(xml.contains(r#"sourceRef="limit-work-2" targetRef="work-3""#));
    assert!(!xml.contains("<conditionExpression>pending"));
    let yaml = preview["files"]["workflow.yaml"].as_str().unwrap();
    assert!(yaml.contains("deadlineSeconds: 432000"));
    assert!(!yaml.contains("86400"));
    save(root, &preview);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], edit);
    assert_eq!(reopened["files"], preview["files"]);
    for bad in [0, 21599, 31536001] {
        edit["placements"][1]["waitSeconds"] = json!(bad);
        plan(root, &edit, false);
    }
    edit["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("waitSeconds");
    plan(root, &edit, false);
    let mut action = choices();
    action["placements"][0]["waitSeconds"] = json!(86400);
    plan(root, &action, false);
    for bad in [0, 31536001] {
        let mut limited = choices();
        limited["limitSeconds"] = json!(bad);
        plan(root, &limited, false);
    }
}

#[test]
fn draft_round_trip_keeps_routes_in_bpmn_and_reports_changed_prerequisites() {
    let temp = installation();
    let root = temp.path();
    let empty = run(root, "author", &["--draft"], true);
    assert_eq!(empty["capability"], "procedure-draft/v1");
    assert_eq!(empty["choices"], json!({"start":null,"placements":[]}));
    let mut choices = choices();
    let preview = plan(root, &choices, true);
    assert!(!root.join("draft").exists());
    assert_eq!(
        missing(&preview, "work-1", "selected", "district.assessment"),
        json!([])
    );
    assert_eq!(
        missing(&preview, "work-1", "incomplete", "district.assessment"),
        json!(["journey-selection"])
    );
    assert!(preview["points"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["from"] == "work-2" && p["exit"] == "conditional"));
    let xml = preview["files"]["procedure.bpmn"].as_str().unwrap();
    assert!(xml.contains("isExecutable=\"false\""));
    assert!(xml.contains("sourceRef=\"work-1\""));
    assert!(!preview["files"]["workflow.yaml"]
        .as_str()
        .unwrap()
        .contains("selected"));
    save(root, &preview);
    fs::remove_file(root.join("choices.json")).unwrap();
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], choices);
    assert_eq!(reopened["files"], preview["files"]);
    choices["start"] = json!("district.registered");
    let changed = plan(root, &choices, true);
    assert_eq!(changed["choices"], choices);
    assert_eq!(
        missing(&changed, "start", "next", "district.selection"),
        json!(["application-reference"])
    );
    assert_eq!(
        missing(&changed, "work-1", "selected", "district.assessment"),
        json!(["journey-selection"])
    );
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        preview["files"]
    );
}

#[test]
fn a_draft_keeps_the_case_reference_that_its_owner_wrote() {
    let temp = installation();
    let root = temp.path();
    // The type and each event that gives it declare the field alike.
    replace_service(root, |service| {
        service.replace(
            "{type: string, minLength: 1, maxLength: 64}",
            "{type: string, pattern: '^[A-Z0-9-]+$', minLength: 1, maxLength: 64}",
        )
    });
    let mut choices = choices();
    let without = workflow_file(&plan(root, &choices, true));
    assert!(without["workflow"].get("caseReference").is_none());
    let reference = json!({"path": "/application", "label": "Application number"});
    choices["caseReference"] = reference.clone();
    let preview = plan(root, &choices, true);
    assert_eq!(preview["choices"], choices);
    assert_eq!(
        workflow_file(&preview)["workflow"]["caseReference"],
        reference
    );
    save(root, &preview);
    fs::remove_file(root.join("choices.json")).unwrap();
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], choices);
    assert_eq!(reopened["files"], preview["files"]);
}

#[test]
fn two_results_use_a_real_exclusive_gateway_and_every_shape_has_a_position() {
    let temp = installation();
    let root = temp.path();
    let mut edit = choices();
    edit["placements"].as_array_mut().unwrap().push(
        json!({"id":"work-3","offer":"district.selection","from":"work-1","exit":"incomplete"}),
    );
    let preview = plan(root, &edit, true);
    let xml =
        roxmltree::Document::parse(preview["files"]["procedure.bpmn"].as_str().unwrap()).unwrap();
    let named = |tag: &str| {
        xml.descendants()
            .filter(|node| node.tag_name().name() == tag)
            .count()
    };
    assert_eq!(named("serviceTask"), 3);
    assert_eq!(named("exclusiveGateway"), 3);
    assert_eq!(named("BPMNShape"), 7);
    assert_eq!(named("BPMNEdge"), named("sequenceFlow"));
    for result in ["selected", "incomplete"] {
        assert!(xml
            .descendants()
            .any(|n| n.tag_name().name() == "conditionExpression"
                && n.text() == Some(result)
                && n.parent().unwrap().attribute("sourceRef") == Some("result-work-1")));
    }
    save(root, &preview);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], edit);
    fs::write(
        root.join("draft/procedure.bpmn"),
        preview["files"]["procedure.bpmn"]
            .as_str()
            .unwrap()
            .replace(">selected</", ">incomplete</"),
    )
    .unwrap();
    run(root, "author", &["--draft"], false);
}

#[test]
fn checking_or_packaging_a_draft_only_installation_identifies_the_working_copy() {
    let temp = installation();
    let root = temp.path();
    let missing = run(root, "check", &[], false);
    assert_eq!(
        missing["diagnostics"][0]["code"],
        "coordinator.definition.read"
    );
    let planned = plan(root, &assigned(), true);
    save(root, &planned);
    let package = root.join("proposed");
    let offline = tempfile::tempdir().unwrap();
    save(offline.path(), &planned);
    for (command, args) in [
        ("check", Vec::new()),
        ("package", vec!["--output", package.to_str().unwrap()]),
    ] {
        let error = run(offline.path(), command, &args, false);
        assert_eq!(
            error["diagnostics"][0]["code"],
            "coordinator.procedure.draft"
        );
        assert!(!package.exists());
    }
    for dir in [root.to_owned(), root.join("draft")] {
        for (command, args) in [
            ("check", Vec::new()),
            ("package", vec!["--output", package.to_str().unwrap()]),
        ] {
            let error = run(&dir, command, &args, false);
            assert_eq!(
                error["diagnostics"][0]["code"],
                "coordinator.procedure.draft"
            );
            assert!(!package.exists());
        }
    }
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        planned["files"]
    );
}

#[test]
fn edited_dependencies_or_additional_draft_files_cannot_be_overwritten() {
    let temp = installation();
    let root = temp.path();
    let edit = choices();
    let report = plan(root, &edit, true);
    save(root, &report);
    let pins = root.join("dependencies.yaml");
    let before = fs::read_to_string(&pins).unwrap();
    fs::write(&pins, format!("# changed\n{before}")).unwrap();
    // The preview says so, and only the owner writes it over the draft.
    let preview = plan(root, &edit, true);
    assert_eq!(
        preview["diagnostics"][0]["code"],
        "procedure.draft.installation-changed"
    );
    assert_eq!(preview["diagnostics"][0]["path"], "/draft/dependencies");
    assert_eq!(
        fs::read_to_string(root.join("draft/workflow.yaml")).unwrap(),
        report["files"]["workflow.yaml"]
    );
    fs::write(&pins, before).unwrap();
    fs::write(root.join("draft/notes"), "Retain my notes").unwrap();
    plan(root, &edit, false);
    assert_eq!(
        fs::read_to_string(root.join("draft/notes")).unwrap(),
        "Retain my notes"
    );
}

#[test]
fn invalid_topology_and_modified_drafts_are_never_silently_replaced() {
    let temp = installation();
    let root = temp.path();
    for (field, value) in [
        ("from", "work-2"),
        ("exit", "missing"),
        ("id", "work-1"),
        ("offer", "district.unknown"),
        ("id", "../outside"),
    ] {
        let mut edit = choices();
        edit["placements"][1][field] = json!(value);
        plan(root, &edit, false);
    }
    let mut edit = choices();
    edit["placements"][1]["from"] = json!("start");
    edit["placements"][1]["exit"] = json!("next");
    plan(root, &edit, false);
    let preview = plan(root, &choices(), true);
    save(root, &preview);
    fs::write(
        root.join("draft/procedure.bpmn"),
        preview["files"]["procedure.bpmn"]
            .as_str()
            .unwrap()
            .replace("false", "true"),
    )
    .unwrap();
    run(root, "author", &["--draft"], false);
    plan(root, &choices(), false);
    let output = temp.path().join("published");
    let refusal = run(
        &root.join("draft"),
        "package",
        &["--output", output.to_str().unwrap()],
        false,
    );
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "coordinator.procedure.draft"
    );
    assert!(!output.exists());
}

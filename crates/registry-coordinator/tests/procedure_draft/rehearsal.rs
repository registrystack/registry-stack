// SPDX-License-Identifier: Apache-2.0
//! Start from installed work, with a separate prediction for each synthetic event.
use super::{assigned, installation, plan, replace_service, run, save};
use serde_json::{json, Value};
use std::{fs, path::Path};

fn direct() -> Value {
    json!({"start":"district.submitted","limitSeconds":86400,
    "placements":[{"id":"work-1","offer":"district.selection","from":"start","exit":"next"}],
    "endings":[
        {"id":"end-1","from":"work-1","exit":"selected","label":"Review seats",
         "followUp":{"office":"placements","work":"Review available seats."}},
        {"id":"end-2","from":"work-1","exit":"incomplete","label":"Check selection",
         "followUp":{"office":"transport","work":"Check with the family."}}
    ]})
}

fn example(finding: &str, ending: &str, office: &str) -> Value {
    let mut body = json!({"state":finding,"application":"application-27"});
    if finding == "selected" {
        body["journey"] = json!({"route":"R9","stop":"S2","planRevision":"7"});
    }
    json!({
        "apiVersion":"id.registrystack.org/formats/coordinator/fixture/v1",
        "kind":"CoordinatorFixture","id":"try-selection","admittedAt":"2026-10-14T00:00:00Z",
        "source":{"trigger":"start","event":{
            "id":"00000000-0000-4000-8000-000000000027",
            "type":"application-submitted-v1","dataschema":"urn:example:district:application-submitted:v1",
            "source":"urn:example:district:test","time":"2026-10-14T00:00:00Z",
            "subject":{"recordReference":"application-27","recordRevision":3},
            "data":{},
            "causation":{"root":"00000000-0000-4000-8000-000000000027","hop":0}
        }},
        "replies":{"work-1":[{"type":"success","value":{"status":200,"body":body}}]},
        "expect":{"input":{"application":"application-27"},
            "reads":[{"step":"work-1","connection":"district","input":{
                "path":"applications/selection","query":{"application":"application-27"}}}],
            "path":["work-1","result-work-1",ending],"state":"completed",
            "outcome":{"type":"named","value":ending},"followUp":office}
    })
}

fn report_example(result: &str, ending: &str, office: &str) -> Value {
    let mut fixture = example("selected", ending, office);
    let response = |finding: &str| {
        json!({"status":200,"body":{
        "route":"R9","stop":"S2","planRevision":"7","finding":finding}})
    };
    fixture["expect"]["reads"]
        .as_array_mut()
        .unwrap()
        .push(json!({
        "step":"work-2","connection":"authority","input":{"path":"stops/assessment",
        "query":{"route":"R9","stop":"S2","planRevision":"7"}}}));
    let timed_out = result == "pending";
    let mut observations = vec![response("pending"); if timed_out { 4 } else { 1 }];
    observations.push(response(result));
    fixture["waits"] = json!({"wait-work-2":{"type":"observations","responses":observations}});
    let mut path = vec!["work-1", "result-work-1", "work-2", "wait-work-2"];
    if !timed_out {
        path.push("result-work-2");
    }
    path.push(ending);
    fixture["expect"]["path"] = json!(path);
    fixture["expect"]["workflowElapsedSeconds"] = json!(if timed_out { 86400 } else { 21600 });
    fixture
}

#[test]
fn deadline_conflict_requires_the_final_poll_before_the_procedure_deadline() {
    let temp = installation();
    let root = temp.path();
    let mut choices = assigned();
    choices["limitSeconds"] = json!(86400);
    // Both the exact day and a 23-hour timer need the fourth six-hour poll.
    for wait in [86400, 82800] {
        choices["placements"][1]["waitSeconds"] = json!(wait);
        let preview = plan(root, &choices, true);
        assert_eq!(preview["rehearsalBlocker"], "deadline-conflict");
        assert_eq!(preview["deadlineConflict"], "work-2");
        save(root, &preview);
        let reopened = run(root, "author", &["--draft"], true);
        assert_eq!(reopened["choices"], choices);
        assert_eq!(reopened["rehearsalBlocker"], "deadline-conflict");
        assert_eq!(reopened["deadlineConflict"], "work-2");
    }
    for mode in ["--rehearse", "--example", "--promote"] {
        let report = run(root, "author", &[mode], false);
        let message = report["diagnostics"][0]["message"].as_str().unwrap();
        assert!(
            message.contains("deadline") && message.contains("wait"),
            "{message}"
        );
        assert!(report.get("files").is_none());
    }
    // Moving the deadline past that check makes the timer ending reachable.
    choices["limitSeconds"] = json!(86401);
    let repaired = plan(root, &choices, true);
    assert!(repaired.get("rehearsalBlocker").is_none());
    assert!(repaired.get("deadlineConflict").is_none());
    save(root, &repaired);
    rehearse(root, &report_example("pending", "end-6", "transport"), true);
}

#[test]
fn deadline_conflict_counts_only_mandatory_waits_on_the_same_branch() {
    let temp = installation();
    let root = temp.path();
    let mut choices = super::choices();
    choices["limitSeconds"] = json!(64800);
    choices["placements"][1]["waitSeconds"] = json!(21601);
    choices["placements"].as_array_mut().unwrap().extend([
        json!({"id":"work-3","offer":"district.selection","from":"work-2","exit":"pending-at-limit"}),
        json!({"id":"work-4","offer":"district.assessment","from":"work-3","exit":"selected","waitSeconds":21600}),
        json!({"id":"work-5","offer":"district.assessment","from":"work-2","exit":"served","waitSeconds":43200}),
    ]);
    // The direct read cannot erase the first 12 hours. The second timer
    // needs six more even though its ending has not yet been connected.
    let blocked = plan(root, &choices, true);
    assert_eq!(blocked["rehearsalBlocker"], "deadline-conflict");
    assert_eq!(blocked["deadlineConflict"], "work-4");
    choices["limitSeconds"] = json!(64801);
    assert!(plan(root, &choices, true).get("rehearsalBlocker").is_none());
    // A settled first GET spends no mandatory time. Sibling waits do not add.
    choices["placements"][2]["exit"] = json!("conditional");
    choices["limitSeconds"] = json!(43201);
    assert!(plan(root, &choices, true).get("rehearsalBlocker").is_none());
    choices["limitSeconds"] = json!(43200);
    assert_eq!(plan(root, &choices, true)["deadlineConflict"], "work-2");

    // Unchosen limits remain incomplete drafts.
    choices.as_object_mut().unwrap().remove("limitSeconds");
    assert!(plan(root, &choices, true).get("rehearsalBlocker").is_none());
    let mut open = super::choices();
    open["limitSeconds"] = json!(21600);
    assert!(plan(root, &open, true).get("rehearsalBlocker").is_none());
}

#[test]
fn native_report_wait_proves_every_route_and_requires_the_final_observation() {
    let temp = installation();
    let root = temp.path();
    let preview = plan(root, &assigned(), true);
    assert!(preview.get("rehearsalBlocker").is_none());
    save(root, &preview);
    let mut immediate = report_example("served", "end-2", "placements");
    immediate["waits"]["wait-work-2"]["responses"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    immediate["expect"]["workflowElapsedSeconds"] = json!(0);
    rehearse(root, &immediate, true);
    let first = &immediate["waits"]["wait-work-2"]["responses"][0];
    immediate["replies"]["work-2"] = json!([{"type":"success","value":first}]);
    rehearse(root, &immediate, false);
    for (finding, end, office) in [
        ("served", "end-2", "placements"),
        ("conditional", "end-3", "accessibility"),
        ("unserved", "end-4", "transport"),
        ("withheld", "end-5", "transport"),
        ("pending", "end-6", "transport"),
    ] {
        let fixture = report_example(finding, end, office);
        let result = rehearse(root, &fixture, true);
        assert_eq!(result["case"]["path"], fixture["expect"]["path"]);
        assert_eq!(result["case"]["followUp"], office);
    }
    let mut early = report_example("pending", "end-6", "transport");
    early["waits"]["wait-work-2"]["responses"]
        .as_array_mut()
        .unwrap()
        .pop();
    rehearse(root, &early, false);
    early["waits"]["wait-work-2"] = json!({"type":"timeout"});
    rehearse(root, &early, false);
    for pointer in [
        "/replies/work-1/0/value/body/application",
        "/waits/wait-work-2/responses/0/body/route",
        "/waits/wait-work-2/responses/1/body/stop",
        "/waits/wait-work-2/responses/1/body/planRevision",
        "/waits/wait-work-2/responses/1/body/finding",
    ] {
        let mut changed = report_example("withheld", "end-5", "transport");
        *changed.pointer_mut(pointer).unwrap() = json!("another");
        rehearse(root, &changed, false);
    }
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        preview["files"]
    );
    assert!(!root.join("workflow.yaml").exists());
}

fn rehearse(root: &Path, fixture: &Value, success: bool) -> Value {
    let file = root.join("fixture.yaml");
    let bytes = serde_norway::to_string(fixture).unwrap();
    fs::write(&file, &bytes).unwrap();
    let report = run(root, "author", &["--rehearse"], success);
    assert_eq!(fs::read_to_string(file).unwrap(), bytes);
    for private in ["application-27", "other-reference-31", "planRevision", "R9"] {
        assert!(!report.to_string().contains(private));
    }
    report
}

#[test]
fn rehearse_a_saved_read_from_both_event_paths_without_activating_or_rewriting_it() {
    let temp = installation();
    let root = temp.path();
    // Planning takes place elsewhere. The installation has only the saved pair.
    let preview = plan(installation().path(), &direct(), true);
    save(root, &preview);
    assert!(!root.join("choices.json").exists());
    for (finding, end, office) in [
        ("selected", "end-1", "placements"),
        ("incomplete", "end-2", "transport"),
    ] {
        let result = rehearse(root, &example(finding, end, office), true);
        assert_eq!(result["capability"], "procedure-rehearsal/v1");
        let case = &result["case"];
        assert_eq!(case["status"], "passed");
        assert_eq!(case["path"], json!(["work-1", "result-work-1", end]));
        assert_eq!(case["state"], "completed");
        assert_eq!(case["outcome"], end);
        assert_eq!(case["sourceTrigger"], "start");
        assert_eq!(case["followUp"], office);
    }
    let package = root.join("output");
    run(root, "check", &[], false);
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        false,
    );
    assert!(!package.exists());
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        preview["files"]
    );
    assert!(!root.join("workflow.yaml").exists());
}

#[test]
fn a_submission_cannot_supply_a_second_application_in_the_payload() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &direct(), true));
    let mut fixture = example("selected", "end-1", "placements");
    rehearse(root, &fixture, true);
    for reference in ["application-21", "application-27"] {
        fixture["source"]["event"]["data"] = json!({"application":reference});
        let refused = rehearse(root, &fixture, false);
        assert_eq!(refused["diagnostics"][0]["path"], "/source/event");
        assert!(!refused.to_string().contains(reference));
    }
}

#[test]
fn rehearsal_uses_the_installed_event_mapping_and_rejects_wrong_predictions_and_replies() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |s| {
        s.replace("required: [subject, data]", "required: [subject]")
            .replace(
                "        data: {type: object, additionalProperties: false}\n",
                "",
            )
            .replace("subject", "data")
            .replace("recordReference", "accession")
    });
    save(root, &plan(root, &direct(), true));
    let mut fixture = example("selected", "end-1", "placements");
    fixture["source"]["event"]["data"] = json!({"accession":"other-reference-31"});
    rehearse(root, &fixture, false);
    fixture["expect"]["input"]["application"] = json!("other-reference-31");
    fixture["replies"]["work-1"][0]["value"]["body"]["application"] = json!("other-reference-31");
    let wrong_read = rehearse(root, &fixture, false);
    assert!(
        wrong_read["diagnostics"][0]["path"]
            .as_str()
            .unwrap()
            .starts_with("/expect/reads"),
        "{wrong_read}"
    );
    fixture["expect"]["reads"][0]["input"]["query"]["application"] = json!("other-reference-31");
    rehearse(root, &fixture, true);
    for key in ["reads", "followUp"] {
        let mut changed = fixture.clone();
        changed["expect"].as_object_mut().unwrap().remove(key);
        rehearse(root, &changed, false);
    }
    let mut wrong_trigger = fixture.clone();
    wrong_trigger["source"]["trigger"] = json!("submitted");
    let declined = rehearse(root, &wrong_trigger, false);
    assert_eq!(declined["diagnostics"][0]["path"], "/source/trigger");
    assert!(declined["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("start"));
    for (pointer, wrong) in [
        ("/source/event/type", json!("another-event")),
        ("/source/event/data/accession", json!(32)),
        ("/expect/followUp", json!("transport")),
        ("/expect/reads/0/connection", json!("other")),
        (
            "/expect/reads/0/input/query",
            json!({"application":"other-reference-31","contact":"unexpected"}),
        ),
        ("/replies/work-1/0/value/body/state", json!("unrecognised")),
        ("/replies/work-1/0/value/body/journey", Value::Null),
    ] {
        let mut changed = fixture.clone();
        *changed.pointer_mut(pointer).unwrap() = wrong;
        rehearse(root, &changed, false);
    }
}

#[test]
fn rehearsal_explains_an_expected_refusal_and_reports_label_warnings() {
    let temp = installation();
    let root = temp.path();
    let mut duplicate = direct();
    duplicate["endings"][1]["label"] = json!("Review seats");
    let preview = plan(root, &duplicate, true);
    assert_eq!(preview["rehearsalBlocker"], "duplicate-ending");
    save(root, &preview);
    let mut example = example("incomplete", "end-2", "transport");
    example["replies"]["work-1"][0] = json!({"type":"refused","code":"product-not-found"});
    example["expect"]["state"] = json!("refused");
    example["expect"]["path"] = json!(["work-1"]);
    example["expect"]["outcome"] = json!({"type":"none"});
    example["expect"]
        .as_object_mut()
        .unwrap()
        .remove("followUp");
    let report = rehearse(root, &example, true);
    assert_eq!(report["case"]["state"], "refused");
    let human = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .arg("author")
        .arg(root)
        .arg("--rehearse")
        .output()
        .unwrap();
    let body = String::from_utf8(human.stdout).unwrap();
    assert!(
        human.status.success() && body.contains("refused") && body.contains("passed"),
        "{body}"
    );
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "coordinator.project.duplicate-step-label"),
        "{report}"
    );
    run(root, "author", &["--rehearse", "--deny-warnings"], false);
}

#[test]
fn rehearsal_names_the_native_step_limit_before_trying_an_oversize_tree() {
    let temp = installation();
    let root = temp.path();
    let mut edit = direct();
    let mut placements = Vec::new();
    let mut endings = Vec::new();
    for n in 1..=22 {
        let from = if n == 1 {
            "start".to_owned()
        } else {
            format!("work-{}", n - 1)
        };
        let exit = if n == 1 { "next" } else { "selected" };
        let id = format!("work-{n}");
        placements.push(json!({"id":id,"offer":"district.selection","from":from,"exit":exit}));
        endings.push(json!({"id":format!("end-{n}"),"from":id,"exit":"incomplete","label":format!("Ask office {n}")}));
    }
    endings.push(json!({"id":"end-23","from":"work-22","exit":"selected","label":"Done"}));
    edit["endings"] = json!([]);
    // 21 reads need at least 22 endings and fit exactly. One more read
    // overflows even if the owner has not named any of the endings yet.
    edit["placements"] = json!(&placements[..21]);
    assert!(plan(root, &edit, true).get("rehearsalBlocker").is_none());
    edit["placements"] = json!(placements);
    assert_eq!(plan(root, &edit, true)["rehearsalBlocker"], "step-limit");
    edit["endings"] = json!(endings);
    let draft = plan(root, &edit, true);
    assert_eq!(draft["rehearsalBlocker"], "step-limit");
    save(root, &draft);
    let report = rehearse(root, &example("selected", "end-1", "placements"), false);
    let message = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        message.contains("64") && message.contains("ending"),
        "{message}"
    );
}

#[test]
fn rehearsal_explains_the_result_limit_for_a_wide_read() {
    let temp = installation();
    let root = temp.path();
    let mut choices = direct();
    let mut results = vec!["selected".to_string(), "incomplete".to_string()];
    for n in 3..=33 {
        let result = format!("option-{n}");
        results.push(result.clone());
        choices["endings"].as_array_mut().unwrap().push(json!({
            "id":format!("end-{n}"),"from":"work-1","exit":result,"label":format!("Finish {n}")}));
    }
    replace_service(root, |s| {
        s.replace(
            "[selected, incomplete]",
            &format!("[{}]", results.join(", ")),
        )
    });
    let draft = plan(root, &choices, true);
    assert_eq!(draft["rehearsalBlocker"], "result-limit");
    save(root, &draft);
    let report = rehearse(root, &example("selected", "end-1", "placements"), false);
    let message = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        message.contains("32") && message.contains("result"),
        "{message}"
    );
}

#[test]
fn rehearsal_requires_a_saved_complete_direct_read_and_intact_bytes() {
    let temp = installation();
    let root = temp.path();
    let fixture = example("selected", "end-1", "placements");
    let mut open = direct();
    open["endings"].as_array_mut().unwrap().pop();
    let mut disconnected = assigned();
    disconnected["endings"].as_array_mut().unwrap().pop();
    for choices in [open, disconnected] {
        let plan = plan(installation().path(), &choices, true);
        save(root, &plan);
        let report = rehearse(root, &fixture, false);
        assert!(report["case"].is_null());
        assert!(
            report["diagnostics"][0]["message"]
                .as_str()
                .unwrap()
                .contains("Say what happens after each result"),
            "{report}"
        );
    }
    let preview = plan(installation().path(), &direct(), true);
    save(root, &preview);
    fs::write(
        root.join("draft/workflow.yaml"),
        format!(
            "{}\n# external edit\n",
            preview["files"]["workflow.yaml"].as_str().unwrap()
        ),
    )
    .unwrap();
    let error = rehearse(root, &fixture, false);
    assert_eq!(
        error["diagnostics"][0]["code"],
        "coordinator.procedure.draft"
    );
    assert!(error["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("draft files do not match"));
    assert!(error["case"].is_null());
    assert!(fs::read_to_string(root.join("draft/workflow.yaml"))
        .unwrap()
        .ends_with("# external edit\n"));
}

// Joining a quicker route must not hide that the slower one has no time left.
#[test]
fn deadline_conflict_follows_the_slowest_route_into_a_shared_activity() {
    let temp = installation();
    let root = temp.path();
    let mut choices = assigned();
    choices["limitSeconds"] = json!(150_000);
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["exit"] != "conditional" && end["exit"] != "pending-at-limit");
    choices["placements"].as_array_mut().unwrap().push(
        json!({"id":"work-3","offer":"district.assessment","from":"work-2","exit":"conditional","waitSeconds":86400}),
    );
    let quick = plan(root, &choices, true);
    assert!(quick.get("rehearsalBlocker").is_none(), "{quick}");
    choices["joins"] = json!([{"from":"work-2","exit":"pending-at-limit","to":"work-3"}]);
    let blocked = plan(root, &choices, true);
    assert_eq!(blocked["rehearsalBlocker"], "deadline-conflict");
    assert_eq!(blocked["deadlineConflict"], "work-3");
    choices["limitSeconds"] = json!(200_000);
    assert!(plan(root, &choices, true).get("rehearsalBlocker").is_none());
}

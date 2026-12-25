// SPDX-License-Identifier: Apache-2.0
//! An office answers a question on one branch before both reach one ending.
use super::{plan, run, save, workflow_file};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use std::{fs, path::Path};

const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

pub(super) fn installation() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/officer-answer");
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

fn read_yaml(path: &Path) -> Value {
    Reader::new("test.yaml")
        .scan(&fs::read(path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

// Install a synthetic variation of the service under its own verified pins.
fn vary(root: &Path, edit: impl FnOnce(&mut Value)) {
    let dir = root.join("packs/district");
    let mut service = read_yaml(&dir.join("service.yaml"));
    edit(&mut service);
    let service = service.to_string();
    let mut pack = read_yaml(&dir.join("pack.yaml"));
    pack["members"]["service.yaml"] = json!(sha256_uri(service.as_bytes()));
    let pack = pack.to_string();
    let mut dependencies = read_yaml(&root.join("dependencies.yaml"));
    dependencies["releases"]["district"]["digest"] = json!(sha256_uri(pack.as_bytes()));
    fs::write(dir.join("service.yaml"), service).unwrap();
    fs::write(dir.join("pack.yaml"), pack).unwrap();
    fs::write(root.join("dependencies.yaml"), dependencies.to_string()).unwrap();
}

// Run the portable executable by itself after changing one answer. The
// installation check would otherwise refuse the altered fixture first.
fn answered(files: &Value, fixture: &str, edit: &dyn Fn(&mut Value), success: bool) -> Value {
    let checked = install(files);
    let root = checked.path();
    let path = root.join(fixture);
    let mut content = read_yaml(&path);
    edit(&mut content["waits"]["wait-work-3"]["value"]);
    fs::write(&path, content.to_string()).unwrap();
    fs::rename(root.join("packs"), root.join("set-aside")).unwrap();
    fs::rename(
        root.join("dependencies.yaml"),
        root.join("set-aside/dependencies.yaml"),
    )
    .unwrap();
    run(root, "test", &[], success)
}

fn ending(id: &str, from: &str, exit: &str, label: &str, office: &str) -> Value {
    json!({"id":id,"from":from,"exit":exit,"label":label,"meaning":super::meaning(exit),
        "followUp":{"office":office,"work":"Review the journey."}})
}

// Every result of the stop check goes straight to an office.
fn base() -> Value {
    json!({"start":"district.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"transport","work":"Review the unfinished journey."},
        "placements":[
            placed("work-1", "selection", "start", "next"),
            placed("work-2", "assessment", "work-1", "selected")],
        "endings":[
            ending("end-1","work-2","served","Seat review","placements"),
            ending("end-2","work-1","incomplete","Journey incomplete","transport"),
            ending("end-3","work-2","unserved","Stop not served","transport"),
            ending("end-4","work-2","conditional","Access review","accessibility"),
            ending("end-5","work-2","withheld","Publication review","transport"),
            ending("end-6","work-2","pending-at-limit","Report outstanding","transport")]})
}

// Ask an office when conditions apply, and leave every other result alone.
fn ask_when_conditional(edit: &mut Value) {
    let placements = edit["placements"].as_array_mut().unwrap();
    placements.push(
        json!({"id":"work-3","offer":"district.opinion","from":"work-2","exit":"conditional",
        "office":"accessibility","waitSeconds":1_209_600}),
    );
    placements.push(placed("work-4", "arrangements", "work-3", "approved"));
    let endings = edit["endings"].as_array_mut().unwrap();
    endings[3]["from"] = json!("work-3");
    endings[3]["exit"] = json!("not-suitable");
    endings.push(ending(
        "end-7",
        "work-3",
        "pending-at-limit",
        "No opinion in time",
        "regional-access",
    ));
    edit["joins"] = json!([
        {"from":"work-4","exit":"arranged","to":"end-1"},
        {"from":"work-4","exit":"refused","to":"end-4"},
        {"from":"work-3","exit":"closed-without-answer","to":"end-4"}]);
}

pub(super) fn journey() -> Value {
    let mut edit = base();
    ask_when_conditional(&mut edit);
    edit
}

// Each example changes the results after the same application and journey.
fn example(id: &str, results: &[&str], end: (&str, &str)) -> Value {
    let shown = json!({"route":"R11","stop":"S7","planRevision":"2"});
    let mut reads = Vec::new();
    for (index, result) in results.iter().enumerate() {
        let mut read = json!({"id":format!("work-{}",index+1),"query":shown,"result":result});
        if index == 0 {
            read["query"] = json!({"application":"application-21"});
        }
        if *result == "selected" {
            read["output"] = shown.clone();
            read["output"]["planDigest"] = json!(DIGEST);
        }
        // The second reading settles one report, the last allowed one another.
        match *result {
            "conditional" => read["pending"] = json!(1),
            "unserved" => read["pending"] = json!(4),
            _ => {}
        }
        if *result == "approved" {
            read["output"] = json!({"arrangement":"boarding-ramp"});
        }
        if index == 3 {
            read["query"]["arrangement"] = json!("boarding-ramp");
        }
        reads.push(read);
    }
    json!({"id":id,"start":{"application":"application-21"},
        "events":{"district.submitted":{"/subject/recordReference":"application-21"}},
        "reads":reads,"ending":end.0,"office":end.1})
}

fn base_examples() -> Vec<Value> {
    let stop = |id: &str, result: &str, end| example(id, &["selected", result], end);
    vec![
        stop("served", "served", ("end-1", "placements")),
        stop("conditional", "conditional", ("end-4", "accessibility")),
        example("incomplete", &["incomplete"], ("end-2", "transport")),
        stop("unserved", "unserved", ("end-3", "transport")),
        stop("withheld", "withheld", ("end-5", "transport")),
        stop("pending", "pending-at-limit", ("end-6", "transport")),
    ]
}

// The example of a conditional report keeps its name with a new prediction.
pub(super) fn examples() -> Vec<Value> {
    let access = ("end-4", "accessibility");
    let asked = |id: &str, results: &[&str], end| {
        example(id, &[&["selected", "conditional"], results].concat(), end)
    };
    let mut all = base_examples();
    all[1] = asked(
        "conditional",
        &["approved", "arranged"],
        ("end-1", "placements"),
    );
    all.extend([
        asked("refused", &["approved", "refused"], access),
        asked("not-suitable", &["not-suitable"], access),
        asked("closed", &["closed-without-answer"], access),
        asked(
            "no-answer",
            &["pending-at-limit"],
            ("end-7", "regional-access"),
        ),
    ]);
    all
}

fn try_example(root: &Path, input: &Value, success: bool) -> Value {
    fs::write(root.join("example.json"), input.to_string()).unwrap();
    run(root, "author", &["--example"], success)
}

pub(super) fn promote(root: &Path, examples: &[Value], success: bool) -> Value {
    fs::write(
        root.join("examples.json"),
        json!({"project":{"id":"seat-review","label":"Review the journey"},"examples":examples})
            .to_string(),
    )
    .unwrap();
    run(root, "author", &["--promote", "--deny-warnings"], success)
}

pub(super) fn install(files: &Value) -> tempfile::TempDir {
    let dir = installation();
    fs::create_dir_all(dir.path().join("fixtures")).unwrap();
    for (name, body) in files.as_object().unwrap() {
        fs::write(dir.path().join(name), body.as_str().unwrap()).unwrap();
    }
    dir
}

fn point<'a>(report: &'a Value, from: &str, exit: &str) -> &'a Value {
    report["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["from"] == from && p["exit"] == exit)
        .unwrap()
}

fn drop_routes(edit: &mut Value, list: &str, from: &str, exit: &str) {
    edit[list]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["from"] != from || r["exit"] != exit);
}

#[test]
fn an_empty_installation_offers_a_question_without_a_route_or_an_answer() {
    let temp = installation();
    let report = run(temp.path(), "author", &["--draft"], true);
    assert_eq!(report["choices"], json!({"start":null,"placements":[]}));
    let stop = report["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "district.assessment")
        .unwrap();
    assert_eq!(
        stop["exits"],
        json!([
            "served",
            "conditional",
            "unserved",
            "withheld",
            "pending-at-limit"
        ])
    );
    assert_eq!(stop["wait"]["intervalSeconds"], 21_600);
    let ask = report["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "district.opinion")
        .unwrap();
    assert_eq!(ask["kind"], "ask-for-answer");
    assert!(ask.get("request").is_none());
    assert_eq!(
        ask["exits"],
        json!([
            "approved",
            "not-suitable",
            "closed-without-answer",
            "pending-at-limit"
        ])
    );
    let question = &ask["question"];
    assert_eq!(question["purpose"], "answer");
    assert_eq!(question["answers"][0]["label"], "Approved");
    assert_eq!(
        question["answers"][0]["supplies"]["fields"],
        json!([{"name":"arrangement","label":"Recommended arrangement","values":["boarding-ramp","escort"]}])
    );
    assert!(question["answers"][1].get("supplies").is_none());
    assert_eq!(question["offices"][0]["office"], "accessibility");
    assert_eq!(
        question["offices"][0]["policy"]["id"],
        "accessibility-opinion"
    );
    assert_eq!(
        question["noAnswer"],
        json!({"taskStaysOpen":true,"followUpRequired":true})
    );
}

#[test]
fn an_answer_drives_later_work_before_both_branches_reach_one_review() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &journey(), true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    let flow = workflow_file(&report)["workflow"]["bindings"].clone();
    assert_eq!(
        flow["work-4"]["input"]["fields"]["query"]["fields"]["arrangement"],
        json!({"type":"step","step":"wait-work-3","path":"/result/arrangement"})
    );
    let policy = &flow["work-3"]["input"]["fields"]["policy"]["value"];
    assert_eq!(policy["id"], "accessibility-opinion");
    assert!(policy["digest"].as_str().unwrap().starts_with("sha256:"));
    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], report["files"]);
    assert_eq!(reopened["choices"], report["choices"]);

    for input in examples() {
        let tried = try_example(root, &input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
        assert_eq!(tried["case"]["followUp"], input["office"], "{input}");
    }
    let promoted = promote(root, &examples(), true);
    let checked = install(&promoted["files"]);
    let root = checked.path();
    run(root, "check", &["--deny-warnings"], true);
    let tests = run(root, "test", &[], true);
    assert_eq!(
        tests["fixtures"].as_array().map(Vec::len),
        Some(examples().len()),
        "{tests}"
    );
    let package = root.join("package");
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        true,
    );
    let revised = run(root, "author", &["--draft"], true);
    let mut expected = report["choices"].clone();
    expected["examples"] = json!(examples());
    assert_eq!(revised["choices"], expected);
    assert_eq!(
        revised["files"]["procedure.bpmn"],
        report["files"]["procedure.bpmn"]
    );
}

// An owner checks the journey first and adds the question to it later. Only the
// conditional result changes, and the first version keeps working meanwhile.
#[test]
fn a_checked_journey_can_ask_an_office_without_changing_its_other_results() {
    let temp = installation();
    save(temp.path(), &plan(temp.path(), &base(), true));
    let first = promote(temp.path(), &base_examples(), true);
    let checked = install(&first["files"]);
    let root = checked.path();
    let version = run(root, "check", &["--deny-warnings"], true);
    assert_eq!(version["workflowVersion"], "1");
    let tests = run(root, "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().unwrap().len(), 6);

    let opened = run(root, "author", &["--draft"], true);
    let mut edit = opened["choices"].clone();
    let mut expected = base();
    expected["examples"] = json!(base_examples());
    assert_eq!(edit, expected);
    ask_when_conditional(&mut edit);
    edit["examples"] = json!(examples());
    let report = plan(root, &edit, true);
    assert_eq!(report["rehearsalBlocker"], Value::Null);
    save(root, &report);
    let promoted = promote(root, &examples(), true);
    let unchanged = run(root, "check", &["--deny-warnings"], true);
    assert_eq!(unchanged["workflowRevision"], version["workflowRevision"]);

    let steps = |report: &Value| workflow_file(report)["workflow"]["bindings"].clone();
    let (before, after) = (steps(&first), steps(&promoted));
    for (id, step) in before.as_object().unwrap() {
        if id != "end-4" {
            assert_eq!(&after[id], step, "{id}");
        }
    }
    for (name, body) in first["files"].as_object().unwrap() {
        if name.starts_with("fixtures/") {
            let kept = promoted["files"][name] == *body;
            assert_eq!(kept, name != "fixtures/conditional.yaml", "{name}");
        }
    }

    // Asking from the start gives the same steps as adding the question later.
    let temp = installation();
    save(temp.path(), &plan(temp.path(), &journey(), true));
    let direct = promote(temp.path(), &examples(), true);
    assert_eq!(after, steps(&direct));
    let revised = install(&promoted["files"]);
    let version = run(revised.path(), "check", &["--deny-warnings"], true);
    assert_eq!(version["workflowVersion"], "2");
    run(revised.path(), "test", &[], true);
}

// Selecting another eligible office changes the policy the request is bound to
// and stays selected when the checked project is opened again.
#[test]
fn the_second_eligible_office_survives_save_check_and_reopen() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    edit["placements"][2]["office"] = json!("regional-access");
    let report = plan(root, &edit, true);
    let bindings = &workflow_file(&report)["workflow"]["bindings"];
    let policy = bindings["work-3"]["input"]["fields"]["policy"]["value"].clone();
    let offered = report["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "district.opinion")
        .unwrap();
    assert_eq!(offered["question"]["offices"][1]["policy"], policy);
    assert_eq!(policy["id"], "regional-access-opinion");
    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], report["choices"]);

    let promoted = promote(root, &examples(), true);
    let checked = install(&promoted["files"]);
    super::check_explained_offices(
        checked.path(),
        &promoted["files"],
        "work-3",
        ("regional-access", "Regional access"),
        ("transport", "Transport", "Review the unfinished journey."),
    );
    let revised = run(checked.path(), "author", &["--draft"], true);
    let placement = &revised["choices"]["placements"][2];
    assert_eq!(placement["office"], "regional-access");
    // Changing only the recorded office must not pass as the reviewed project.
    let path = checked.path().join("workflow.yaml");
    let text = fs::read_to_string(&path).unwrap();
    let changed = text.replacen("office: regional-access", "office: accessibility", 1);
    assert_ne!(text, changed);
    fs::write(&path, changed).unwrap();
    run(checked.path(), "check", &[], false);
}

// The officer sees more than the three displayed fields. The report names the
// source of everything that leaves, and it matches the request that is sent.
#[test]
fn the_question_lists_its_reference_and_subject_apart_from_the_displayed_fields() {
    let temp = installation();
    let report = plan(temp.path(), &journey(), true);
    let question = &report["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "district.opinion")
        .unwrap()["question"];
    let names = |rows: &Value| {
        rows.as_array()
            .unwrap()
            .iter()
            .map(|row| row["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&question["show"]), ["planRevision", "route", "stop"]);
    let sent = question["alsoSent"].as_array().unwrap();
    assert_eq!(
        names(&question["alsoSent"]),
        [
            "requesterReference",
            "subject.source",
            "subject.type",
            "subject.id",
            "subject.version",
            "subject.digest"
        ]
    );
    let bindings = &workflow_file(&report)["workflow"]["bindings"];
    let input = &bindings["work-3"]["input"]["fields"];
    let mut outgoing = input["subject"]["fields"].as_object().unwrap().len();
    assert_eq!(
        names(&question["show"]).len(),
        input["context"]["fields"]["snapshot"]["fields"]
            .as_object()
            .unwrap()
            .len()
    );
    outgoing += usize::from(input.get("requesterReference").is_some());
    assert_eq!(outgoing, sent.len());
    for row in sent {
        let name = row["name"].as_str().unwrap();
        let member = match name.strip_prefix("subject.") {
            Some(field) => &input["subject"]["fields"][field],
            None => &input[name],
        };
        if let Some(value) = row.get("value") {
            assert_eq!(member, &json!({"type":"literal","value":value}));
        } else {
            let field = row["field"].as_str().unwrap();
            let expected = match row["role"].as_str().unwrap() {
                "application-reference" => json!({"type":"input","path":format!("/{field}")}),
                _ => json!({"type":"step","step":"work-1","path":member["path"]}),
            };
            assert_eq!(member, &expected, "{name}");
            assert!(member["path"].as_str().unwrap().ends_with(field));
        }
    }
    // The application and the plan digest are disclosed, though not displayed.
    assert_eq!(sent[0]["field"], "application");
    assert_eq!(sent[5]["field"], "planDigest");
    for hidden in ["application", "planDigest"] {
        assert!(!question["show"].to_string().contains(hidden));
    }
}

#[test]
fn a_shared_step_cannot_use_an_answer_one_of_its_routes_does_not_have() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    drop_routes(&mut edit, "endings", "work-2", "served");
    drop_routes(&mut edit, "joins", "work-4", "arranged");
    edit["endings"].as_array_mut().unwrap().push(ending(
        "end-1",
        "work-4",
        "arranged",
        "Seat review",
        "placements",
    ));
    let open = plan(root, &edit, true);
    assert_eq!(
        point(&open, "work-2", "served")["destinations"],
        json!([
            {"id":"work-3"},
            {"id":"work-4","missing":[{"id":"work-4","role":"access-opinion","from":[]}]},
            {"id":"end-2"},{"id":"end-3"},{"id":"end-4"},{"id":"end-5"},{"id":"end-6"},{"id":"end-7"},{"id":"end-1"}
        ])
    );
    assert_eq!(open["rehearsalBlocker"], Value::Null);
    save(root, &open);

    let join = edit["joins"].as_array().unwrap().len();
    let mut shared = edit.clone();
    shared["joins"]
        .as_array_mut()
        .unwrap()
        .push(json!({"from":"work-2","exit":"served","to":"work-4"}));
    // The same mistake is explained when the route without an answer came first.
    let mut first = edit.clone();
    first["placements"][3]["from"] = json!("work-2");
    first["placements"][3]["exit"] = json!("served");
    first["joins"]
        .as_array_mut()
        .unwrap()
        .push(json!({"from":"work-3","exit":"approved","to":"work-4"}));
    for (choices, path) in [
        (&shared, format!("/joins/{join}")),
        (&first, "/placements/3".to_owned()),
    ] {
        let refused = plan(root, choices, false);
        assert!(refused.get("files").is_none());
        let finding = &refused["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.procedure.join", "{refused}");
        assert_eq!(finding["path"], path, "{refused}");
        let message = finding["message"].as_str().unwrap();
        for part in [
            "served",
            "Check whether the stop is served",
            "Accessibility opinion",
            "Check access arrangements",
        ] {
            assert!(message.contains(part), "{message}");
        }
    }
    assert_eq!(
        run(root, "author", &["--draft"], true)["files"],
        open["files"]
    );
}

#[test]
fn a_question_needs_an_eligible_office_and_a_handover_when_no_answer_arrives() {
    let temp = installation();
    let root = temp.path();
    let blocker = |edit: &Value| plan(root, edit, true)["rehearsalBlocker"].clone();
    let mut edit = journey();
    edit["placements"][2]
        .as_object_mut()
        .unwrap()
        .remove("office");
    assert_eq!(blocker(&edit), "question-office");
    for office in ["placements", "unknown"] {
        edit["placements"][2]["office"] = json!(office);
        plan(root, &edit, false);
    }
    let mut edit = journey();
    edit["placements"][1]["office"] = json!("accessibility");
    plan(root, &edit, false);
    let mut edit = journey();
    edit["endings"][6]
        .as_object_mut()
        .unwrap()
        .remove("followUp");
    assert_eq!(blocker(&edit), "question-follow-up");
    let mut edit = journey();
    edit.as_object_mut().unwrap().remove("deadlineFollowUp");
    assert_eq!(blocker(&edit), "deadline-follow-up");
    let mut edit = journey();
    edit["limitSeconds"] = json!(1_209_600);
    let report = plan(root, &edit, true);
    assert_eq!(report["rehearsalBlocker"], "deadline-conflict");
    assert_eq!(report["deadlineConflict"], "work-3");
    // Work cannot continue as if an open question had been answered.
    let mut edit = journey();
    drop_routes(&mut edit, "endings", "work-3", "pending-at-limit");
    edit["placements"].as_array_mut().unwrap().push(placed(
        "work-5",
        "assessment",
        "work-3",
        "pending-at-limit",
    ));
    plan(root, &edit, false);
}

#[test]
fn only_forward_routes_to_an_existing_destination_can_join() {
    let temp = installation();
    let root = temp.path();
    // The unchanged journey must plan, so that only the edited join can fail.
    let control = plan(root, &journey(), true);
    assert!(control["files"].is_object());
    let back = "returns to an activity that comes before it";
    for (from, exit, to, reason) in [
        ("work-4", "arranged", "work-1", back),
        ("work-4", "arranged", "work-4", back),
        ("work-4", "arranged", "end-9", "not in the procedure"),
        (
            "work-4",
            "unknown",
            "end-1",
            "does not start at an open result",
        ),
        ("work-2", "served", "end-4", "already leads to"),
        ("start", "next", "end-1", "does not start at an open result"),
    ] {
        let mut edit = journey();
        edit["joins"][0] = json!({"from":from,"exit":exit,"to":to});
        let refused = plan(root, &edit, false);
        assert!(refused.get("files").is_none());
        let finding = &refused["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.procedure.join", "{refused}");
        assert_eq!(finding["path"], "/joins/0", "{refused}");
        let message = finding["message"].as_str().unwrap();
        assert!(message.contains(reason), "{to}: {message}");
    }
}

#[test]
fn an_answer_dependent_prediction_must_agree_with_the_question_and_its_answer() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let good = examples().remove(1);
    for (pointer, bad, path) in [
        (
            "/reads/3/query/arrangement",
            json!("escort"),
            Some("/expect/reads/3"),
        ),
        ("/reads/2/query/stop", json!("S9"), Some("/expect/reads/2")),
        ("/reads/2/output/arrangement", json!("walk"), None),
        ("/reads/2/output", Value::Null, None),
        ("/reads/2/result", json!("not-suitable"), None),
        ("/reads/2/pending", json!(1), None),
        ("/reads/3/result", json!("refused"), None),
        ("/office", json!("accessibility"), None),
    ] {
        let mut changed = good.clone();
        if let Some(value) = changed.pointer_mut(pointer) {
            *value = bad;
        } else {
            changed["reads"][2]["pending"] = bad;
        }
        let refused = try_example(root, &changed, false);
        assert!(!refused.to_string().contains("application-21"));
        if let Some(path) = path {
            assert_eq!(refused["diagnostics"][0]["path"], path, "{refused}");
        }
    }
}

// Reviewed answers are bound to the exact policy, subject and request. A
// label does not turn an approval or another office's answer into a result.
#[test]
fn incomplete_or_mismatched_answers_cannot_continue() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let promoted = promote(root, &examples(), true);
    let wrong = |edit: &dyn Fn(&mut Value)| {
        answered(&promoted["files"], "fixtures/conditional.yaml", edit, false);
    };
    wrong(&|answer| {
        answer.as_object_mut().unwrap().remove("result");
    });
    wrong(&|answer| answer["result"] = json!({}));
    wrong(&|answer| answer["result"]["arrangement"] = json!("walk"));
    wrong(&|answer| answer["outcome"] = json!("other"));
    wrong(&|answer| answer["requestId"] = json!("00000000-0000-4000-8000-0000000000ff"));
    wrong(&|answer| answer["subject"]["version"] = json!("3"));
    wrong(&|answer| answer["policy"]["id"] = json!("regional-access-opinion"));
    wrong(&|answer| {
        answer["status"] = json!("approved");
        answer.as_object_mut().unwrap().remove("result");
    });
}

// Only the office's system can close a question. An answer that carries the
// reserved name is refused even where closure has a destination of its own.
#[test]
fn an_answer_cannot_take_the_route_of_a_closed_question() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    drop_routes(&mut edit, "joins", "work-3", "closed-without-answer");
    edit["endings"].as_array_mut().unwrap().push(ending(
        "end-8",
        "work-3",
        "closed-without-answer",
        "Question closed",
        "transport",
    ));
    save(root, &plan(root, &edit, true));
    let mut inputs = examples();
    let input = inputs.iter_mut().find(|i| i["id"] == "closed").unwrap();
    input["ending"] = json!("end-8");
    input["office"] = json!("transport");
    let promoted = promote(root, &inputs, true);
    let closed = |edit: &dyn Fn(&mut Value), success| {
        answered(&promoted["files"], "fixtures/closed.yaml", edit, success)
    };
    for status in ["cancelled", "superseded"] {
        closed(&|answer| answer["status"] = json!(status), true);
    }
    for outcome in ["closed-without-answer", "pending-at-limit", "other"] {
        closed(
            &|answer| {
                answer["status"] = json!("answered");
                answer["outcome"] = json!(outcome);
            },
            false,
        );
    }
    closed(&|answer| answer["status"] = json!("answered"), false);
}

// A question can follow the event directly, so some paths read nothing.
#[test]
fn a_question_directly_after_the_event_can_be_checked_and_reopened() {
    let temp = installation();
    let root = temp.path();
    let direct = |service: &mut Value| {
        // Only the submission supplies the plan along with the application.
        service["starts"]
            .as_object_mut()
            .unwrap()
            .remove("received");
        let selection = service["types"]["journey-selection"]["properties"].clone();
        for field in ["planRevision", "planDigest"] {
            let role = &mut service["types"]["application-reference"];
            role["properties"][field] = selection[field].clone();
            role["required"].as_array_mut().unwrap().push(json!(field));
            let start = &mut service["starts"]["submitted"];
            let data = &mut start["event"]["properties"]["data"];
            data["properties"][field] = selection[field].clone();
            if data["required"].is_null() {
                data["required"] = json!([]);
            }
            data["required"].as_array_mut().unwrap().push(json!(field));
            start["input"]["fields"][field] =
                json!({"type":"input","path":format!("/data/{field}")});
        }
        let offer = &mut service["offers"]["opinion"];
        offer["inputs"] = json!({"request":"application-reference"});
        offer["question"]["show"] =
            json!({"planRevision":{"slot":"request","field":"planRevision"}});
        for (key, field) in [
            ("versionFrom", "planRevision"),
            ("digestFrom", "planDigest"),
        ] {
            offer["question"]["subject"][key] = json!({"slot":"request","field":field});
        }
    };
    vary(root, direct);
    let report = plan(
        root,
        &json!({"start":"district.submitted","limitSeconds":2_592_000,
            "deadlineFollowUp":{"office":"transport","work":"Review the unfinished journey."},
            "placements":[{"id":"work-1","offer":"district.opinion","from":"start","exit":"next",
                "office":"regional-access","waitSeconds":1_209_600}],
            "endings":[
                ending("end-1","work-1","approved","Suitable","placements"),
                ending("end-2","work-1","not-suitable","Not suitable","transport"),
                ending("end-3","work-1","closed-without-answer","Closed","transport"),
                ending("end-4","work-1","pending-at-limit","No answer","accessibility")]}),
        true,
    );
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    save(root, &report);
    let inputs = [
        ("approved", "end-1", "placements"),
        ("not-suitable", "end-2", "transport"),
        ("closed-without-answer", "end-3", "transport"),
        ("pending-at-limit", "end-4", "accessibility"),
    ]
    .map(|(result, end, office)| {
        let mut read = json!({"id":"work-1","query":{"planRevision":"2"},"result":result});
        if result == "approved" {
            read["output"] = json!({"arrangement":"escort"});
        }
        json!({"id":result,"ending":end,"office":office,"reads":[read],
            "start":{"application":"application-21","planRevision":"2","planDigest":DIGEST},
            "events":{"district.submitted":{"/subject/recordReference":"application-21",
                "/data/planRevision":"2","/data/planDigest":DIGEST}}})
    });
    let promoted = promote(root, &inputs, true);
    let checked = install(&promoted["files"]);
    let root = checked.path();
    vary(root, direct);
    run(root, "check", &["--deny-warnings"], true);
    let tests = run(root, "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().map(Vec::len), Some(4));
    let mut expected = report["choices"].clone();
    expected["examples"] = json!(inputs);
    let revised = run(root, "author", &["--draft"], true);
    assert_eq!(revised["choices"], expected);
    // A prediction removed from the fixture is still a changed project.
    let path = root.join("fixtures/approved.yaml");
    let mut fixture = read_yaml(&path);
    fixture["expect"].as_object_mut().unwrap().remove("reads");
    fs::write(&path, fixture.to_string()).unwrap();
    run(root, "check", &[], false);
}

#[test]
fn two_offices_cannot_share_one_reviewed_policy() {
    let temp = installation();
    let root = temp.path();
    vary(root, |service| {
        let offices = &mut service["offers"]["opinion"]["question"]["offices"];
        offices["regional-access"] = offices["accessibility"].clone();
    });
    let refused = run(root, "author", &["--draft"], false);
    let finding = &refused["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.pack.contract", "{refused}");
    let message = finding["message"].as_str().unwrap();
    for office in ["accessibility", "regional-access"] {
        assert!(message.contains(office), "{message}");
    }
}

// Planning and discovery give the same guidance on an unanswered question.
#[test]
fn an_unanswered_question_offers_only_an_ending() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    drop_routes(&mut edit, "endings", "work-3", "pending-at-limit");
    let report = plan(root, &edit, true);
    let open = point(&report, "work-3", "pending-at-limit");
    assert_eq!(open["endingOnly"], true);
    assert_eq!(open["available"], json!([]));
    assert_eq!(
        open["destinations"],
        json!([{"id":"end-1"},{"id":"end-2"},{"id":"end-3"},{"id":"end-4"},{"id":"end-5"},{"id":"end-6"}])
    );
    assert!(point(&report, "work-3", "approved")
        .get("endingOnly")
        .is_none());

    let mut route = vec![
        "--start",
        "district.submitted",
        "--after",
        "district.selection=selected",
        "--after",
        "district.assessment=conditional",
        "--after",
        "district.opinion=pending-at-limit",
    ];
    let found = run(root, "author", &route, true);
    assert_eq!(found["endingOnly"], true);
    assert_eq!(found["activities"], json!([]));
    route.extend(["--after", "district.assessment=served"]);
    run(root, "author", &route, false);
}

// Unfinished work stays editable, and the owner learns what is missing.
#[test]
fn a_step_without_its_information_is_named_before_rehearsal() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    edit["placements"][3]["from"] = json!("work-2");
    edit["placements"][3]["exit"] = json!("served");
    edit["endings"][0]["from"] = json!("work-3");
    edit["endings"][0]["exit"] = json!("approved");
    let report = plan(root, &edit, true);
    assert_eq!(report["rehearsalBlocker"], "missing-input", "{report}");
    assert_eq!(
        report["missingInputs"],
        json!([{"id":"work-4","roles":["access-opinion"]}])
    );
    save(root, &report);
    assert_eq!(
        run(root, "author", &["--draft"], true)["missingInputs"],
        report["missingInputs"]
    );
    let refused = promote(root, &examples(), false);
    let message = refused["diagnostics"][0]["message"].as_str().unwrap();
    for part in ["Check access arrangements", "Accessibility opinion"] {
        assert!(message.contains(part), "{message}");
    }
}

// Saving asks for an example of each answer. Before that, answers that share a
// destination count once, so that a version saved without them still opens.
#[test]
fn answers_with_one_shared_ending_do_not_use_up_the_example_limit() {
    let temp = installation();
    let root = temp.path();
    let answers = (0..30)
        .map(|n| format!("answer-{n}"))
        .chain(["approved".into()])
        .collect::<Vec<String>>();
    vary(root, |service| {
        let question = &mut service["offers"]["opinion"]["question"];
        question["answers"] = json!({});
        for answer in &answers {
            question["answers"][answer] = json!({"label":answer});
        }
    });
    let mut edit = journey();
    let asked = |id: &str, from: &str, exit: &str| {
        json!({"id":id,"offer":"district.opinion","from":from,"exit":exit,
            "office":"accessibility","waitSeconds":3600})
    };
    edit["placements"] = json!([
        edit["placements"][0],
        asked("work-2", "work-1", "selected"),
        asked("work-3", "work-2", "approved")
    ]);
    edit["endings"] = json!([
        ending("end-1", "work-1", "incomplete", "Incomplete", "transport"),
        ending(
            "end-2",
            "work-2",
            "closed-without-answer",
            "Review",
            "transport"
        ),
        ending(
            "end-3",
            "work-2",
            "pending-at-limit",
            "No answer",
            "transport"
        )
    ]);
    let mut joins = vec![
        json!({"from":"work-3","exit":"pending-at-limit","to":"end-3"}),
        json!({"from":"work-3","exit":"closed-without-answer","to":"end-2"}),
        json!({"from":"work-3","exit":"approved","to":"end-2"}),
    ];
    for work in ["work-2", "work-3"] {
        for answer in &answers[..30] {
            joins.push(json!({"from":work,"exit":answer,"to":"end-2"}));
        }
    }
    edit["joins"] = json!(joins);
    let report = plan(root, &edit, true);
    assert!(
        report.get("rehearsalBlocker").is_none(),
        "{}",
        report["rehearsalBlocker"]
    );
}

// The checked project keeps the difference between an answer and an approval.
#[test]
fn a_checked_question_is_presented_as_an_answer() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let promoted = promote(root, &examples(), true);
    let activities = &workflow_file(&promoted)["workflow"]["activities"];
    assert_eq!(activities["work-3"]["kind"], "ask-for-answer");
    let checked = install(&promoted["files"]);
    let explained = run(checked.path(), "check", &["--explain"], true).to_string();
    assert!(explained.contains("ask-for-answer"));
    assert!(!explained.contains("ask-for-decision"));
}

fn asked(id: &str, from: &str, exit: &str, office: &str) -> Value {
    json!({"id":id,"offer":"district.opinion","from":from,"exit":exit,
        "office":office,"waitSeconds":3600})
}

fn placed(id: &str, offer: &str, from: &str, exit: &str) -> Value {
    let mut step = json!({"id":id,"offer":format!("district.{offer}"),"from":from,"exit":exit});
    if offer == "assessment" {
        step["waitSeconds"] = json!(86_400);
    }
    step
}

// Two offices answered on one route and one office on the other. Coordinator
// must not decide whose answer the shared step uses.
#[test]
fn a_join_never_chooses_between_two_answers() {
    let temp = installation();
    let root = temp.path();
    let mut edit = json!({"start":"district.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"transport","work":"Review the unfinished journey."},
        "placements":[
        placed("work-1", "selection", "start", "next"),
        asked("work-2", "work-1", "selected", "accessibility"),
        placed("work-3", "assessment", "work-2", "approved"),
        asked("work-4", "work-3", "conditional", "regional-access"),
        placed("work-5", "arrangements", "work-3", "served")]});
    let open = plan(root, &edit, true);
    let destinations = &point(&open, "work-4", "approved")["destinations"];
    assert_eq!(
        destinations,
        &json!([{"id":"work-5","missing":[
            {"id":"work-5","role":"access-opinion","from":["work-2"]}]}])
    );
    edit["joins"] = json!([{"from":"work-4","exit":"approved","to":"work-5"}]);
    let refused = plan(root, &edit, false);
    let finding = &refused["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.procedure.join", "{refused}");
    assert_eq!(finding["path"], "/joins/0");
    let input = |report: &Value, step: &str| {
        workflow_file(report)["workflow"]["bindings"][step]["input"]["fields"]["query"]["fields"]
            ["arrangement"]["step"]
            .clone()
    };
    let first = json!([{"role":"access-opinion","from":"work-2"}]);
    edit["placements"][4]["sources"] = first.clone();
    assert_eq!(input(&plan(root, &edit, true), "work-5"), "wait-work-2");

    // The same choice is still open for a step after the shared one.
    edit["placements"][4] = placed("work-5", "assessment", "work-3", "served");
    edit["placements"].as_array_mut().unwrap().push(placed(
        "work-6",
        "arrangements",
        "work-5",
        "served",
    ));
    let report = plan(root, &edit, true);
    assert_eq!(input(&report, "work-6"), Value::Null, "{report}");
    assert_eq!(
        report["missingInputs"],
        json!([{"id":"work-6","roles":["access-opinion"]}])
    );
    assert!(report["suppliers"]
        .as_array()
        .unwrap()
        .contains(&json!({"id":"work-6","role":"access-opinion","from":["work-2"]})));
    edit["placements"][5]["sources"] = first;
    assert_eq!(input(&plan(root, &edit, true), "work-6"), "wait-work-2");
}

// A step further down may rely on an answer that the joined route lacks.
#[test]
fn joining_a_route_shows_what_a_later_step_would_lose() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    edit["placements"][3] = placed("work-4", "assessment", "work-3", "approved");
    edit["placements"].as_array_mut().unwrap().push(placed(
        "work-5",
        "arrangements",
        "work-4",
        "conditional",
    ));
    edit["joins"] = json!([]);
    drop_routes(&mut edit, "endings", "work-2", "served");
    let open = plan(root, &edit, true);
    let served = &point(&open, "work-2", "served")["destinations"];
    assert!(
        served
            .as_array()
            .unwrap()
            .contains(&json!({"id":"work-4","missing":[
                {"id":"work-5","role":"access-opinion","from":[]}]})),
        "{served}"
    );
    edit["joins"] = json!([{"from":"work-2","exit":"served","to":"work-4"}]);
    let report = plan(root, &edit, true);
    assert_eq!(report["rehearsalBlocker"], "missing-input");
    assert_eq!(
        report["missingInputs"],
        json!([{"id":"work-5","roles":["access-opinion"]}])
    );
}

#[test]
fn large_requests_and_catalogues_stop_at_their_limits() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    edit["placements"] = json!((1..=65)
        .map(|n| placed(
            &format!("work-{n}"),
            "assessment",
            &format!("work-{}", n + 1),
            "served"
        ))
        .collect::<Vec<_>>());
    edit["joins"] = json!([{"from":"work-1","exit":"unserved","to":"work-65"}]);
    let refused = plan(root, &edit, false).to_string();
    assert!(refused.contains("64"), "{refused}");
    assert!(!refused.contains("procedure.join"), "{refused}");

    vary(root, |service| {
        let values = (0..100)
            .map(|n| format!("arrangement-with-a-long-synthetic-name-{n}"))
            .collect::<Vec<_>>();
        let opinion = &mut service["types"]["access-opinion"];
        for field in ["first", "second", "third", "fourth"] {
            opinion["properties"][field] = json!({"type":"string","enum":values});
            opinion["required"]
                .as_array_mut()
                .unwrap()
                .push(json!(field));
        }
        let offer = service["offers"]["opinion"].clone();
        for n in 0..100 {
            service["offers"][format!("opinion-{n}")] = offer.clone();
        }
        // The provider's own enumeration keeps one contract with the role.
        service["offers"]
            .as_object_mut()
            .unwrap()
            .remove("arrangements");
        service["operations"]
            .as_object_mut()
            .unwrap()
            .remove("read-arrangements");
    });
    for mode in [&[][..], &["--draft"][..]] {
        let refused = run(root, "author", mode, false);
        assert!(refused.to_string().contains("too many fields"), "{refused}");
    }
}

// The checked journey as an ordinary project, without its installation. The
// only checks left are those that every hand-written project receives.
fn ordinary() -> (tempfile::TempDir, Value) {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let files = promote(root, &examples(), true)["files"].clone();
    let checked = install(&files);
    let root = checked.path();
    fs::remove_dir_all(root.join("packs")).unwrap();
    fs::remove_file(root.join("dependencies.yaml")).unwrap();
    let mut project = read_yaml(&root.join("workflow.yaml"));
    project.as_object_mut().unwrap().remove("authoring");
    (checked, project)
}

fn check(root: &Path, project: &Value, success: bool) -> Value {
    fs::write(root.join("workflow.yaml"), project.to_string()).unwrap();
    run(root, "check", &["--deny-warnings"], success)
}

fn as_kind(project: &Value, kind: &str) -> Value {
    let mut project = project.clone();
    project["workflow"]["activities"]["work-3"]["kind"] = json!(kind);
    project
}

const SHAPE: &str =
    "The steps, source, completion or outcome selection do not match the activity kind.";
const DECISION: &str = "A decision needs a review request, a wait for its result and a choice by the recorded status, not by the name of an outcome.";
const STATUSES: &str = "An answer needs a Transform input that requires status, with answered in its enum. The enum may also list cancelled and superseded, but no other status.";

// Drop the claim about the question and the one that relies on its answer. The
// stop check keeps its own, because that is what requires its last reading.
fn unclaimed(project: &Value) -> Value {
    let mut project = project.clone();
    let activities = project["workflow"]["activities"].as_object_mut().unwrap();
    for step in ["work-3", "work-4"] {
        activities.remove(step).unwrap();
    }
    project
}

// The same steps, function and mappings are valid without the activity, so
// only its claim about them can be what the check refuses.
fn refuse_claim(root: &Path, project: &Value, kind: &str, message: &str) {
    check(root, &unclaimed(project), true);
    let report = check(root, &as_kind(project, kind), false);
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{report}");
    assert_eq!(findings[0]["path"], "/workflow/activities/work-3");
    assert_eq!(findings[0]["code"], "coordinator.procedure.activity");
    assert_eq!(findings[0]["message"], message);
}

fn replace_function(root: &Path, body: &str) {
    let path = root.join("functions.rhai");
    let source = fs::read_to_string(&path).unwrap();
    let start = source.find("fn answer_work_3(").unwrap();
    let end = start + source[start..].find("\n}").unwrap() + 2;
    fs::write(&path, [&source[..start], body, &source[end..]].concat()).unwrap();
}

// Approve whatever the office said, and continue with a fixed arrangement.
// With examples of approval only, no example shows that this is wrong.
fn always_approve(root: &Path, project: &mut Value) {
    replace_function(root, "fn answer_work_3(args) { \"approved\" }");
    project["workflow"]["bindings"]["work-4"]["input"]["fields"]["query"]["fields"]
        ["arrangement"] = json!({"type":"literal","value":"boarding-ramp"});
    for name in ["not-suitable", "closed"] {
        fs::remove_file(root.join(format!("fixtures/{name}.yaml"))).unwrap();
    }
}

// Give the function this source instead of the whole result.
fn reads_only(project: &Value, step: &str, path: Option<&str>, schema: Value) -> Value {
    let mut project = project.clone();
    let mut source = json!({"type":"step","step":step});
    if let Some(path) = path {
        source["path"] = json!(path);
    }
    project["workflow"]["bindings"]["result-work-3"]["choose"]["inputs"]["answer"] = source;
    project["transforms"]["answer-work-3"]["inputs"]["answer"] = schema;
    project
}

// Choose by the recorded outcome itself, without a function.
fn choose_by_outcome(project: &mut Value) {
    project["workflow"]["bindings"]["result-work-3"]["choose"] =
        json!({"type":"step","step":"wait-work-3","path":"/outcome"});
    project["transforms"]
        .as_object_mut()
        .unwrap()
        .remove("answer-work-3");
}

#[test]
fn an_answer_activity_must_receive_the_whole_result_of_its_own_question() {
    let (checked, mut project) = ordinary();
    let root = checked.path();
    assert_eq!(
        project["workflow"]["activities"]["work-3"]["kind"],
        "ask-for-answer"
    );
    check(root, &project, true);
    run(root, "test", &[], true);
    always_approve(root, &mut project);
    for (step, path, schema) in [
        (
            "wait-work-3",
            Some("/completedAt"),
            json!({"type":"string"}),
        ),
        ("wait-work-3", Some("/status"), json!({"type":"string"})),
        ("work-1", None, json!({"type":"object"})),
    ] {
        let partial = reads_only(&project, step, path, schema);
        refuse_claim(root, &partial, "ask-for-answer", SHAPE);
    }
    // A policy names its own outcomes, so an outcome alone shows no answer.
    choose_by_outcome(&mut project);
    refuse_claim(root, &project, "ask-for-answer", SHAPE);
}

#[test]
fn a_decision_activity_must_choose_by_the_recorded_status() {
    let (checked, mut decision) = ordinary();
    let root = checked.path();
    // A cancelled review has no outcome to choose by.
    fs::remove_file(root.join("fixtures/closed.yaml")).unwrap();
    choose_by_outcome(&mut decision);
    // An answer can carry an outcome called approved. Plain steps may follow
    // it, but nothing may present that as a decision.
    refuse_claim(root, &decision, "ask-for-decision", DECISION);

    // A function could ignore the review, even when it receives all of it.
    let (checked, mut project) = ordinary();
    let root = checked.path();
    always_approve(root, &mut project);
    let partial = reads_only(
        &project,
        "wait-work-3",
        Some("/completedAt"),
        json!({"type":"string"}),
    );
    for project in [&partial, &project] {
        refuse_claim(root, project, "ask-for-decision", DECISION);
    }
}

// Keep only what this contract says about the status of the result.
fn declare(project: &Value, status: Value, required: Value) -> Value {
    let mut project = project.clone();
    project["transforms"]["answer-work-3"]["inputs"]["answer"] =
        json!({"type":"object","required":required,"properties":{"status":status}});
    project
}

fn statuses(values: &[&str]) -> Value {
    json!({"type":"string","enum":values})
}

#[test]
fn an_answer_activity_must_declare_answered_and_no_decision_status() {
    let (checked, project) = ordinary();
    let root = checked.path();

    // An answer named approved and a closed question both stay answers here.
    let minimal = declare(
        &project,
        statuses(&["answered", "cancelled", "superseded"]),
        json!(["status"]),
    );
    for accepted in [&project, &minimal] {
        check(root, &as_kind(accepted, "ask-for-answer"), true);
        assert_eq!(
            run(root, "test", &[], true)["fixtures"]
                .as_array()
                .unwrap()
                .len(),
            examples().len()
        );
    }

    // These contracts also admit a decision, or do not say what they admit.
    for unclear in [
        declare(
            &project,
            statuses(&["answered", "approved", "cancelled", "superseded"]),
            json!(["status"]),
        ),
        declare(
            &project,
            statuses(&["answered", "cancelled", "superseded"]),
            json!([]),
        ),
        declare(&project, json!({"type":"string"}), json!(["status"])),
    ] {
        refuse_claim(root, &unclear, "ask-for-answer", STATUSES);
    }
}

// Every result here records a decision, and the contract cannot accept an
// answer. The function receives the whole result and every example passes.
#[test]
fn an_answer_activity_cannot_declare_only_decision_statuses() {
    let (checked, mut project) = ordinary();
    let root = checked.path();
    for name in ["conditional", "refused", "not-suitable"] {
        let path = root.join(format!("fixtures/{name}.yaml"));
        let mut fixture = read_yaml(&path);
        let review = &mut fixture["waits"]["wait-work-3"]["value"];
        // A decision has a status of its own and carries no information.
        let review = review.as_object_mut().unwrap();
        let approved = review["outcome"] == "approved";
        review.remove("result");
        let status = if approved { "approved" } else { "rejected" };
        review.insert("status".into(), json!(status));
        fs::write(&path, fixture.to_string()).unwrap();
    }
    replace_function(
        root,
        "fn answer_work_3(args) {
    if args.answer.status == \"approved\" { return \"approved\"; }
    if args.answer.status == \"rejected\" { return \"not-suitable\"; }
    \"closed-without-answer\"
}",
    );
    // A decision supplies no arrangement, so the later step uses its own.
    let own = json!({"type":"literal","value":"boarding-ramp"});
    let bindings = &mut project["workflow"]["bindings"];
    bindings["work-4"]["input"]["fields"]["query"]["fields"]["arrangement"] = own.clone();
    bindings["result-work-4"]["choose"]["inputs"]["field0"] = own;
    let decision = declare(
        &project,
        statuses(&[
            "approved",
            "rejected",
            "changes-requested",
            "cancelled",
            "superseded",
        ]),
        json!(["status"]),
    );
    refuse_claim(root, &decision, "ask-for-answer", STATUSES);
    run(root, "test", &[], false);
    check(root, &unclaimed(&decision), true);
    run(root, "test", &[], true);
}

// What the owner has to settle before this result can continue there.
fn needed(open: &Value, from: &str, exit: &str, to: &str) -> Value {
    point(open, from, exit)["destinations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == to)
        .unwrap()["missing"]
        .clone()
}

// Join the result and settle every named input with an offered source. The
// ordinary plan has to accept that and fill each of those inputs from it.
fn repair(root: &Path, edit: &Value, from: &str, exit: &str, to: &str, last: bool) -> Value {
    let open = plan(root, edit, true);
    let mut edit = edit.clone();
    if edit["joins"].is_null() {
        edit["joins"] = json!([]);
    }
    let joins = edit["joins"].as_array_mut().unwrap();
    joins.push(json!({"from":from,"exit":exit,"to":to}));
    let entries = needed(&open, from, exit, to);
    for entry in entries.as_array().unwrap() {
        let offered = entry["from"].as_array().unwrap();
        let source = if last {
            offered.last()
        } else {
            offered.first()
        }
        .unwrap();
        let placement = edit["placements"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|placement| placement["id"] == entry["id"])
            .unwrap();
        if placement["sources"].is_null() {
            placement["sources"] = json!([]);
        }
        let sources = placement["sources"].as_array_mut().unwrap();
        sources.retain(|choice| choice["role"] != entry["role"]);
        sources.push(json!({"role":entry["role"],"from":source}));
    }
    let report = plan(root, &edit, true);
    assert!(report["missingInputs"].is_null(), "{report}");
    report
}

fn source(report: &Value, step: &str, field: &str) -> Value {
    workflow_file(report)["workflow"]["bindings"][step]["input"]["fields"]["query"]["fields"][field]
        ["step"]
        .clone()
}

#[test]
fn a_destination_offers_only_sources_that_every_route_has_visited() {
    let temp = installation();
    let root = temp.path();
    // Each route asked its own office, so no choice can serve both.
    let separate = json!({"start":"district.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"transport","work":"Review the unfinished journey."},
        "placements":[
            placed("work-1", "selection", "start", "next"),
            placed("work-2", "assessment", "work-1", "selected"),
            asked("work-3", "work-2", "conditional", "accessibility"),
            asked("work-4", "work-2", "served", "regional-access"),
            placed("work-5", "arrangements", "work-3", "approved")]});
    let open = plan(root, &separate, true);
    assert_eq!(
        needed(&open, "work-4", "approved", "work-5"),
        json!([{"id":"work-5","role":"access-opinion","from":[]}])
    );

    // Here both routes also share an earlier answer. Choosing the later one
    // for the present route must not hide the answer that serves both.
    let mut shared = separate.clone();
    shared["placements"] = json!([
        placed("work-1", "selection", "start", "next"),
        asked("work-2", "work-1", "selected", "accessibility"),
        placed("work-3", "assessment", "work-2", "approved"),
        asked("work-4", "work-3", "conditional", "regional-access"),
        placed("work-5", "arrangements", "work-4", "approved"),
        placed("work-6", "arrangements", "work-5", "arranged")
    ]);
    for (step, from) in [(4, "work-4"), (5, "work-4")] {
        shared["placements"][step]["sources"] = json!([{"role":"access-opinion","from":from}]);
    }
    let open = plan(root, &shared, true);
    assert_eq!(
        needed(&open, "work-3", "served", "work-5"),
        json!([
            {"id":"work-5","role":"access-opinion","from":["work-2"]},
            {"id":"work-6","role":"access-opinion","from":["work-2"]}])
    );
    let report = repair(root, &shared, "work-3", "served", "work-5", false);
    for step in ["work-5", "work-6"] {
        assert_eq!(source(&report, step, "arrangement"), "wait-work-2");
    }
}

// The question in the middle fixes which journey its answer is about, so a
// step that uses the answer follows the journey chosen for the question.
#[test]
fn a_later_step_follows_a_source_repaired_before_it() {
    let temp = installation();
    let root = temp.path();
    let selected = |from: &str| json!([{"role":"journey-selection","from":from}]);
    let mut edit = json!({"start":"district.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"transport","work":"Review the unfinished journey."},
        "placements":[
            placed("work-1", "selection", "start", "next"),
            placed("work-2", "assessment", "work-1", "selected"),
            placed("work-3", "selection", "work-2", "conditional"),
            asked("work-4", "work-3", "selected", "accessibility"),
            placed("work-5", "arrangements", "work-4", "approved")]});
    edit["placements"][3]["sources"] = selected("work-3");
    let entry = |id: &str| json!({"id":id,"role":"journey-selection","from":["work-1"]});
    let open = plan(root, &edit, true);
    assert_eq!(source(&open, "work-5", "stop"), "work-3", "{open}");
    assert_eq!(
        needed(&open, "work-2", "served", "work-4"),
        json!([entry("work-4")])
    );
    let report = repair(root, &edit, "work-2", "served", "work-4", false);
    assert_eq!(source(&report, "work-5", "stop"), "work-1");

    // Its own choice of the earlier journey has to be repaired as well.
    edit["placements"][4]["sources"] = selected("work-3");
    let open = plan(root, &edit, true);
    assert_eq!(
        needed(&open, "work-2", "served", "work-4"),
        json!([entry("work-4"), entry("work-5")])
    );
    let report = repair(root, &edit, "work-2", "served", "work-4", false);
    assert_eq!(source(&report, "work-5", "stop"), "work-1");
}

// Both routes have read two journeys. The office answers about one of them, so
// the step using its answer cannot ask about the other.
#[test]
fn a_question_and_the_step_using_its_answer_share_one_journey() {
    let temp = installation();
    let root = temp.path();
    let selected = |from: &str| json!([{"role":"journey-selection","from":from}]);
    let mut edit = json!({"start":"district.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"transport","work":"Review the unfinished journey."},
        "placements":[
            placed("work-1", "selection", "start", "next"),
            placed("work-2", "selection", "work-1", "selected"),
            placed("work-3", "assessment", "work-2", "selected"),
            asked("work-4", "work-3", "conditional", "accessibility"),
            placed("work-5", "arrangements", "work-4", "approved")],
        "joins":[{"from":"work-3","exit":"served","to":"work-4"}]});
    edit["placements"][2]["sources"] = selected("work-1");
    for (question, other) in [("work-1", "work-2"), ("work-2", "work-1")] {
        edit["placements"][3]["sources"] = selected(question);
        edit["placements"][4]["sources"] = selected(other);
        let mixed = plan(root, &edit, true);
        assert_eq!(mixed["rehearsalBlocker"], "missing-input", "{mixed}");
        assert_eq!(
            mixed["missingInputs"],
            json!([{"id":"work-5","roles":["journey-selection"]}])
        );
        // Without a choice of its own, the step follows the question.
        edit["placements"][4]
            .as_object_mut()
            .unwrap()
            .remove("sources");
        let report = plan(root, &edit, true);
        assert_eq!(report["missingInputs"], Value::Null, "{report}");
        assert_eq!(source(&report, "work-5", "stop"), question);
    }
}

#[test]
fn every_source_offered_for_a_destination_is_accepted() {
    let temp = installation();
    let root = temp.path();
    let mut edit = json!({"start":"district.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"transport","work":"Review the unfinished journey."},
        "placements":[
            placed("work-1", "selection", "start", "next"),
            asked("work-2", "work-1", "selected", "accessibility"),
            asked("work-3", "work-2", "approved", "regional-access"),
            placed("work-4", "assessment", "work-3", "approved"),
            asked("work-5", "work-4", "conditional", "accessibility"),
            placed("work-6", "arrangements", "work-5", "approved")]});
    edit["placements"][5]["sources"] = json!([{"role":"access-opinion","from":"work-5"}]);
    let open = plan(root, &edit, true);
    assert_eq!(
        needed(&open, "work-4", "served", "work-6"),
        json!([{"id":"work-6","role":"access-opinion","from":["work-2","work-3"]}])
    );
    for (last, expected) in [(false, "wait-work-2"), (true, "wait-work-3")] {
        let report = repair(root, &edit, "work-4", "served", "work-6", last);
        assert_eq!(source(&report, "work-6", "arrangement"), expected);
    }
}

// Many answers, each followed by many steps that use an earlier opinion.
#[test]
fn listing_what_destinations_lack_stays_within_the_report_limit() {
    let temp = installation();
    let root = temp.path();
    let mut placements = vec![placed("work-1", "selection", "start", "next")];
    for n in 2..=32 {
        let exit = if n == 2 { "selected" } else { "approved" };
        let from = format!("work-{}", n - 1);
        placements.push(asked(&format!("work-{n}"), &from, exit, "accessibility"));
    }
    for n in 33..=64 {
        let exit = if n == 33 { "approved" } else { "arranged" };
        let from = format!("work-{}", n - 1);
        let mut step = placed(&format!("work-{n}"), "arrangements", &from, exit);
        step["sources"] = json!([{"role":"access-opinion","from":"work-32"}]);
        placements.push(step);
    }
    let edit = json!({"start":"district.submitted","placements":placements});
    let open = plan(root, &edit, true);
    assert_eq!(
        needed(&open, "work-2", "not-suitable", "work-33")
            .as_array()
            .unwrap()
            .len(),
        32
    );
    vary(root, |service| {
        let answers = &mut service["offers"]["opinion"]["question"]["answers"];
        for n in 0..29 {
            answers[format!("other-{n}")] = answers["not-suitable"].clone();
        }
    });
    let refused = plan(root, &edit, false).to_string();
    assert!(
        refused.contains("too many activity choices to display together"),
        "{refused}"
    );
}

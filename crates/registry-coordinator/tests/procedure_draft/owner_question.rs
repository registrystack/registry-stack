// SPDX-License-Identifier: Apache-2.0
//! An owner writes a question for an installed office. The installation says
//! which offices answer questions, under which policy, and what they may see.
use super::{
    cautions::cautions, late_steps::kept, officer_decision::read_yaml, plan, run, save, words,
    workflow_file,
};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{fs, path::Path};

pub(super) fn installation() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/event-permission");
    fs::create_dir_all(dir.path().join("packs/events")).unwrap();
    for name in [
        "dependencies.yaml",
        "packs/events/pack.yaml",
        "packs/events/service.yaml",
    ] {
        fs::copy(source.join(name), dir.path().join(name)).unwrap();
    }
    dir
}

/// Install a changed service under its own verified pins.
pub(super) fn vary(root: &Path, edit: impl FnOnce(&mut Value)) {
    let dir = root.join("packs/events");
    let mut service = read_yaml(&dir.join("service.yaml"));
    edit(&mut service);
    let service = service.to_string();
    let mut pack = read_yaml(&dir.join("pack.yaml"));
    pack["members"]["service.yaml"] = json!(sha256_uri(service.as_bytes()));
    let pack = pack.to_string();
    fs::write(dir.join("service.yaml"), service).unwrap();
    fs::write(dir.join("pack.yaml"), &pack).unwrap();
    prepare(root, |all| {
        all["releases"]["events"]["digest"] = json!(sha256_uri(pack.as_bytes()));
    });
}

/// Change what the person who runs the installation wrote.
pub(super) fn prepare(root: &Path, edit: impl FnOnce(&mut Value)) {
    let path = root.join("dependencies.yaml");
    let mut dependencies = read_yaml(&path);
    edit(&mut dependencies);
    fs::write(path, dependencies.to_string()).unwrap();
}

#[test]
fn the_report_says_what_each_office_may_see_and_be_asked() {
    let dir = installation();
    let report = run(dir.path(), "author", &["--draft"], true);
    let offices = report["offices"].as_array().unwrap();
    let office = |id: &str| offices.iter().find(|office| office["id"] == id).unwrap();
    let places = office("public-places");
    assert_eq!(
        places["questions"],
        json!({"policy":"office-question","outcomes":["done","could-not-do"]})
    );
    assert_eq!(
        places["facts"][1],
        json!({"id":"place","label":"Place",
            "from":{"pack":"events","type":"event-application","field":"place"}})
    );
    assert_eq!(
        office("fire-safety")["facts"][3],
        json!({"id":"place-reason","label":"Reason about the place",
            "resultOf":{"office":"public-places","part":"reason"}})
    );
    // An office without questions reads as before.
    assert_eq!(
        office("permits"),
        &json!({"id":"permits","label":"Permits office"})
    );
}

#[test]
fn a_wrong_office_entry_is_refused_where_it_is_written() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &str)] = &[
        (
            "/workLists/public-places/questions",
            |office| {
                office.as_object_mut().unwrap().remove("connection");
            },
            "no connection",
        ),
        (
            "/workLists/public-places/questions/outcomes",
            |office| office["questions"]["outcomes"] = json!(["done"]),
            "general answer policy",
        ),
        (
            "/workLists/public-places/questions/policy",
            |office| office["questions"]["policy"] = json!("event-decision"),
            "not an approval",
        ),
        (
            "/workLists/public-places/facts/1/id",
            |office| office["facts"][1]["id"] = json!("instructions"),
            "reserved",
        ),
        (
            "/workLists/public-places/facts/1/label",
            |office| office["facts"][1]["label"] = json!("Place\nand time"),
            "label",
        ),
        (
            "/workLists/public-places/facts/1/from/pack",
            |office| office["facts"][1]["from"]["pack"] = json!("parks"),
            "No installed service has the alias parks",
        ),
        (
            "/workLists/public-places/facts/1/from/type",
            |office| office["facts"][1]["from"]["type"] = json!("park"),
            "declares no type park",
        ),
        (
            "/workLists/public-places/facts/1/from/field",
            |office| office["facts"][1]["from"]["field"] = json!("caretaker"),
            "no required text field caretaker",
        ),
        (
            "/workLists/public-places/facts/1",
            |office| {
                office["facts"][1]["resultOf"] = json!({"office":"fire-safety","part":"answer"});
            },
            "exactly one source",
        ),
        (
            "/workLists/public-places/facts/1/resultOf/office",
            |office| {
                office["facts"][1] = json!({"id":"decision","label":"Decision",
                    "resultOf":{"office":"permits","part":"answer"}});
            },
            "answers no questions",
        ),
    ];
    for (path, edit, says) in cases {
        let dir = installation();
        prepare(dir.path(), |all| {
            edit(&mut all["workLists"]["public-places"]);
        });
        let report = run(dir.path(), "author", &["--draft"], false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], *path, "{report}");
        let file = finding["source"]["file"].as_str().unwrap();
        assert!(file.ends_with("dependencies.yaml"), "{report}");
        assert!(words(finding).contains(says), "{report}");
    }
}

#[test]
fn an_office_never_passes_on_a_private_reason() {
    let dir = installation();
    prepare(dir.path(), |all| {
        all["workLists"]["fire-safety"]["facts"][3]["resultOf"]["part"] = json!("private-reason");
    });
    let report = run(dir.path(), "author", &["--draft"], false);
    assert_eq!(
        report["diagnostics"][0]["path"], "/workLists/fire-safety/facts/3/resultOf/part",
        "{report}"
    );
}

#[test]
fn two_offices_need_their_own_policies_and_facts_their_own_names() {
    let dir = installation();
    prepare(dir.path(), |all| {
        all["workLists"]["fire-safety"]["questions"]["policy"] = json!("office-question");
    });
    let report = run(dir.path(), "author", &["--draft"], false);
    assert!(
        words(&report["diagnostics"][0]).contains("same policy"),
        "{report}"
    );

    let dir = installation();
    prepare(dir.path(), |all| {
        all["workLists"]["public-places"]["facts"][1]["id"] = json!("event_name");
    });
    let report = run(dir.path(), "author", &["--draft"], false);
    assert_eq!(
        report["diagnostics"][0]["code"], "coordinator.dependencies.fact-id-collision",
        "{report}"
    );
}

#[test]
fn a_start_names_the_record_and_the_version_it_is_about() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &str)] = &[
        (
            "/starts/submitted/subject/versionField",
            |subject| {
                subject.as_object_mut().unwrap().remove("versionField");
            },
            "needs versionField",
        ),
        (
            "/starts/submitted/subject/referenceField",
            |subject| subject["referenceField"] = json!("caretaker"),
            "no required text field caretaker",
        ),
        (
            "/starts/submitted/subject/source",
            |subject| subject["source"] = json!("s".repeat(200)),
            "",
        ),
    ];
    for (path, edit, says) in cases {
        let dir = installation();
        vary(dir.path(), |service| {
            edit(&mut service["starts"]["submitted"]["subject"]);
        });
        let report = run(dir.path(), "author", &["--draft"], false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], *path, "{report}");
        assert!(words(finding).contains(says), "{report}");
    }
}

const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

fn ending(id: &str, from: &str, exit: &str, label: &str, meaning: &str) -> Value {
    json!({"id":id,"from":from,"exit":exit,"label":label,"meaning":meaning,
        "followUp":{"office":"permits","work":"Tell the applicant."}})
}

/// One office says whether the place is free, then another one decides.
pub(super) fn journey() -> Value {
    json!({"start":"events.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"permits","work":"Review the unfinished application."},
        "placements":[
            {"id":"work-1","label":"Check the place","from":"start","exit":"next",
                "ask":{"question":"Is the place free on this day?",
                    "instructions":"If nobody answers, call the caretaker.",
                    "facts":["event-name","place","day"],
                    "answers":[{"id":"free","label":"Yes, it is free"},
                        {"id":"taken","label":"No, it is taken"}]},
                "office":"public-places","waitSeconds":864_000,
                "whenLate":{"type":"close-case"}},
            {"id":"work-2","offer":"events.decision","from":"work-1","exit":"free",
                "office":"permits","waitSeconds":864_000}],
        "endings":[
            ending("end-1","work-2","approved","Permitted","granted"),
            ending("end-2","work-2","rejected","Not permitted","refused"),
            ending("end-3","work-1","taken","Place taken","refused"),
            ending("end-4","work-1","could-not-do","Place not checked","other"),
            ending("end-5","work-1","closed-without-answer","Question closed","closed-without-decision"),
            ending("end-6","work-1","pending-at-limit","No answer in time","closed-without-decision"),
            ending("end-7","work-2","cancelled","Request cancelled","closed-without-decision"),
            ending("end-8","work-2","superseded","Newer version","closed-without-decision"),
            ending("end-9","work-2","pending-at-limit","No decision in time","closed-without-decision")]})
}

/// The place check, and then a fire safety check that sees its result.
pub(super) fn two_offices() -> Value {
    let mut edit = journey();
    edit["placements"][1] = json!({"id":"work-2","label":"Check the exits","from":"work-1",
        "exit":"free","ask":{"question":"Are the exits wide enough?",
            "facts":["place","place-answer","place-reason"],
            "answers":[{"id":"wide","label":"Yes, they are"}]},
        "sources":[
            {"pack":"events","role":"event-application","from":"start"},
            {"pack":"@public-places","role":"answer","from":"work-1"},
            {"pack":"@public-places","role":"reason","from":"work-1"}],
        "office":"fire-safety","waitSeconds":864_000,"whenLate":{"type":"close-case"}});
    edit["endings"] = json!([
        ending("end-1", "work-2", "wide", "Ready to decide", "other"),
        ending(
            "end-2",
            "work-2",
            "could-not-do",
            "Exits not checked",
            "other"
        ),
        ending("end-3", "work-1", "taken", "Place taken", "refused"),
        ending(
            "end-4",
            "work-1",
            "could-not-do",
            "Place not checked",
            "other"
        ),
        ending(
            "end-5",
            "work-1",
            "closed-without-answer",
            "Question closed",
            "closed-without-decision"
        ),
        ending(
            "end-6",
            "work-1",
            "pending-at-limit",
            "No answer in time",
            "closed-without-decision"
        ),
        ending(
            "end-7",
            "work-2",
            "closed-without-answer",
            "Second question closed",
            "closed-without-decision"
        ),
        ending(
            "end-9",
            "work-2",
            "pending-at-limit",
            "No second answer",
            "closed-without-decision"
        )
    ]);
    edit
}

/// What one office is shown and answers. The reason is optional with an answer.
pub(super) fn asked(id: &str, query: Value, result: &str, reason: Option<&str>) -> Value {
    let mut read = json!({"id":id,"query":query,"result":result});
    if let Some(reason) = reason {
        read["output"] = json!({"publicReason":reason});
    }
    read
}

pub(super) fn place(result: &str, reason: Option<&str>) -> Value {
    let query = json!({"event-name":"Harbour concert","place":"Harbour square","day":"2027-05-08"});
    asked("work-1", query, result, reason)
}

pub(super) fn decided(result: &str) -> Value {
    json!({"id":"work-2","result":result,
        "query":{"event":"Harbour concert","place":"Harbour square","date":"2027-05-08"}})
}

pub(super) fn example(id: &str, reads: Vec<Value>, end: &str) -> Value {
    json!({"id":id,
        "start":{"application":"application-7","version":"3","contentDigest":DIGEST,
            "event":"Harbour concert","place":"Harbour square","date":"2027-05-08"},
        "events":{"events.submitted":{"/subject/recordReference":"application-7",
            "/data/version":"3","/data/contentDigest":DIGEST,"/data/event":"Harbour concert",
            "/data/place":"Harbour square","/data/date":"2027-05-08"}},
        "reads":reads,"ending":end,"office":"permits"})
}

pub(super) fn examples() -> Vec<Value> {
    let free = |result| vec![place("free", None), decided(result)];
    vec![
        example("permitted", free("approved"), "end-1"),
        example("refused", free("rejected"), "end-2"),
        example(
            "taken",
            vec![place("taken", Some("A market is there."))],
            "end-3",
        ),
        example(
            "not-checked",
            vec![place("could-not-do", Some("The book is lost."))],
            "end-4",
        ),
        example(
            "closed",
            vec![place("closed-without-answer", None)],
            "end-5",
        ),
        example("late", vec![place("pending-at-limit", None)], "end-6"),
        example("cancelled", free("cancelled"), "end-7"),
        example("replaced", free("superseded"), "end-8"),
        example("undecided", free("pending-at-limit"), "end-9"),
    ]
}

pub(super) const CLOSES_CASE: &str = "procedure.late.closes-case";

/// So many questions of the owner have a time after which the case closes, and
/// nothing else is worth a warning.
fn only_late(report: &Value, questions: usize) {
    let codes = cautions(report).into_iter().map(|found| &found["code"]);
    assert_eq!(codes.collect::<Vec<_>>(), vec![CLOSES_CASE; questions]);
}

pub(super) fn try_example(root: &Path, input: &Value, success: bool) -> Value {
    fs::write(root.join("example.json"), input.to_string()).unwrap();
    run(root, "author", &["--example"], success)
}

pub(super) fn promote(root: &Path, examples: &[Value], success: bool) -> Value {
    let project = json!({"id":"event-permission","label":"Permission for an event"});
    let collection = json!({"project":project,"examples":examples});
    fs::write(root.join("examples.json"), collection.to_string()).unwrap();
    run(root, "author", &["--promote"], success)
}

/// The checked files beside the installation they were made with.
pub(super) fn install(from: &Path, files: &Value) -> tempfile::TempDir {
    let dir = installation();
    for name in [
        "dependencies.yaml",
        "packs/events/pack.yaml",
        "packs/events/service.yaml",
    ] {
        fs::copy(from.join(name), dir.path().join(name)).unwrap();
    }
    fs::create_dir_all(dir.path().join("fixtures")).unwrap();
    for (name, body) in files.as_object().unwrap() {
        fs::write(dir.path().join(name), body.as_str().unwrap()).unwrap();
    }
    dir
}

pub(super) fn activity<'a>(report: &'a Value, id: &str) -> &'a Value {
    let mut all = report["activities"].as_array().unwrap().iter();
    all.find(|activity| activity["id"] == id).unwrap()
}

/// The procedure in the starter keeps the question open, without a notice.
#[test]
fn the_starter_shows_the_procedure_of_these_tests() {
    let text = include_str!("../../../../products/coordinator/starters/event-permission/README.md");
    let shown = text.split("```json\n").nth(1).unwrap();
    let shown: Value = serde_json::from_str(shown.split("```").next().unwrap()).unwrap();
    let mut expected = journey();
    let step = expected["placements"][0].as_object_mut().unwrap();
    step.remove("waitSeconds");
    step.insert("whenLate".into(), json!({"type":"keep-waiting"}));
    let endings = expected["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["id"] != "end-6");
    assert_eq!(shown, expected);

    let temp = installation();
    let root = temp.path();
    let report = plan(root, &shown, true);
    save(root, &report);
    let examples = kept(examples());
    assert!(text.contains("Expect eight passing examples."));
    assert_eq!(examples.len(), 8);
    for report in [report, promote(root, &examples, true)] {
        let found = cautions(&report);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0]["code"], "procedure.late.nobody-told");
    }
}

// Tests 10 and 12, and T2.
#[test]
fn a_question_of_the_owner_runs_from_a_draft_to_a_reopened_version() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &journey(), true);
    only_late(&report, 1);
    assert_eq!(report["choices"]["placements"], journey()["placements"]);
    let step = activity(&report, "work-1");
    assert_eq!(step["label"], "Check the place");
    assert_eq!(
        step["exits"],
        json!([
            "free",
            "taken",
            "could-not-do",
            "closed-without-answer",
            "pending-at-limit"
        ])
    );
    assert_eq!(step["exitLabels"]["could-not-do"], "Could not do it");
    assert_eq!(step["question"]["text"], "Is the place free on this day?");
    assert_eq!(step["question"]["policiesVerified"], false);

    // The request holds the owner's words and facts, and never what only the
    // engine can say.
    let request = &workflow_file(&report)["workflow"]["bindings"]["work-1"]["input"]["fields"];
    assert_eq!(request["policy"]["value"], json!({"id":"office-question"}));
    assert_eq!(
        request["context"]["fields"]["snapshot"]["fields"],
        json!({
            "event-name":{"type":"input","path":"/event"},
            "place":{"type":"input","path":"/place"},
            "day":{"type":"input","path":"/date"},
            "instructions":{"type":"literal","value":"If nobody answers, call the caretaker. Please answer within 10 days of the date of this request."}
        })
    );
    assert_eq!(
        request["resultConstraints"]["value"],
        json!({"result":{"oneOf":[
            {"const":"free","title":"Yes, it is free"},
            {"const":"taken","title":"No, it is taken"}]}})
    );
    assert!(request.get("work").is_none());
    assert!(request["subject"]["fields"].get("digest").is_none());

    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], report["files"]);
    assert_eq!(reopened["choices"], report["choices"]);
    for input in examples() {
        let tried = try_example(root, &input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
        assert_eq!(tried["case"]["followUp"], "permits", "{input}");
    }

    let promoted = promote(root, &examples(), true);
    let project = workflow_file(&promoted);
    assert_eq!(project["operations"]["work-1"]["ownWork"], true);
    assert!(project["operations"]["work-2"].get("ownWork").is_none());
    let placed = &project["authoring"]["placements"]["work-1"];
    assert_eq!(placed["ask"], journey()["placements"][0]["ask"]);
    assert!(placed.get("offer").is_none(), "{placed}");

    let checked = install(root, &promoted["files"]);
    let root = checked.path();
    run(root, "check", &["--deny-warnings", "--explain"], true);
    let tests = run(root, "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().unwrap().len(), 9, "{tests}");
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

// T2: a check has three results, and the third is always there.
#[test]
fn a_question_with_two_ways_cannot_become_a_version() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["exit"] != "could-not-do");
    let report = plan(root, &edit, true);
    let open = report["problems"].as_array().unwrap();
    let open = open.iter().find(|p| p["reason"] == "open-result").unwrap();
    assert_eq!(open["step"], "work-1", "{open}");
    assert_eq!(open["results"], json!(["could-not-do"]));
    assert!(
        open["message"]
            .as_str()
            .unwrap()
            .contains("Could not do it"),
        "{open}"
    );
    save(root, &report);
    let left = examples().into_iter().filter(|e| e["id"] != "not-checked");
    let refused = promote(root, &left.collect::<Vec<_>>(), false);
    assert!(
        words(&refused["diagnostics"][0]).contains("Could not do it"),
        "{refused}"
    );
}

#[test]
fn an_office_that_could_not_do_it_has_to_say_why() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let silent = example("not-checked", vec![place("could-not-do", None)], "end-4");
    let refused = try_example(root, &silent, false);
    assert!(
        refused["diagnostics"][0]["path"]
            .as_str()
            .unwrap()
            .contains("/reads/0"),
        "{refused}"
    );
    // A closed request brings no reason.
    let closed = place("closed-without-answer", Some("Closed."));
    try_example(root, &example("closed", vec![closed], "end-5"), false);
}

#[test]
fn a_check_that_nobody_could_do_never_grants_or_refuses_by_accident() {
    const NOT_CHECKED: &str = "procedure.ending.not-checked";
    let temp = installation();
    let root = temp.path();
    for (end, says) in [("end-3", "refused"), ("end-1", "granted")] {
        let mut edit = journey();
        let endings = edit["endings"].as_array_mut().unwrap();
        endings.retain(|end| end["exit"] != "could-not-do");
        edit["joins"] = json!([{"from":"work-1","exit":"could-not-do","to":end}]);
        let report = plan(root, &edit, true);
        let found = cautions(&report);
        let found = found.iter().find(|d| d["code"] == NOT_CHECKED).unwrap();
        assert_eq!(found["path"], "/joins/0");
        // The text names no ending, so a program finds it here.
        assert_eq!(found["related"].as_array().unwrap().len(), 1, "{found}");
        assert_eq!(found["related"][0]["message"], end, "{found}");
        assert_eq!(
            found["message"],
            format!("If Public places office cannot do this check, the case ends as {says}. Is that intended?")
        );
        // Without a confirmed meaning there is nothing to ask yet.
        let endings = edit["endings"].as_array_mut().unwrap();
        for ending in endings.iter_mut().filter(|e| e["id"] == end) {
            ending.as_object_mut().unwrap().remove("meaning");
        }
        let report = plan(root, &edit, true);
        assert!(cautions(&report).iter().all(|d| d["code"] != NOT_CHECKED));
    }
}

#[test]
fn the_words_of_an_owner_suggest_no_meaning() {
    let temp = installation();
    let mut edit = journey();
    for ending in edit["endings"].as_array_mut().unwrap() {
        ending.as_object_mut().unwrap().remove("meaning");
    }
    // Even answers that read like a decision say nothing about the ending.
    edit["placements"][0]["ask"]["answers"] = json!([
        {"id":"free","label":"Approved"},{"id":"taken","label":"Rejected"}]);
    let proposed = plan(temp.path(), &edit, true)["proposedMeanings"].clone();
    assert_eq!(
        proposed,
        json!({"end-1":"granted","end-2":"refused","end-5":"closed-without-decision",
            "end-6":"closed-without-decision","end-7":"closed-without-decision",
            "end-8":"closed-without-decision","end-9":"closed-without-decision"})
    );
}

#[test]
fn a_later_office_reads_the_words_and_the_public_reason_of_an_earlier_one() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &two_offices(), true);
    only_late(&report, 2);
    save(root, &report);
    let shown = |reason: Option<&str>| {
        let mut query = json!({"place":"Harbour square","place-answer":"Yes, it is free"});
        if let Some(reason) = reason {
            query["place-reason"] = json!(reason);
        }
        query
    };
    for (id, reason) in [("explained", Some("The market is over.")), ("silent", None)] {
        let reads = vec![
            place("free", reason),
            asked("work-2", shown(reason), "wide", None),
        ];
        let tried = try_example(root, &example(id, reads, "end-1"), true);
        assert_eq!(tried["case"]["outcome"], "end-1", "{tried}");
    }
    // Neither the identifier of the answer nor an empty reason is expected.
    for (place_answer, reason) in [("free", None), ("Yes, it is free", Some(""))] {
        let mut query = shown(reason);
        query["place-answer"] = json!(place_answer);
        let reads = vec![place("free", None), asked("work-2", query, "wide", None)];
        try_example(root, &example("wrong", reads, "end-1"), false);
    }
}

// Casework takes a public reason of 2000 bytes, so an example takes it too.
#[test]
fn an_example_takes_a_public_reason_as_long_as_a_running_case() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &two_offices(), true));
    let tried = |reason: &str, shown: &str, success: bool| {
        let query = json!({"place":shown,"place-answer":"Yes, it is free","place-reason":reason});
        let reads = vec![
            place("free", Some(reason)),
            asked("work-2", query, "wide", None),
        ];
        try_example(root, &example("long", reads, "end-1"), success)
    };
    let most = "é".repeat(1000);
    // The JSON report keeps the paths of the generated fixture, under /expect.
    let report = tried(&most, "Harbour square", true);
    assert_eq!(report["case"]["outcome"], "end-1", "{report}");
    for (reason, shown, path, limit) in [
        (
            format!("{most}x"),
            "Harbour square",
            "/expect/reads/0/output/publicReason",
            "at most 2000 bytes",
        ),
        // Every other value keeps its usual length.
        (
            most.clone(),
            "p".repeat(257).as_str(),
            "/expect/reads/1/query/place",
            "at most 256 bytes",
        ),
        (
            "Two\nlines".to_owned(),
            "Harbour square",
            "/expect/reads/0/output/publicReason",
            "one nonblank line",
        ),
    ] {
        let report = tried(&reason, shown, false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], path, "{report}");
        assert!(words(finding).contains(limit), "{report}");
    }
}

#[test]
fn a_fact_from_an_office_that_did_not_answer_yet_is_missing() {
    let temp = installation();
    let mut edit = two_offices();
    // Only the way without an answer leads to the second office.
    edit["placements"][1]["exit"] = json!("could-not-do");
    edit["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("sources");
    edit["endings"][3]["exit"] = json!("free");
    let report = plan(temp.path(), &edit, true);
    let problems = report["problems"].as_array().unwrap();
    let missing = problems
        .iter()
        .find(|p| p["reason"] == "missing-input")
        .unwrap();
    assert_eq!(missing["step"], "work-2", "{missing}");
    assert_eq!(missing["roles"], json!(["@public-places.answer"]));
    let repair = missing["suggestedAction"].as_str().unwrap();
    assert!(repair.contains("Ask that office first"), "{missing}");
}

#[test]
fn an_office_and_a_service_can_have_the_same_name() {
    let temp = installation();
    let root = temp.path();
    prepare(root, |all| {
        let offices = all["workLists"].as_object_mut().unwrap();
        let places = offices.remove("public-places").unwrap();
        offices.insert("events".into(), places);
        for fact in [3, 2] {
            let facts = offices["fire-safety"]["facts"].as_array_mut().unwrap();
            facts[fact]["resultOf"]["office"] = json!("events");
        }
    });
    let mut edit = two_offices();
    edit["placements"][0]["office"] = json!("events");
    for source in [1, 2] {
        edit["placements"][1]["sources"][source]["pack"] = json!("@events");
    }
    let report = plan(root, &edit, true);
    save(root, &report);
    let query = json!({"place":"Harbour square","place-answer":"Yes, it is free"});
    let reads = vec![place("free", None), asked("work-2", query, "wide", None)];
    let tried = try_example(root, &example("same-name", reads, "end-1"), true);
    assert_eq!(tried["case"]["outcome"], "end-1");
}

// Test 11, and the texts that Casework could not show.
#[test]
fn a_question_that_cannot_be_asked_is_refused_where_it_is_written() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &str)] = &[
        (
            "/placements/0/ask",
            |step| step["offer"] = json!("events.decision"),
            "question of your own. Keep one.",
        ),
        (
            "/placements/0",
            |step| {
                step.as_object_mut().unwrap().remove("ask");
            },
            "names no work",
        ),
        (
            "/placements/0/label",
            |step| {
                step.as_object_mut().unwrap().remove("label");
            },
            "has no name",
        ),
        (
            "/placements/0/office",
            |step| {
                step.as_object_mut().unwrap().remove("office");
            },
            "has no office",
        ),
        (
            "/placements/0/office",
            |step| step["office"] = json!("parks"),
            "not prepared",
        ),
        (
            "/placements/0/office",
            |step| step["office"] = json!("permits"),
            "answers no questions",
        ),
        (
            "/placements/0/ask/facts/1",
            |step| step["ask"]["facts"][1] = json!("place-answer"),
            "may not see this fact",
        ),
        (
            "/placements/0/ask/question",
            |step| {
                step["ask"]["question"] = json!("Is it free?\nAll day?");
            },
            "one nonblank line",
        ),
        (
            "/placements/0/ask/instructions",
            |step| {
                step["ask"]["instructions"] = json!("Look at the book.\nCall the caretaker.");
            },
            "one paragraph",
        ),
        (
            "/placements/0/ask/instructions",
            |step| {
                step["ask"]["instructions"] = json!("a".repeat(2003));
            },
            "3 characters too many",
        ),
        (
            "/placements/0/ask/answers",
            |step| step["ask"]["answers"] = json!([]),
            "between one and ten",
        ),
        (
            "/placements/0/ask/answers/1/id",
            |step| {
                step["ask"]["answers"][1]["id"] = json!("could-not-do");
            },
            "every question has",
        ),
        (
            "/placements/0/ask/answers/1/id",
            |step| {
                step["ask"]["answers"][1]["id"] = json!("free");
            },
            "same identifier",
        ),
        (
            "/placements/0/ask/answers/1/label",
            |step| {
                step["ask"]["answers"][1]["label"] = json!("yes, it is free");
            },
            "same words",
        ),
        (
            "/placements/0/ask/answers/0/label",
            |step| {
                step["ask"]["answers"][0]["label"] = json!("Yes,\nit is free");
            },
            "without line breaks",
        ),
        (
            "/placements/0/ask/answers/0/label",
            |step| {
                step["ask"]["answers"][0]["label"] = json!("a".repeat(121));
            },
            "120 characters",
        ),
    ];
    for (path, edit, says) in cases {
        let temp = installation();
        let mut choices = journey();
        edit(&mut choices["placements"][0]);
        let report = plan(temp.path(), &choices, false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], *path, "{says}: {report}");
        assert_eq!(finding["source"]["file"], "choices.json", "{report}");
        assert!(words(finding).contains(says), "{says}: {report}");
    }
    // The longest texts that fit are kept as they are.
    let temp = installation();
    let mut choices = journey();
    choices["placements"][0]["ask"]["instructions"] = json!("é".repeat(1900));
    choices["placements"][0]["ask"]["answers"][0]["label"] = json!("é".repeat(120));
    let report = plan(temp.path(), &choices, true);
    assert_eq!(report["choices"]["placements"], choices["placements"]);
}

// Test 14 for the saved draft: only the engine names a piece of work.
#[test]
fn no_draft_can_name_a_piece_of_work() {
    let work = json!({"procedure":"street-market","step":"work-9","round":1});
    for place in ["/placements/0", "/placements/0/ask", "/placements/1", ""] {
        let temp = installation();
        let mut choices = journey();
        choices.pointer_mut(place).unwrap()["work"] = work.clone();
        let report = plan(temp.path(), &choices, false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], format!("{place}/work"), "{report}");
    }
    // The same in the saved working copy, also as a part of the request.
    for place in [
        "/workflow/bindings/work-1",
        "/workflow/bindings/work-1/ask",
        "/workflow/bindings/work-1/input/fields",
        "/workflow/bindings/work-2/input/fields",
    ] {
        let temp = installation();
        let root = temp.path();
        let report = plan(root, &journey(), true);
        save(root, &report);
        let mut draft = workflow_file(&report);
        draft.pointer_mut(place).unwrap()["work"] = json!({"type":"literal","value":work});
        fs::write(root.join("draft/workflow.yaml"), draft.to_string()).unwrap();
        run(root, "author", &["--draft"], false);
    }
}

// Test 15: the start names the record, or a reading does.
#[test]
fn a_question_needs_a_record_that_it_is_about() {
    let temp = installation();
    let root = temp.path();
    let subject = plan(root, &journey(), true);
    let subject = &workflow_file(&subject)["workflow"]["bindings"]["work-1"]["input"]["fields"]
        ["subject"]["fields"];
    let from = |field: &str| json!({"type":"input","path":format!("/{field}")});
    assert_eq!(subject["id"], from("application"));
    assert_eq!(subject["version"], from("version"));
    assert_eq!(
        subject["type"],
        json!({"type":"literal","value":"event-application"})
    );

    vary(root, |service| {
        service["starts"]["submitted"]
            .as_object_mut()
            .unwrap()
            .remove("subject");
    });
    let report = plan(root, &journey(), false);
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["path"], "/placements/0/ask", "{report}");
    assert!(
        words(finding).contains("which record the question is about"),
        "{report}"
    );
}

/// Let the service read a record by this field of the application, and say what
/// the offices call it. `events.again` reads the record of that reading again.
pub(super) fn reads(service: &mut Value, by: &str, source: &str, kind: &str) {
    let record = json!({"title":"Record","type":"string","format":"uuid"});
    let text = json!({"title":"Name","type":"string","minLength":1,"maxLength":128});
    let mut add = |fields: &str| {
        let fields = service.pointer_mut(fields).unwrap();
        fields["properties"]["record"] = record.clone();
        let required = fields["required"].as_array_mut().unwrap();
        required.push(json!("record"));
    };
    add("/types/event-application");
    add("/starts/submitted/event/properties/data");
    service["starts"]["submitted"]["input"]["fields"]["record"] =
        json!({"type":"input","path":"/data/record"});
    // A register reads a record by its stable identifier.
    for application in [
        "/types/event-application/properties/application",
        "/starts/submitted/event/properties/subject/properties/recordReference",
    ] {
        service.pointer_mut(application).unwrap()["format"] = json!("uuid");
    }
    service["operations"]["read"] = json!({"uses":"breg.read-record/v1","connection":"register"});
    let mut offer = |id: &str, slot: &str, role: &str, field: &str, produces: &str| {
        service["types"][produces] = json!({"title":"Record of the register","type":"object",
            "additionalProperties":false,"required":["record","revision","name"],
            "properties":{"record":record,"name":text,
                "revision":{"title":"Version","type":"string","minLength":1,"maxLength":128}}});
        service["offers"][id] = json!({
            "label":"Read the record","kind":"action","operation":"read",
            "inputs":{slot:role},
            "record":{"collection":"records",
                "idFrom":{"slot":slot,"field":field},
                "facts":{"record":"/data/recordId","revision":"/data/revisionId",
                    "name":"/data/domainData/name"},
                "produces":produces,
                "subject":{"source":source,"type":kind,"referenceField":"name"}}});
    };
    offer("read", "application", "event-application", by, "reading");
    offer("again", "earlier", "reading", "record", "later-reading");
}

/// Whether a question can be asked at this result, as an editor reads it before
/// the owner writes one.
fn askable<'a>(report: &'a Value, from: &str, exit: &str) -> &'a Value {
    let mut points = report["points"].as_array().unwrap().iter();
    let point = points.find(|point| point["from"] == from && point["exit"] == exit);
    &point.unwrap()["ask"]
}

#[test]
fn a_report_says_where_a_question_can_be_asked_and_why_not() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &journey(), true);
    for (from, exit) in [
        ("start", "next"),
        ("work-1", "taken"),
        ("work-2", "approved"),
    ] {
        assert_eq!(askable(&report, from, exit), &json!({"possible":true}));
    }
    let open = json!({"possible":false,"why":"open-request"});
    assert_eq!(askable(&report, "work-1", "pending-at-limit"), &open);
    let words = &report["unavailableReasons"];
    assert!(words["open-request"].as_str().unwrap().ends_with('.'));

    // The start names no record, and only the reading does.
    vary(root, |service| {
        reads(service, "record", "places", "place");
        let start = service["starts"]["submitted"].as_object_mut().unwrap();
        start.remove("subject");
    });
    let mut choices = after_readings(&["events.read"]);
    choices["placements"].as_array_mut().unwrap().truncate(1);
    choices["endings"] = json!([]);
    let report = plan(root, &choices, true);
    let unknown = json!({"possible":false,"why":"no-record"});
    assert_eq!(askable(&report, "start", "next"), &unknown);
    assert_eq!(
        askable(&report, "work-1", "next"),
        &json!({"possible":true})
    );
    let words = &report["unavailableReasons"]["no-record"];
    assert!(words.as_str().unwrap().contains("No record"), "{report}");
    // The checker says the same once the question is there.
    plan(root, &after_readings(&["events.read"]), true);
    let refused = plan(root, &journey(), false);
    assert_eq!(refused["diagnostics"][0]["path"], "/placements/0/ask");
}

/// The question about the place, after steps that each read a record.
pub(super) fn after_readings(offers: &[&str]) -> Value {
    let mut choices = journey();
    let mut question = choices["placements"][0].clone();
    let mut from = "start".to_owned();
    let mut placements = Vec::new();
    for (index, offer) in offers.iter().enumerate() {
        let id = format!("work-{}", index + 1);
        placements.push(json!({"id":id,"offer":offer,"from":from,"exit":"next"}));
        from = id;
    }
    let id = format!("work-{}", offers.len() + 1);
    question["id"] = json!(id);
    question["from"] = json!(from);
    placements.push(question);
    choices["placements"] = json!(placements);
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["from"] == "work-1");
    for end in endings.iter_mut() {
        end["from"] = json!(id);
    }
    endings.insert(0, ending("end-1", &id, "free", "Place free", "other"));
    choices
}

// Two cases about one place are two pieces of work when the start names the
// application. Without that, they share the answer, and the owner reads so.
#[test]
fn a_question_is_about_the_record_that_the_case_started_with() {
    const SHARED: &str = "Every case about this version of this record gets the same answer.";
    const APPLICATION: (&str, &str) = ("events", "event-application");
    let once: &[&str] = &["events.read"];
    let twice: &[&str] = &["events.read", "events.again"];
    // Which reading the question is about, or none for the start.
    for (named, by, (source, kind), offers, reading) in [
        (true, "record", ("places", "place"), once, None),
        // Only one of the two names is not enough to be the same record type.
        (true, "application", ("places", APPLICATION.1), once, None),
        (true, "application", (APPLICATION.0, "place"), once, None),
        // The application itself, in a version that can be newer.
        (true, "application", APPLICATION, once, Some("work-1")),
        (true, "application", APPLICATION, twice, Some("work-2")),
        // Another record of the same type, such as the guardian of a person.
        (true, "record", APPLICATION, once, None),
        (true, "record", APPLICATION, twice, None),
        (false, "record", ("places", "place"), once, Some("work-1")),
        (false, "record", ("places", "place"), twice, Some("work-2")),
    ] {
        let case = format!("start names a record: {named}, {offers:?} by {by}, {source}/{kind}");
        let temp = installation();
        vary(temp.path(), |service| {
            reads(service, by, source, kind);
            if !named {
                let start = service["starts"]["submitted"].as_object_mut().unwrap();
                start.remove("subject");
            }
        });
        let report = plan(temp.path(), &after_readings(offers), true);
        let step = format!("work-{}", offers.len() + 1);
        let request = &workflow_file(&report)["workflow"]["bindings"][&step]["input"]["fields"];
        let subject = &request["subject"]["fields"];
        let (about, record) = match reading {
            None => (
                APPLICATION.1,
                ["/application", "/version", "/application"]
                    .map(|path| json!({"type":"input","path":path})),
            ),
            Some(read) => (
                kind,
                [
                    "/data/recordId",
                    "/data/revisionId",
                    "/data/domainData/name",
                ]
                .map(|path| json!({"type":"step","step":read,"path":path})),
            ),
        };
        assert_eq!(subject["type"]["value"], about, "{case}");
        let [id, version, reference] = record;
        assert_eq!(subject["id"], id, "{case}");
        assert_eq!(subject["version"], version, "{case}");
        assert_eq!(request["requesterReference"], reference, "{case}");
        let said = &activity(&report, &step)["question"]["sharedAnswer"];
        let expected = if named { Value::Null } else { json!(SHARED) };
        assert_eq!(*said, expected, "{case}: {report}");
    }
}

// The owner can place one reading twice and choose the record of each. A
// question that could take either record stays about the one of the start.
#[test]
fn a_question_follows_a_reading_only_when_it_is_sure_of_the_record() {
    let temp = installation();
    let root = temp.path();
    vary(root, |service| {
        reads(service, "application", "events", "event-application");
        // A second type of reading that starts from the other record.
        let mut other = service["offers"]["read"].clone();
        other["record"]["idFrom"]["field"] = json!("record");
        service["offers"]["other"] = other;
    });
    let subject = |choices: &Value| {
        let report = plan(root, choices, true);
        let bindings = &workflow_file(&report)["workflow"]["bindings"];
        bindings["work-3"]["input"]["fields"]["subject"]["fields"]["id"].clone()
    };
    let of_start = json!({"type":"input","path":"/application"});
    for offers in [
        ["events.read", "events.other"],
        ["events.other", "events.read"],
    ] {
        assert_eq!(subject(&after_readings(&offers)), of_start, "{offers:?}");
    }
    let mut chosen = after_readings(&["events.read", "events.other"]);
    chosen["placements"][2]["sources"] = json!([
        {"pack":"events","role":"reading","from":"work-1"}]);
    assert_eq!(
        subject(&chosen),
        json!({"type":"step","step":"work-1","path":"/data/recordId"})
    );

    // No step can pass for the start.
    let mut posing = after_readings(&["events.other"]);
    posing["placements"][0]["id"] = json!("start");
    posing["placements"][1]["from"] = json!("start");
    let report = plan(root, &posing, false);
    assert_eq!(
        report["diagnostics"][0]["path"], "/placements/0/id",
        "{report}"
    );
}

#[test]
fn a_change_of_what_an_office_may_see_concerns_only_the_procedures_that_ask_it() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let files = promote(root, &examples(), true)["files"].clone();
    let relabel = |office: &str| {
        let checked = install(root, &files);
        prepare(checked.path(), |all| {
            all["workLists"][office]["facts"][0]["label"] = json!("Another label");
        });
        checked
    };
    run(
        relabel("fire-safety").path(),
        "check",
        &["--deny-warnings"],
        true,
    );
    run(
        relabel("public-places").path(),
        "check",
        &["--deny-warnings"],
        false,
    );
}

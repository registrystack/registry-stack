// SPDX-License-Identifier: Apache-2.0
//! Every ending says what it means for the applicant. The tool proposes one
//! of four meanings, and only the owner of the procedure confirms it.
use super::{cautions::cautions, officer_decision as permits, *};

const DIFFERS: &str = "procedure.ending.meaning-differs";
const NOT_TOLD: &str = "procedure.ending.applicant-not-told";
const NOT_CONFIRMED: &str = "procedure.ending.meaning-not-confirmed";

/// The decision procedure as an owner leaves it who confirmed nothing yet.
fn unconfirmed() -> Value {
    let mut edit = permits::journey();
    for ending in edit["endings"].as_array_mut().unwrap() {
        ending.as_object_mut().unwrap().remove("meaning");
    }
    edit
}

/// A cancelled request ends where a refusal ends.
fn cancelled_as_refused(mut edit: Value) -> Value {
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["id"] != "end-5");
    edit["joins"] = json!([{"from":"work-1","exit":"cancelled","to":"end-3"}]);
    edit
}

fn at<'a>(edit: &'a mut Value, id: &str) -> &'a mut Value {
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.iter_mut().find(|end| end["id"] == id).unwrap()
}

fn codes(report: &Value) -> Vec<(&str, &str)> {
    let place = |finding: &'static str| finding;
    let (code, path) = (place("code"), place("path"));
    let found = cautions(report).into_iter();
    found
        .map(|f| (f[code].as_str().unwrap(), f[path].as_str().unwrap()))
        .collect()
}

#[test]
fn a_meaning_is_proposed_from_the_results_and_never_counts_as_confirmed() {
    let temp = permits::installation();
    let report = plan(temp.path(), &unconfirmed(), true);
    assert_eq!(
        report["proposedMeanings"],
        // Nobody can say for the owner what a paid fee or a question means.
        json!({"end-3":"refused","end-5":"closed-without-decision",
            "end-6":"closed-without-decision","end-7":"closed-without-decision"})
    );
    assert_eq!(
        report["meanings"],
        json!([{"id":"granted","label":"Granted"},{"id":"refused","label":"Refused"},
            {"id":"closed-without-decision","label":"Closed without a decision"},
            {"id":"other","label":"Something else"}])
    );
    for ending in report["choices"]["endings"].as_array().unwrap() {
        assert!(ending.get("meaning").is_none(), "{ending}");
    }
    let saved = report["files"]["workflow.yaml"].as_str().unwrap();
    assert!(!saved.contains("meaning"), "{saved}");
}

#[test]
fn an_approval_that_is_only_recorded_afterwards_still_proposes_granted() {
    let temp = correction::installation();
    let report = plan(temp.path(), &correction::journey(7, "intake"), true);
    let proposed = &report["proposedMeanings"];
    assert_eq!(proposed["end-1"], "granted", "{proposed}");
    assert_eq!(proposed["end-3"], "closed-without-decision", "{proposed}");
}

// T1: a cancelled request is not a refused one.
#[test]
fn a_cancelled_request_that_ends_as_refused_is_pointed_out() {
    let temp = permits::installation();
    let root = temp.path();
    let report = plan(root, &cancelled_as_refused(unconfirmed()), true);
    assert_eq!(report["proposedMeanings"]["end-3"], "refused");
    assert_eq!(codes(&report), [(DIFFERS, "/joins/0")]);
    let text = words(cautions(&report)[0]);
    for part in [
        "Cancelled",
        "Refused",
        "end-3",
        "work-1",
        "Closed without a decision",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    // It is a warning, so the draft can be kept.
    save(root, &report);
    let refused = run(root, "author", &["--draft", "--deny-warnings"], false);
    assert_eq!(refused["diagnostics"][0]["code"], DIFFERS);

    // With an ending of its own the two cases end where they belong.
    let apart = plan(root, &permits::journey(), true);
    assert_eq!(codes(&apart), []);
    save(root, &apart);
    for (result, end, meaning) in [
        ("cancelled", ("end-5", "intake"), "closed-without-decision"),
        ("rejected", ("end-3", "central"), "refused"),
    ] {
        let tried = permits::try_example(root, &permits::example(result, &[result], end), true);
        assert_eq!(tried["case"]["outcome"], end.0);
        let mut edit = apart["choices"].clone();
        assert_eq!(at(&mut edit, end.0)["meaning"], meaning);
    }
}

#[test]
fn a_replaced_or_late_request_is_neither_refused_nor_granted() {
    let temp = permits::installation();
    let root = temp.path();
    for exit in ["cancelled", "superseded", "pending-at-limit"] {
        for meaning in ["refused", "granted"] {
            let mut edit = permits::journey();
            let endings = edit["endings"].as_array_mut().unwrap();
            let index = endings.iter().position(|end| end["exit"] == exit).unwrap();
            endings[index]["meaning"] = json!(meaning);
            let place = format!("/endings/{index}");
            let report = plan(root, &edit, true);
            assert_eq!(codes(&report), [(DIFFERS, place.as_str())], "{exit}");
        }
    }
}

// An answer in time and none in time share an ending. One warning says so.
#[test]
fn one_place_gets_one_warning() {
    let temp = permits::installation();
    let mut edit = permits::journey();
    edit["endings"].as_array_mut().unwrap().pop();
    edit["joins"] = json!([{"from":"work-1","exit":"pending-at-limit","to":"end-3"}]);
    let shared = ("procedure.no-answer.shared-ending", "/joins/0");
    assert_eq!(codes(&plan(temp.path(), &edit, true)), [shared]);

    let mut edit = permits::journey();
    at(&mut edit, "end-7")
        .as_object_mut()
        .unwrap()
        .remove("followUp");
    let nobody = ("procedure.no-answer.no-office", "/endings/6");
    assert_eq!(codes(&plan(temp.path(), &edit, true)), [nobody]);
}

#[test]
fn an_applicant_whom_nobody_tells_is_pointed_out() {
    let temp = permits::installation();
    let mut edit = permits::journey();
    for id in ["end-1", "end-3", "end-4", "end-5"] {
        at(&mut edit, id)
            .as_object_mut()
            .unwrap()
            .remove("followUp");
    }
    // A granted case and "something else" need no word about a refusal.
    let report = plan(temp.path(), &edit, true);
    assert_eq!(
        codes(&report),
        [(NOT_TOLD, "/endings/2"), (NOT_TOLD, "/endings/4")]
    );
}

// The meaning was right when it was confirmed. Then the owner moved a route.
#[test]
fn a_confirmed_meaning_is_questioned_after_the_routes_change() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = permits::journey();
    assert_eq!(codes(&plan(root, &edit, true)), []);
    at(&mut edit, "end-3")["exit"] = json!("cancelled");
    at(&mut edit, "end-5")["exit"] = json!("rejected");
    let report = plan(root, &edit, true);
    assert_eq!(
        codes(&report),
        [(DIFFERS, "/endings/2"), (DIFFERS, "/endings/4")]
    );
    // The stored meanings stay the owner's. The proposal shows the difference.
    assert_eq!(at(&mut edit, "end-3")["meaning"], "refused");
    assert_eq!(report["choices"]["endings"][2]["meaning"], "refused");
    assert_eq!(
        report["proposedMeanings"]["end-3"],
        "closed-without-decision"
    );

    // Also "something else" is questioned once the results agree.
    let mut edit = permits::journey();
    at(&mut edit, "end-3")["meaning"] = json!("other");
    assert_eq!(codes(&plan(root, &edit, true)), [(DIFFERS, "/endings/2")]);
}

#[test]
fn a_version_says_which_meanings_nobody_confirmed() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = permits::journey();
    for id in ["end-2", "end-3"] {
        at(&mut edit, id).as_object_mut().unwrap().remove("meaning");
    }
    save(root, &plan(root, &edit, true));
    // Someone who asks for a clean result cannot save it.
    let refused = permits::promote(root, &permits::examples(), false);
    let open = refused["diagnostics"].as_array().unwrap();
    assert_eq!(open.len(), 2);
    assert!(open.iter().all(|finding| finding["code"] == NOT_CONFIRMED));
    assert!(words(&open[0]).contains("suggest none"), "{refused}");
    assert!(
        words(&open[1]).contains("suggest \\\"Refused\\\""),
        "{refused}"
    );

    // Otherwise the version states what was confirmed and nothing else.
    let shown = run(root, "author", &["--promote"], true);
    assert_eq!(
        codes(&shown),
        [(NOT_CONFIRMED, "/endings/1"), (NOT_CONFIRMED, "/endings/2")]
    );
    let bindings = workflow_file(&shown)["workflow"]["bindings"].clone();
    assert_eq!(bindings["end-1"]["meaning"], "granted");
    assert_eq!(bindings["end-5"]["meaning"], "closed-without-decision");
    for id in ["end-2", "end-3"] {
        assert!(bindings[id].get("meaning").is_none(), "{bindings}");
    }

    // The saved version opens again with the same choices, and `explain`
    // shows the meaning of each ending that has one.
    let checked = permits::install(&shown["files"]);
    let opened = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(opened["choices"]["endings"], edit["endings"]);
    let explained = run(checked.path(), "check", &["--explain"], true);
    let steps = explained["steps"].as_array().unwrap();
    let step = |id: &str| steps.iter().find(|step| step["id"] == id).unwrap();
    assert_eq!(step("end-5")["meaning"], "closed-without-decision");
    assert!(step("end-3").get("meaning").is_none());
}

#[test]
fn a_version_from_before_the_meanings_still_opens() {
    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &unconfirmed(), true));
    let examples = json!({"project":{"id":"permit-review","label":"Decide"},
        "examples":permits::examples()});
    fs::write(root.join("examples.json"), examples.to_string()).unwrap();
    let old = run(root, "author", &["--promote"], true);
    let text = old["files"]["workflow.yaml"].as_str().unwrap();
    assert!(!text.contains("meaning"), "{text}");
    let checked = permits::install(&old["files"]);
    run(checked.path(), "check", &["--deny-warnings"], true);
    let opened = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(codes(&opened), []);
    assert_eq!(opened["choices"]["endings"], unconfirmed()["endings"]);
}

#[test]
fn a_person_reads_which_meaning_is_only_proposed() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = unconfirmed();
    at(&mut edit, "end-5")["meaning"] = json!("closed-without-decision");
    fs::write(root.join("choices.json"), edit.to_string()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
    let ran = command.arg("author").arg(root).arg("--plan").output();
    let text = String::from_utf8(ran.unwrap().stdout).unwrap();
    for line in [
        "  Refused (end-3): Refused (suggested, not confirmed)\n",
        "  Request cancelled (end-5): Closed without a decision\n",
        "  Ready to issue (end-1): meaning not stated\n",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
}

/// The central office answers, and one of its answers goes on to another office.
fn second_office(exit: &str) -> Value {
    let mut edit = permits::journey();
    edit["placements"][1] = json!({"id":"work-2","offer":"permits.decision","from":"work-1",
        "exit":exit,"office":"coastal","waitSeconds":1_209_600});
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["from"] == "work-1" && end["exit"] != exit);
    for (n, result) in RESULTS.iter().enumerate() {
        let end = |id: usize, from: &str| {
            json!({"id":format!("end-{id}"),"from":from,"exit":result,
                "label":format!("Way {id}"),"meaning":meaning(result),
                "followUp":{"office":"intake","work":"Tell the applicant."}})
        };
        if *result == "approved" && exit != "approved" {
            endings.push(end(10, "work-1"));
        }
        endings.push(end(11 + n, "work-2"));
    }
    edit
}

const RESULTS: [&str; 6] = [
    "approved",
    "rejected",
    "changes-requested",
    "cancelled",
    "superseded",
    "pending-at-limit",
];
const LATE: &str = "end-16";

/// The meanings of this ending that get no warning about what leads there.
fn accepted(root: &Path, edit: &Value, id: &str) -> Vec<&'static str> {
    let all = ["granted", "refused", "closed-without-decision", "other"];
    let fits = |meaning: &&str| {
        let mut edit = edit.clone();
        at(&mut edit, id)["meaning"] = json!(*meaning);
        let report = plan(root, &edit, true);
        !codes(&report).iter().any(|(code, _)| *code == DIFFERS)
    };
    all.into_iter().filter(fits).collect()
}

// The second office stays silent. The refusal of the first one still stands.
#[test]
fn a_refusal_is_not_forgotten_when_a_later_request_ends_without_a_decision() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = second_office("rejected");
    let report = plan(root, &edit, true);
    for id in ["end-14", "end-15", LATE] {
        assert_eq!(report["proposedMeanings"].get(id), None, "{id}");
        let why = report["openMeanings"][id].as_str().unwrap();
        assert!(why.contains("A decision was made earlier"), "{why}");
        assert!(why.contains("you have to say"), "{why}");
        let named = "\"Refused\", \"Closed without a decision\", \"Something else\".";
        assert!(why.ends_with(named), "{why}");
        // "Granted" fits neither the refusal nor the silence.
        let fits = ["refused", "closed-without-decision", "other"];
        assert_eq!(accepted(root, &edit, id), fits, "{id}");
    }
    at(&mut edit, LATE)["meaning"] = json!("granted");
    let report = plan(root, &edit, true);
    let text = words(cautions(&report)[0]);
    for part in ["Closed without a decision", "earlier decision", "Refused"] {
        assert!(text.contains(part), "{part}: {text}");
    }

    // The true meaning can be saved by someone who asks for a clean result.
    let shown = json!({"activity":"street-market","location":"harbour-square"});
    let mut examples = Vec::new();
    for end in edit["endings"].as_array().unwrap() {
        let mut results = vec![end["exit"].as_str().unwrap()];
        if end["from"] == "work-2" {
            results.insert(0, "rejected");
        }
        let place = (
            end["id"].as_str().unwrap(),
            end["followUp"]["office"].as_str().unwrap(),
        );
        let mut example = permits::example(place.0, &results, place);
        for read in example["reads"].as_array_mut().unwrap() {
            read["query"] = shown.clone();
        }
        examples.push(example);
    }
    for meaning in ["refused", "closed-without-decision"] {
        at(&mut edit, LATE)["meaning"] = json!(meaning);
        save(root, &plan(root, &edit, true));
        permits::promote(root, &examples, true);
    }
    at(&mut edit, LATE)
        .as_object_mut()
        .unwrap()
        .remove("meaning");
    let report = plan(root, &edit, true);
    save(root, &report);
    let refused = permits::promote(root, &examples, false);
    let text = refused["diagnostics"][0]["message"].as_str().unwrap();
    let why = report["openMeanings"][LATE].as_str().unwrap();
    assert!(text.contains(why), "{text}");
}

#[test]
fn a_recorded_approval_is_not_forgotten_either() {
    let temp = correction::installation();
    let root = temp.path();
    let mut edit = correction::journey(7, "intake");
    for step in [
        json!({"id":"work-4","offer":"copies.read-request","from":"work-3","exit":"next"}),
        json!({"id":"work-5","offer":"copies.decision","from":"work-4","exit":"next",
            "office":"central","waitSeconds":86_400,
            "sources":[{"role":"copy-request","from":"work-4"}]}),
    ] {
        edit["placements"].as_array_mut().unwrap().push(step);
    }
    let end = at(&mut edit, "end-1");
    end["from"] = json!("work-5");
    end["exit"] = json!("pending-at-limit");
    let report = plan(root, &edit, true);
    assert_eq!(report["proposedMeanings"].get("end-1"), None);
    assert!(report["openMeanings"]["end-1"].is_string(), "{report}");
    let fits = ["granted", "closed-without-decision", "other"];
    assert_eq!(accepted(root, &edit, "end-1"), fits);
}

// An approval that nobody recorded is no final decision.
#[test]
fn an_approval_that_is_not_recorded_grants_nothing_when_the_next_office_is_silent() {
    let temp = permits::installation();
    let edit = second_office("approved");
    let report = plan(temp.path(), &edit, true);
    assert_eq!(report["proposedMeanings"][LATE], "closed-without-decision");
    assert_eq!(report.get("openMeanings"), None);
    let only = ["closed-without-decision"];
    assert_eq!(accepted(temp.path(), &edit, LATE), only);
}

// One way comes after a refusal, the other one without any final decision.
#[test]
fn a_meaning_has_to_fit_every_way() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = second_office("approved");
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["from"] == "work-2" || end["exit"] != "rejected");
    edit["joins"] = json!([{"from":"work-1","exit":"rejected","to":"work-2"}]);
    let report = plan(root, &edit, true);
    assert_eq!(report["proposedMeanings"][LATE], "closed-without-decision");
    assert_eq!(accepted(root, &edit, LATE), ["closed-without-decision"]);

    // A refusal and a silence after a refusal have one meaning in common.
    let mut edit = second_office("rejected");
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["id"] != "end-14");
    edit["joins"] = json!([{"from":"work-2","exit":"cancelled","to":"end-12"}]);
    let report = plan(root, &edit, true);
    assert_eq!(report["proposedMeanings"]["end-12"], "refused");
    assert_eq!(accepted(root, &edit, "end-12"), ["refused"]);
}

/// The record is read again, and the office decides on that reading.
fn again(read: &str, decision: &str, from: &str, exit: &str) -> [Value; 2] {
    [
        json!({"id":read,"offer":"copies.read-request","from":from,"exit":exit}),
        json!({"id":decision,"offer":"copies.decision","from":read,"exit":"next",
            "office":"central","waitSeconds":86_400,
            "sources":[{"role":"copy-request","from":read}]}),
    ]
}

// One way comes after a recorded approval, the other one after a refusal.
#[test]
fn closed_is_not_suggested_when_every_way_had_a_decision() {
    let temp = correction::installation();
    let root = temp.path();
    let mut edit = correction::journey(7, "intake");
    let steps = edit["placements"].as_array_mut().unwrap();
    steps.extend(again("work-4", "work-5", "work-3", "next"));
    steps.extend(again("work-6", "work-7", "work-2", "rejected"));
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["exit"] != "rejected");
    let end = at(&mut edit, "end-1");
    end["from"] = json!("work-5");
    end["exit"] = json!("pending-at-limit");
    edit["joins"] = json!([{"from":"work-7","exit":"pending-at-limit","to":"end-1"}]);
    let report = plan(root, &edit, true);
    assert_eq!(report["proposedMeanings"].get("end-1"), None);
    let why = report["openMeanings"]["end-1"].as_str().unwrap();
    let named = "These fit: \"Closed without a decision\", \"Something else\".";
    assert!(why.ends_with(named), "{why}");
    let fits = ["closed-without-decision", "other"];
    assert_eq!(accepted(root, &edit, "end-1"), fits);
}

// The register holds the approval, whatever an office refuses afterwards.
#[test]
fn a_later_refusal_adds_to_a_recorded_approval_and_an_appeal_replaces_a_refusal() {
    let temp = correction::installation();
    let root = temp.path();
    let mut edit = correction::journey(7, "intake");
    let steps = edit["placements"].as_array_mut().unwrap();
    steps.extend(again("work-4", "work-5", "work-3", "next"));
    let end = at(&mut edit, "end-1");
    end["from"] = json!("work-5");
    end["exit"] = json!("rejected");
    let report = plan(root, &edit, true);
    assert_eq!(report["proposedMeanings"].get("end-1"), None);
    let why = report["openMeanings"]["end-1"].as_str().unwrap();
    assert!(why.contains("One request was granted and another one refused"));
    let fits = ["granted", "refused", "other"];
    assert_eq!(accepted(root, &edit, "end-1"), fits);

    // Silence after both leaves both as they were.
    let steps = edit["placements"].as_array_mut().unwrap();
    steps.extend(again("work-6", "work-7", "work-5", "rejected"));
    let end = at(&mut edit, "end-1");
    end["from"] = json!("work-7");
    end["exit"] = json!("pending-at-limit");
    let all = ["granted", "refused", "closed-without-decision", "other"];
    assert_eq!(accepted(root, &edit, "end-1"), all);

    // The other order: the second decision changed the outcome.
    let mut edit = correction::journey(7, "intake");
    let steps = edit["placements"].as_array_mut().unwrap();
    let mut record = steps.pop().unwrap();
    record["from"] = json!("work-5");
    record["sources"] = json!([{"role":"copy-request","from":"work-4"}]);
    steps.extend(again("work-4", "work-5", "work-2", "rejected"));
    steps.push(record);
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["exit"] != "rejected");
    let report = plan(root, &edit, true);
    assert_eq!(report["proposedMeanings"]["end-1"], "granted");
    assert_eq!(accepted(root, &edit, "end-1"), ["granted"]);
}

/// The proposals read the results of placed work. A withdrawal is not among
/// them, so an answer that a withdrawal brings never looks like a closed one.
#[test]
fn a_draft_places_no_withdrawal_that_a_proposal_would_have_to_read() {
    let temp = permits::installation();
    let mut edit = permits::journey();
    edit["placements"][0]["resultOf"] = json!("work-1");
    let refused = plan(temp.path(), &edit, false);
    let found = &refused["diagnostics"][0];
    assert_eq!(found["path"], "/placements/0/resultOf", "{refused}");
}

/// Both findings of the laboratory end as refused, and no office tells anyone.
fn refused_by_the_laboratory() -> Value {
    let temp = order::laboratory();
    let mut edit = order::json_file(temp.path(), "choices.json");
    for ending in edit["endings"].as_array_mut().unwrap() {
        if ending["id"] != "end-3" {
            ending["meaning"] = json!("refused");
            ending.as_object_mut().unwrap().remove("followUp");
        }
    }
    edit
}

fn untold(report: &Value) -> Vec<&str> {
    let found = codes(report).into_iter();
    found
        .filter(|(code, _)| *code == NOT_TOLD)
        .map(|(_, path)| path)
        .collect()
}

#[test]
fn an_activity_that_tells_the_applicant_counts_only_after_its_accepted_result() {
    let temp = order::laboratory();
    let root = temp.path();
    let edit = refused_by_the_laboratory();
    let silent = plan(root, &edit, true);
    assert_eq!(untold(&silent), ["/endings/0", "/endings/1", "/endings/3"]);
    assert!(silent.get("applicantToldBy").is_none(), "{silent}");

    order::vary(root, |service| {
        service["offers"]["order"]["function"]["tellsApplicant"] = json!(true);
    });
    let report = plan(root, &edit, true);
    // The order went out before the finding, so it told nobody about the
    // refusal. Neither did the refused order.
    assert_eq!(untold(&report), ["/endings/0", "/endings/1", "/endings/3"]);
    assert!(report.get("applicantToldBy").is_none(), "{report}");
    // The declaration is a statement about the service, not about the run. Only
    // the digest of the installed packages follows it.
    let written = |report: &Value| {
        let mut files = report["files"].clone();
        let workflow = files["workflow.yaml"].as_str().unwrap().lines();
        files["workflow.yaml"] = workflow
            .filter(|line| !line.starts_with("  dependencies: sha256:"))
            .collect();
        files
    };
    assert_eq!(written(&report), written(&silent));
}

#[test]
fn a_function_after_a_decision_can_tell_the_applicant_too() {
    let mut service = service_function::grant_service();
    service["offers"]["request-grant"]["function"]["tellsApplicant"] = json!(true);
    let temp = disposition::install_service(&service, &disposition::action_contract());
    let mut choices = service_function::grant_journey();
    let report = plan(temp.path(), &choices, true);
    assert_eq!(report["applicantToldBy"], json!({"end-1":["work-4"]}));

    // One way that tells nobody is enough: the refused call told nobody.
    choices["endings"].as_array_mut().unwrap().pop();
    choices["joins"] = json!([{"from":"work-4","exit":"refused","to":"end-1"}]);
    let report = plan(temp.path(), &choices, true);
    assert!(report.get("applicantToldBy").is_none(), "{report}");
}

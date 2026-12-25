// SPDX-License-Identifier: Apache-2.0
//! A service says whether an order needs a decision. Where it needs one, the
//! order belongs only after that decision, about the same information, on every
//! way. Where the service says nothing, a way without an approval is pointed out.
use super::{
    disposition::{standalone, write_files},
    missing,
    officer_decision::{
        examples, install, installation, journey, promote, read_yaml, try_example, vary,
    },
    order, plan, record_read, run, save, words,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const RECEIPT: &str = "00000000-0004-4000-8000-000000000001";
const ISSUE: &str = "permits.issue";
const NEEDED: &str = "decision.approved";
const NOT_SAID: &str = "procedure.order.approval-not-said";

/// What the service says about the decision before "Issue the permit".
pub(super) fn needed() -> Value {
    json!({"decision":"decision","onDecision":"approved"})
}

/// Add an activity that issues the permit. `approval` is what the service
/// says about a decision before it.
fn issues(service: &mut Value, approval: Option<Value>) {
    service["types"]["permit-receipt"] = json!({"type":"object","additionalProperties":false,
        "required":["receiptId"],
        "properties":{"receiptId":{"type":"string","format":"uuid"}}});
    service["operations"]["issue-permit"] = json!({"uses":"service.invoke-function/v1",
        "connection":"permit-office","serviceFunction":"issue-permit"});
    service["offers"]["issue"] = json!({"label":"Issue the permit","kind":"action",
        "operation":"issue-permit","inputs":{"application":"submitted-application"},
        "function":{"type":"order","receipt":"permit-receipt","refusals":["permit-refused"],
            "request":{"application":{"slot":"application","field":"application"}}}});
    if let Some(approval) = approval {
        service["offers"]["issue"]["function"]["approval"] = approval;
    }
}

pub(super) fn permits(approval: Option<Value>) -> tempfile::TempDir {
    let temp = installation();
    vary(temp.path(), |service| issues(service, approval));
    temp
}

/// The central office decides, and the permit is issued after its approval.
fn issued() -> Value {
    let mut choices = journey();
    choices["placements"][1]["offer"] = json!(ISSUE);
    let endings = choices["endings"].as_array_mut().unwrap();
    for (ending, exit, label) in [(0, "next", "Permit issued"), (1, "refused", "Not issued")] {
        endings[ending]["exit"] = json!(exit);
        endings[ending]["label"] = json!(label);
    }
    endings[1]["meaning"] = json!("other");
    choices
}

/// The permit is issued straight after the start.
pub(super) fn without_a_decision() -> Value {
    let mut choices = issued();
    choices["placements"].as_array_mut().unwrap().remove(0);
    choices["placements"][0]["from"] = json!("start");
    choices["placements"][0]["exit"] = json!("next");
    choices["endings"].as_array_mut().unwrap().truncate(2);
    choices
}

fn issued_examples() -> Vec<Value> {
    let mut all = examples();
    all[0]["reads"][1]["result"] = json!("next");
    all[0]["reads"][1]["output"] = json!({"receiptId":RECEIPT});
    all[1]["reads"][1]["result"] = json!("refused");
    all[1]["reads"][1]["refusalCode"] = json!("permit-refused");
    all
}

fn promoted(approval: Option<Value>) -> Value {
    let temp = permits(approval);
    save(temp.path(), &plan(temp.path(), &issued(), true));
    promote(temp.path(), &issued_examples(), true)["files"].clone()
}

/// The checked files beside a service that says this about the order.
fn installed(files: &Value, approval: Option<Value>) -> tempfile::TempDir {
    let checked = install(files);
    vary(checked.path(), |service| issues(service, approval));
    checked
}

/// The only problem of this draft is the missing decision, and no case can be
/// tried or saved as a version.
#[track_caller]
fn undecided(root: &Path, choices: &Value) -> String {
    let report = plan(root, choices, true);
    let problems = report["problems"].as_array().unwrap();
    assert_eq!(problems.len(), 1, "{report}");
    let problem = &problems[0];
    assert_eq!(problem["reason"], "decision-missing", "{problem}");
    let step = problem["step"].as_str().unwrap();
    let mut placed = choices["placements"].as_array().unwrap().iter();
    let index = placed.position(|p| p["id"] == step).unwrap();
    assert_eq!(choices["placements"][index]["offer"], ISSUE);
    assert_eq!(problem["path"], format!("/placements/{index}"));
    assert_eq!(report["rehearsalBlocker"], "decision-missing", "{report}");
    save(root, &report);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["problems"], report["problems"]);
    for refused in [
        try_example(root, &issued_examples()[0], false),
        promote(root, &issued_examples(), false),
    ] {
        assert_eq!(refused["diagnostics"][0]["message"], problem["message"]);
    }
    words(problem)
}

/// The steps that a warning about an order without a word of IT names.
fn unsaid(report: &Value) -> Vec<String> {
    let all = report["diagnostics"].as_array().unwrap().iter();
    all.filter(|finding| finding["code"] == NOT_SAID)
        .map(words)
        .collect()
}

fn offer(report: &Value) -> Value {
    let mut all = report["activities"].as_array().unwrap().iter();
    all.find(|entry| entry["id"] == ISSUE).unwrap().clone()
}

#[test]
fn an_order_names_the_decision_that_it_needs() {
    let temp = permits(Some(needed()));
    let root = temp.path();
    let report = plan(root, &issued(), true);
    let shown = offer(&report);
    assert_eq!(shown["function"]["decision"], "permits.decision");
    assert_eq!(shown["function"]["onDecision"], "approved");
    let label = "The result \"Permit approved\" of \"Request a decision on the application\"";
    assert_eq!(shown["needs"][NEEDED], label);
    for (from, exit, expected) in [
        ("start", "next", json!([NEEDED])),
        ("work-1", "approved", json!([])),
        ("work-1", "rejected", json!([NEEDED])),
        ("work-1", "changes-requested", json!([NEEDED])),
        ("work-1", "cancelled", json!([NEEDED])),
        ("work-2", "next", json!([])),
    ] {
        assert_eq!(
            missing(&report, from, exit, ISSUE),
            expected,
            "{from} {exit}"
        );
    }
    for (visit, expected) in [
        (None, json!([NEEDED])),
        (Some("permits.decision=approved"), json!([])),
        (Some("permits.decision=rejected"), json!([NEEDED])),
    ] {
        let mut args = vec!["--start", "permits.submitted"];
        args.extend(visit.into_iter().flat_map(|visit| ["--after", visit]));
        let next = offer(&run(root, "author", &args, true));
        assert_eq!(next["missing"], expected, "{visit:?}");
        assert_eq!(next["function"], shown["function"]);
    }
    let early = format!("{ISSUE}=next");
    let args = ["--start", "permits.submitted", "--after", early.as_str()];
    run(root, "author", &args, false);
}

#[test]
fn a_version_holds_the_order_to_its_decision() {
    let files = promoted(Some(needed()));
    let checked = installed(&files, Some(needed()));
    run(checked.path(), "check", &["--deny-warnings"], true);
    let alone = standalone(&files);
    let root = alone.path();
    let path = root.join("workflow.yaml");
    let mut workflow = read_yaml(&path);
    let activities = &mut workflow["workflow"]["activities"];
    assert_eq!(
        activities["work-2"]["requires"],
        json!([{"activity":"work-1","output":"approved"}])
    );
    let output = &mut activities["work-1"]["outputs"]["approved"];
    assert_eq!(*output, json!({"onExit":"approved"}));
    run(root, "check", &["--deny-warnings"], true);
    run(root, "test", &[], true);
    // The finished version holds without the service beside it.
    *output = json!({"onExit":"rejected"});
    fs::write(&path, workflow.to_string()).unwrap();
    let refused = run(root, "check", &[], false);
    let message = refused["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains("without approved"), "{message}");
}

#[test]
fn an_order_before_its_decision_can_be_saved_and_not_tried() {
    let temp = permits(Some(needed()));
    let mut choices = issued();
    let placements = choices["placements"].as_array_mut().unwrap();
    placements.reverse();
    placements[0]["from"] = json!("start");
    placements[0]["exit"] = json!("next");
    placements[1]["from"] = json!("work-2");
    placements[1]["exit"] = json!("next");
    let endings = choices["endings"].as_array_mut().unwrap();
    endings[0]["from"] = json!("work-1");
    endings[0]["exit"] = json!("approved");
    let said = undecided(temp.path(), &choices);
    for part in ["work-2", "Issue the permit", "Permit approved", "every way"] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

#[test]
fn an_order_after_another_result_of_its_decision_is_a_problem() {
    let temp = permits(Some(needed()));
    let root = temp.path();
    // A refusal alone, and an approval that shares the step with a refusal.
    let mut after_refusal = issued();
    after_refusal["placements"][1]["exit"] = json!("rejected");
    after_refusal["endings"][2]["exit"] = json!("approved");
    undecided(root, &after_refusal);
    let mut shared = issued();
    shared["endings"].as_array_mut().unwrap().remove(2);
    shared["joins"] = json!([{"from":"work-1","exit":"rejected","to":"work-2"}]);
    undecided(root, &shared);

    // The coastal office decides again, and its result counts.
    let mut twice = issued();
    let mut second = twice["placements"][0].clone();
    second["id"] = json!("work-3");
    second["from"] = json!("work-1");
    second["exit"] = json!("approved");
    second["office"] = json!("coastal");
    let placements = twice["placements"].as_array_mut().unwrap();
    placements.insert(1, second);
    placements[2]["from"] = json!("work-3");
    let ends = [
        ("changes-requested", "end-4"),
        ("cancelled", "end-5"),
        ("superseded", "end-6"),
        ("pending-at-limit", "end-7"),
    ];
    let joins = ends.map(|(exit, end)| json!({"from":"work-3","exit":exit,"to":end}));
    twice["joins"] = json!(joins);
    let mut approved = twice.clone();
    let joins = approved["joins"].as_array_mut().unwrap();
    joins.push(json!({"from":"work-3","exit":"rejected","to":"end-3"}));
    let report = plan(root, &approved, true);
    assert_eq!(report["problems"], json!([]), "{report}");
    twice["placements"][2]["exit"] = json!("rejected");
    let joins = twice["joins"].as_array_mut().unwrap();
    joins.push(json!({"from":"work-3","exit":"approved","to":"end-3"}));
    undecided(root, &twice);
}

#[test]
fn the_decision_and_the_order_use_the_same_information() {
    let temp = permits(Some(needed()));
    let root = temp.path();
    vary(root, |service| {
        let role = service["types"]["submitted-application"].clone();
        let text = json!({"type":"string","minLength":1,"maxLength":64});
        service["operations"]["read-current"] = json!({"uses":"external.get/v1",
            "connection":"applications","path":"applications/current",
            "responseSchema":{"type":"object","additionalProperties":false,
                "required":["status","body"],"properties":{
                    "status":{"type":"integer","const":200},
                    "body":{"type":"object","additionalProperties":false,
                        "required":["application","state","current"],
                        "properties":{"application":text,"current":role,
                            "state":{"type":"string","enum":["found","withdrawn"]}}}}}});
        service["offers"]["current"] = json!({"label":"Read the current application",
            "kind":"action","operation":"read-current",
            "inputs":{"application":"submitted-application"},
            "query":{"application":{"slot":"application","field":"application"}},
            "decision":"/body/state",
            "expose":{"onExit":"found","path":"/body/current","produces":"submitted-application"}});
    });
    let mut choices = issued();
    let placements = choices["placements"].as_array_mut().unwrap();
    placements.insert(
        1,
        json!({"id":"work-3","offer":"permits.current","from":"work-1","exit":"approved",
            "sources":[{"role":"submitted-application","from":"start"}]}),
    );
    placements[2]["from"] = json!("work-3");
    placements[2]["exit"] = json!("found");
    placements[2]["sources"] = json!([{"role":"submitted-application","from":"work-3"}]);
    choices["joins"] = json!([{"from":"work-3","exit":"withdrawn","to":"end-5"}]);
    let said = undecided(root, &choices);
    for part in ["work-1", "from the start", "work-3", "Choose the start"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    choices["placements"][2]["sources"][0]["from"] = json!("start");
    let report = plan(root, &choices, true);
    assert_eq!(report["problems"], json!([]), "{report}");
}

/// The register is read twice, for `second` the other time, and each reading
/// goes to an office. The permit follows this result of the later decision.
fn read_twice(second: &str, exit: &str, source: &str) -> Value {
    let read = |id: &str, offer: &str, from: &str, exit: &str| json!({"id":id,"offer":offer,"from":from,"exit":exit});
    let decide = |id: &str, office: &str, from: &str| {
        json!({"id":id,"offer":"permits.decision","from":from,"exit":"next","office":office,
            "waitSeconds":1_209_600,"sources":[{"role":"submitted-application","from":from}]})
    };
    let mut choices = issued();
    choices["placements"] = json!([
        read("work-1", "permits.application", "start", "next"),
        decide("work-2", "central", "work-1"),
        read("work-3", second, "work-2", "approved"),
        decide("work-4", "coastal", "work-3"),
        {"id":"work-5","offer":ISSUE,"from":"work-4","exit":exit,
            "sources":[{"role":"submitted-application","from":source}]}]);
    choices["endings"] = json!([]);
    choices
}

/// A register with two fields in the start that can name an application.
fn two_records() -> tempfile::TempDir {
    let temp = permits(Some(needed()));
    vary(temp.path(), |service| {
        record_read::register(service);
        let reference = service["types"]["application-reference"].clone();
        let reference = &reference["properties"]["application"];
        let named = &mut service["types"]["application-reference"];
        named["properties"]["other"] = reference.clone();
        named["required"] = json!(["application", "other"]);
        let start = &mut service["starts"]["submitted"];
        start["input"]["fields"]["other"] = json!({"type":"input","path":"/data/other"});
        start["event"]["required"] = json!(["subject", "data"]);
        start["event"]["properties"]["data"] = json!({"type":"object","required":["other"],
            "properties":{"other":reference}});
        let mut other = service["offers"]["application"].clone();
        other["label"] = json!("Read the other application");
        other["record"]["idFrom"]["field"] = json!("other");
        service["offers"]["other-application"] = other;
    });
    temp
}

fn missing_decisions(report: &Value) -> Vec<String> {
    let all = report["problems"].as_array().unwrap().iter();
    all.filter(|problem| problem["reason"] == "decision-missing")
        .map(words)
        .collect()
}

/// Only the last answer of the decision counts. An earlier approval is gone,
/// also when the later answer is an approval of a newer reading.
#[test]
fn an_order_cannot_use_an_approval_from_before_the_same_decision_was_asked_again() {
    let temp = two_records();
    let root = temp.path();
    let first = read_twice("permits.application", "approved", "work-1");
    let said = missing_decisions(&plan(root, &first, true));
    assert_eq!(said.len(), 1, "{said:?}");
    for part in [
        "work-5",
        "work-2",
        "work-4",
        "only the last answer",
        "work-3",
    ] {
        assert!(said[0].contains(part), "{part}: {}", said[0]);
    }
    let mut last = read_twice("permits.application", "approved", "work-3");
    let report = plan(root, &last, true);
    assert_eq!(missing_decisions(&report), [""; 0]);

    // The order is offered after the later approval, and not after a refusal.
    last["placements"].as_array_mut().unwrap().pop();
    let report = plan(root, &last, true);
    assert_eq!(missing(&report, "work-4", "approved", ISSUE), json!([]));
    let refused = missing(&report, "work-4", "rejected", ISSUE);
    assert_eq!(refused, json!([NEEDED]));
}

/// Nobody can tell from the drawing whether two places name one record.
#[test]
fn a_later_answer_about_a_record_from_another_place_takes_the_approval_away() {
    let temp = two_records();
    let root = temp.path();
    for exit in ["approved", "rejected"] {
        let choices = read_twice("permits.other-application", exit, "work-1");
        let said = missing_decisions(&plan(root, &choices, true));
        assert_eq!(said.len(), 1, "{exit}: {said:?}");
        let repair = "place it before \\\"Request a decision on the application · 2\\\"";
        assert!(said[0].contains(repair), "{exit}: {}", said[0]);
    }
    // Straight after its own approval, before the other record, it stands.
    let mut choices = read_twice("permits.other-application", "approved", "work-1");
    let steps = choices["placements"].as_array_mut().unwrap();
    let mut order = steps.pop().unwrap();
    order["from"] = json!("work-2");
    order["exit"] = json!("approved");
    steps[2]["from"] = json!("work-5");
    steps[2]["exit"] = json!("next");
    steps.insert(2, order);
    assert_eq!(missing_decisions(&plan(root, &choices, true)), [""; 0]);
}

/// The service said nothing when this version was saved, and says so now.
#[test]
fn a_version_saved_before_the_service_named_a_decision_still_opens() {
    let mut choices = issued();
    choices["placements"][1]["exit"] = json!("rejected");
    choices["endings"][2]["exit"] = json!("approved");
    choices["endings"][2]["meaning"] = json!("granted");
    let mut cases = issued_examples();
    for (case, result) in [(0, "rejected"), (1, "rejected"), (2, "approved")] {
        cases[case]["reads"][0]["result"] = json!(result);
    }
    let temp = permits(None);
    let root = temp.path();
    save(root, &plan(root, &choices, true));
    let collection = json!({"project":{"id":"permit-review","label":"Decide on the application"},
        "examples":cases});
    fs::write(root.join("examples.json"), collection.to_string()).unwrap();
    let files = run(root, "author", &["--promote"], true)["files"].clone();

    let changed = installed(&files, Some(needed()));
    let opened = run(changed.path(), "author", &["--draft"], true);
    assert_eq!(opened["checkedBase"]["version"], "1");
    let problems = opened["problems"].as_array().unwrap().iter();
    let reasons = problems.map(|problem| problem["reason"].as_str().unwrap());
    assert_eq!(reasons.collect::<Vec<_>>(), ["decision-missing"]);
}

#[test]
fn an_order_without_a_word_of_the_service_is_pointed_out_only_without_an_approval() {
    let temp = permits(None);
    let root = temp.path();
    assert_eq!(unsaid(&plan(root, &issued(), true)), [""; 0]);

    // Straight after the start, and after a refusal.
    let first = without_a_decision();
    let report = plan(root, &first, true);
    let said = unsaid(&report);
    assert_eq!(said.len(), 1, "{report}");
    for part in ["work-2", "after the start", "without an approval", "Ask IT"] {
        assert!(said[0].contains(part), "{part}: {}", said[0]);
    }
    assert_eq!(report["problems"], json!([]), "a warning only: {report}");
    let mut shared = issued();
    shared["endings"].as_array_mut().unwrap().remove(2);
    shared["joins"] = json!([{"from":"work-1","exit":"rejected","to":"work-2"}]);
    let said = unsaid(&plan(root, &shared, true));
    assert_eq!(said.len(), 1);
    assert!(said[0].contains("Permit refused"), "{}", said[0]);
    assert!(!said[0].contains("Permit approved"), "{}", said[0]);

    // A request that ended without a decision approved nothing either.
    let mut closed = issued();
    closed["placements"][1]["exit"] = json!("cancelled");
    closed["endings"][4]["exit"] = json!("approved");
    assert_eq!(unsaid(&plan(root, &closed, true)).len(), 1);

    // One word of the service ends it, for the same choices.
    let said = permits(Some(json!("not-required")));
    let report = plan(said.path(), &first, true);
    assert_eq!(unsaid(&report), [""; 0]);
    assert_eq!(offer(&report)["function"]["approval"], "not-required");
}

/// The version stays as it is. Only a strict check waits for the word of IT.
#[test]
fn a_strict_check_refuses_a_version_whose_order_nobody_spoke_about() {
    let temp = order::laboratory();
    let root = temp.path();
    let silent = |service: &mut Value| {
        let function = service["offers"]["order"]["function"].as_object_mut();
        function.unwrap().remove("approval").unwrap();
    };
    order::vary(root, silent);
    save(
        root,
        &plan(root, &order::json_file(root, "choices.json"), true),
    );
    run(root, "author", &["--promote", "--deny-warnings"], false);
    let checked = run(root, "author", &["--promote"], true);
    assert_eq!(unsaid(&checked).len(), 1, "{checked}");
    let version = order::laboratory();
    let root = version.path();
    order::vary(root, silent);
    write_files(root, &checked["files"]);
    let report = run(root, "check", &[], true);
    let found = report["diagnostics"].as_array().unwrap();
    let found = found.iter().filter(|finding| finding["code"] == NOT_SAID);
    let found = found.collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "{report}");
    assert_eq!(found[0]["path"], "/authoring/placements/work-1");
    run(root, "check", &["--deny-warnings"], false);
    run(root, "test", &[], true);

    // The version stays, and the project accepts the warning for this step.
    let accepted = json!({
        "apiVersion":"id.registrystack.org/formats/platform/check-acceptances/v1alpha1",
        "kind":"PlatformCheckAcceptances",
        "acceptances":[{"code":NOT_SAID,
            "scope":{"file":"workflow.yaml","path":"/authoring/placements/work-1"},
            "reason":"The laboratory takes samples before anybody decides."}]});
    let acceptances = root.join("check-acceptances.yaml");
    fs::write(&acceptances, accepted.to_string()).unwrap();
    run(root, "check", &["--deny-warnings"], true);

    // The word of IT changes the service. The version names the earlier one,
    // so every check refuses it until the owner saves the next version.
    order::vary(root, |service| {
        service["offers"]["order"]["function"]["approval"] = json!("not-required");
    });
    run(root, "check", &[], false);
    run(root, "test", &[], false);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(unsaid(&opened), [""; 0]);
    save(root, &opened);
    let next = run(root, "author", &["--promote"], true);
    let renewed = order::laboratory();
    let root = renewed.path();
    order::vary(root, |_| {});
    write_files(root, &next["files"]);
    run(root, "check", &["--deny-warnings"], true);
}

/// The permit is issued, and then issued once more.
pub(super) fn ordered_twice() -> Value {
    let mut choices = issued();
    let mut second = choices["placements"][1].clone();
    second["id"] = json!("work-3");
    second["from"] = json!("work-2");
    second["exit"] = json!("next");
    choices["placements"].as_array_mut().unwrap().push(second);
    choices["endings"][0]["from"] = json!("work-3");
    choices["joins"] = json!([{"from":"work-3","exit":"refused","to":"end-2"}]);
    choices
}

#[test]
fn an_order_that_runs_twice_after_one_approval_is_pointed_out() {
    let again = |report: &Value| {
        let all = report["diagnostics"].as_array().unwrap().iter();
        all.filter(|finding| finding["code"] == "procedure.order.approval-used-again")
            .map(words)
            .collect::<Vec<_>>()
    };
    let temp = permits(Some(needed()));
    let root = temp.path();
    let report = plan(root, &ordered_twice(), true);
    assert_eq!(report["problems"], json!([]), "a warning only: {report}");
    let said = again(&report);
    assert_eq!(said.len(), 1, "{report}");
    for part in ["work-3", "work-2", "work-1", "twice"] {
        assert!(said[0].contains(part), "{part}: {}", said[0]);
    }
    // After a refusal the order did not run.
    let mut repeated = ordered_twice();
    repeated["placements"][2]["exit"] = json!("refused");
    repeated["endings"][1]["exit"] = json!("next");
    assert_eq!(again(&plan(root, &repeated, true)), [""; 0]);
    assert_eq!(again(&plan(root, &issued(), true)), [""; 0]);

    // One that needs no approval uses none.
    let free = permits(Some(json!("not-required")));
    let report = plan(free.path(), &ordered_twice(), true);
    assert_eq!(again(&report), [""; 0]);
}

#[test]
fn an_approval_names_a_decision_about_an_input_of_the_order() {
    let member = |member: &str, value: &str| {
        let mut approval = needed();
        approval[member] = json!(value);
        approval
    };
    let base = "/offers/issue/function/approval";
    for (approval, path) in [
        (member("decision", "unknown"), "/decision"),
        (member("decision", "fee"), "/decision"),
        (member("onDecision", "granted"), "/onDecision"),
        (member("onDecision", "cancelled"), "/onDecision"),
        (member("reason", "none"), "/reason"),
        (json!("none"), ""),
    ] {
        let temp = permits(Some(approval));
        let report = run(temp.path(), "author", &[], false);
        let found = &report["diagnostics"][0]["path"];
        assert_eq!(*found, format!("{base}{path}"), "{report}");
    }
    // A decision about something else approves nothing for this order.
    let temp = permits(Some(needed()));
    vary(temp.path(), |service| {
        let role = service["types"]["submitted-application"].clone();
        service["types"]["other-application"] = role;
        service["offers"]["issue"]["inputs"]["application"] = json!("other-application");
    });
    let report = run(temp.path(), "author", &[], false);
    let found = &report["diagnostics"][0]["path"];
    assert_eq!(*found, format!("{base}/decision"), "{report}");
}

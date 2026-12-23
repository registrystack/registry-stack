// SPDX-License-Identifier: Apache-2.0
//! Routes that are allowed but easy to choose by mistake. The author reads a
//! warning with the activities by name and keeps the choice.
use super::*;

const SHARED: &str = "procedure.no-answer.shared-ending";
const NO_OFFICE: &str = "procedure.no-answer.no-office";

pub(super) const CLOSES_CASE: &str = "procedure.late.closes-case";

/// Every warning except the one that each request to an office brings as soon
/// as its limit closes the case. `late` returns that one.
pub(super) fn cautions(report: &Value) -> Vec<&Value> {
    let found = report["diagnostics"].as_array().unwrap();
    assert!(
        found.iter().all(|d| d["severity"] == "warning"),
        "{found:?}"
    );
    found.iter().filter(|d| d["code"] != CLOSES_CASE).collect()
}

pub(super) fn late(report: &Value) -> Vec<&Value> {
    let found = report["diagnostics"].as_array().unwrap();
    found.iter().filter(|d| d["code"] == CLOSES_CASE).collect()
}

fn caution(warning: &Value, code: &str, path: &str, parts: &[&str]) {
    assert_eq!(warning["code"], code, "{warning}");
    assert_eq!(warning["path"], path, "{warning}");
    assert_eq!(warning["source"]["file"], "choices.json", "{warning}");
    let text = words(warning);
    for part in parts {
        assert!(text.contains(part), "{part}: {warning}");
    }
}

// The provider stays silent and the procedure ends as if it had answered.
fn silence_joined() -> Value {
    let mut edit = assigned();
    edit["endings"].as_array_mut().unwrap().pop();
    edit["joins"] = json!([{"from":"work-2","exit":"pending-at-limit","to":"end-4"}]);
    edit
}

#[test]
fn silence_that_ends_like_an_answer_is_pointed_out() {
    let temp = installation();
    let root = temp.path();
    assert!(cautions(&plan(root, &assigned(), true)).is_empty());

    let edit = silence_joined();
    let report = plan(root, &edit, true);
    let [warning] = cautions(&report)[..] else {
        panic!("{}", report["diagnostics"])
    };
    caution(
        warning,
        SHARED,
        "/joins/0",
        &[
            "work-2",
            "Check whether the stop is served",
            "unserved",
            "end-4",
        ],
    );
    // The same holds when the answer joins the ending chosen for silence,
    // also when it comes from another activity.
    let mut edit = assigned();
    edit["endings"].as_array_mut().unwrap().remove(0);
    edit["joins"] = json!([{"from":"work-1","exit":"incomplete","to":"end-6"}]);
    let report = plan(root, &edit, true);
    let [warning] = cautions(&report)[..] else {
        panic!("{}", report["diagnostics"])
    };
    caution(warning, SHARED, "/endings/4", &["work-1", "incomplete"]);
}

#[test]
fn a_warning_about_silence_never_stops_the_author() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &silence_joined(), true);
    save(root, &report);
    assert_eq!(cautions(&run(root, "author", &["--draft"], true)).len(), 1);
    // Someone who asks for a clean result gets the same finding as a refusal.
    let refused = run(root, "author", &["--draft", "--deny-warnings"], false);
    assert_eq!(refused["diagnostics"][0]["code"], SHARED, "{refused}");
}

#[test]
fn silence_needs_an_office_that_looks_into_it() {
    let temp = installation();
    let mut edit = assigned();
    edit["endings"][5]
        .as_object_mut()
        .unwrap()
        .remove("followUp");
    let report = plan(temp.path(), &edit, true);
    let [warning] = cautions(&report)[..] else {
        panic!("{}", report["diagnostics"])
    };
    caution(warning, NO_OFFICE, "/endings/5", &["work-2", "followUp"]);
}

#[test]
fn requests_that_nobody_answered_may_share_an_ending() {
    let temp = officer_decision::installation();
    let mut edit = officer_decision::journey();
    // Cancelled, superseded and undecided all leave the request unanswered.
    edit["endings"].as_array_mut().unwrap().drain(4..6);
    edit["joins"] = json!([
        {"from":"work-1","exit":"cancelled","to":"end-7"},
        {"from":"work-1","exit":"superseded","to":"end-7"}]);
    assert!(cautions(&plan(temp.path(), &edit, true)).is_empty());
    edit["endings"].as_array_mut().unwrap().remove(2);
    edit["joins"]
        .as_array_mut()
        .unwrap()
        .push(json!({"from":"work-1","exit":"rejected","to":"end-7"}));
    let report = plan(temp.path(), &edit, true);
    assert_eq!(cautions(&report)[0]["code"], SHARED, "{report}");
}

// The applicant sent nothing. That is no more an answer than a silent office.
#[test]
fn an_overdue_correction_that_ends_like_a_refusal_is_pointed_out() {
    let temp = correction::installation();
    let root = temp.path();
    let mut edit = correction::journey(7, "intake");
    assert!(cautions(&plan(root, &edit, true)).is_empty());
    edit["endings"].as_array_mut().unwrap().remove(2);
    edit["joins"] = json!([{"from":"work-2","exit":"correction-overdue","to":"end-2"}]);
    let report = plan(root, &edit, true);
    let [warning] = cautions(&report)[..] else {
        panic!("{}", report["diagnostics"])
    };
    caution(
        warning,
        SHARED,
        "/joins/0",
        &["correction", "work-2", "rejected", "end-2"],
    );
}

/// Read, check that reading, read again and decide on `decided`.
fn read_twice(decided: &str) -> Value {
    let end = |id: &str, from: &str, exit: &str| {
        json!({"id":id,"from":from,"exit":exit,"label":format!("Closed {id}"),
            "followUp":{"office":"intake","work":"Look into this result."}})
    };
    json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {"office":"intake","work":"Review the unfinished copy request."},
        "placements": [
            {"id":"work-1","offer":"copies.read-request","from":"start","exit":"next"},
            {"id":"work-2","offer":"copies.route-check","from":"work-1","exit":"next"},
            {"id":"work-3","offer":"copies.read-request","from":"work-2","exit":"direct"},
            {"id":"work-4","offer":"copies.decision","from":"work-3","exit":"next",
                "office":"central","waitSeconds":604_800,
                "sources":[{"role":"copy-request","from":decided}]}
        ],
        // Both results of the check lead on, so neither is certain afterwards.
        "joins": [{"from":"work-2","exit":"reread","to":"work-3"}],
        "endings": [
            end("end-1","work-4","approved"),
            end("end-2","work-4","rejected"),
            end("end-3","work-4","changes-requested"),
            end("end-4","work-4","cancelled"),
            end("end-5","work-4","superseded"),
            end("end-6","work-4","pending-at-limit")
        ]
    })
}

const EARLIER: &str = "procedure.decision.earlier-reading";
const OTHER_READING: &str = "procedure.decision.check-of-other-reading";

fn decisions(root: &Path, edit: &Value) -> Vec<Value> {
    let report = plan(root, edit, true);
    cautions(&report).into_iter().cloned().collect()
}

fn two_readings() -> tempfile::TempDir {
    disposition::install_service(
        &service_function::aliased_grant_service(),
        &disposition::action_contract(),
    )
}

// The record may have changed between the two readings. Deciding on the first
// can be right, so the author only hears about it.
#[test]
fn a_decision_on_an_earlier_reading_is_pointed_out() {
    let temp = two_readings();
    let found = decisions(temp.path(), &read_twice("work-1"));
    let [warning] = &found[..] else {
        panic!("{found:?}")
    };
    caution(
        warning,
        EARLIER,
        "/placements/3/sources/0/from",
        &["work-4", "work-1", "work-3"],
    );
}

#[test]
fn a_decision_after_a_check_of_another_reading_is_pointed_out() {
    let temp = two_readings();
    let root = temp.path();
    let found = decisions(root, &read_twice("work-3"));
    let [warning] = &found[..] else {
        panic!("{found:?}")
    };
    caution(
        warning,
        OTHER_READING,
        "/placements/3",
        &["work-4", "work-2", "work-1", "work-3"],
    );

    // Repeating the check on the reading that is decided settles it.
    let mut edit = read_twice("work-3");
    let placements = edit["placements"].as_array_mut().unwrap();
    placements[3]["from"] = json!("work-5");
    placements[3]["exit"] = json!("direct");
    placements.insert(
        3,
        json!({"id":"work-5","offer":"copies.route-check","from":"work-3","exit":"next",
            "sources":[{"role":"copy-request","from":"work-3"}]}),
    );
    edit["joins"]
        .as_array_mut()
        .unwrap()
        .push(json!({"from":"work-5","exit":"reread","to":"work-4"}));
    assert_eq!(decisions(root, &edit), Vec::<Value>::new());
}

#[test]
fn readings_of_different_records_are_not_compared() {
    let temp = disposition::install_service(
        &disposition::service_with_second_subject_and_decision(),
        &disposition::action_contract(),
    );
    let mut edit = read_twice("work-1");
    let placements = edit["placements"].as_array_mut().unwrap();
    placements.remove(1);
    placements[1]["from"] = json!("work-1");
    placements[1]["exit"] = json!("next");
    edit["joins"] = json!([]);
    // The same journey warns as soon as both read one record.
    assert_eq!(decisions(temp.path(), &edit).len(), 1);
    edit["placements"][1]["offer"] = json!("copies.read-other-request");
    edit["placements"][1]["sources"] = json!([{"role":"copy-request-reference","from":"start"}]);
    assert_eq!(decisions(temp.path(), &edit), Vec::<Value>::new());
}

// SPDX-License-Identifier: Apache-2.0
//! A conditional reminder belongs to the selected office and the original wait.
use super::{
    officer_decision::{examples, install, installation, journey, promote, read_yaml, try_example},
    plan, refuse_unverified_installation, run, save, workflow_file,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const DAY: u32 = 86_400;

fn prepare(root: &Path, recipient: &str) {
    let path = root.join("dependencies.yaml");
    let mut source = read_yaml(&path);
    source["workLists"]["central"]["reminder"] = json!({
        "connection":"notices","senderProfile":"transactional",
        "to":{"email":recipient},"locale":"en",
        "template":{"id":"check-current-reviews","version":"1"}
    });
    fs::write(path, source.to_string()).unwrap();
}

fn remind(days: u32) -> Value {
    let mut choices = journey();
    choices["placements"][0]["reminderAfterSeconds"] = json!(days * DAY);
    choices
}

#[test]
fn include_the_pending_read_before_promising_a_timeout_handover() {
    let dir = installation();
    let root = dir.path();
    prepare(root, "central@example.invalid");
    let mut choices = journey();
    choices["placements"][0]["waitSeconds"] = json!(610);
    choices["placements"][0]["reminderAfterSeconds"] = json!(600);
    for limit in [620, 630] {
        choices["limitSeconds"] = json!(limit);
        let preview = plan(root, &choices, true);
        assert_eq!(preview["deadlineConflict"], "work-1");
        assert_eq!(preview["rehearsalBlocker"], "deadline-conflict");
    }
    choices["limitSeconds"] = json!(631);
    let ready = plan(root, &choices, true);
    assert!(ready.get("rehearsalBlocker").is_none());
    save(root, &ready);
    let mut pending = examples().pop().unwrap();
    pending["reads"][0]["reminder"] = json!("accepted");
    assert_eq!(
        try_example(root, &pending, true)["case"]["followUp"],
        "coastal"
    );
    let mut decided = examples().remove(0);
    decided["reads"][0]["reminder"] = json!("accepted");
    decided["reads"][0]["response"] = json!({"status":"approved","afterSeconds":610});
    assert_eq!(
        try_example(root, &decided, true)["case"]["outcome"],
        "end-1"
    );
    decided["reads"][0]["response"]["afterSeconds"] = json!(611);
    try_example(root, &decided, false);
}

#[test]
fn an_opening_read_can_delay_or_suppress_a_short_reminder() {
    let dir = installation();
    let root = dir.path();
    prepare(root, "central@example.invalid");
    let mut choices = journey();
    choices["placements"][0]["waitSeconds"] = json!(40);
    choices["placements"][0]["reminderAfterSeconds"] = json!(10);
    choices["limitSeconds"] = json!(50);
    assert_eq!(plan(root, &choices, true)["deadlineConflict"], "work-1");

    choices["limitSeconds"] = json!(61);
    save(root, &plan(root, &choices, true));
    let mut pending = examples().pop().unwrap();
    pending["reads"][0]["reminder"] = json!("accepted");
    let report = try_example(root, &pending, true);
    assert_eq!(report["case"]["followUp"], "coastal");

    // There is no second pending observation before the shorter cutoff.
    choices["placements"][0]["waitSeconds"] = json!(20);
    choices["limitSeconds"] = json!(50);
    save(root, &plan(root, &choices, true));
    try_example(root, &pending, false);
    try_example(root, &examples().pop().unwrap(), true);
}

#[test]
fn a_reminder_requires_the_deciding_office_and_time_before_the_stop() {
    let dir = installation();
    let root = dir.path();
    let mut choices = remind(7);
    let unprepared = plan(root, &choices, false);
    assert!(unprepared["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("office"));
    prepare(root, "central@example.invalid");
    let ready = plan(root, &choices, true);
    assert!(!ready.to_string().contains("central@example.invalid"));
    save(root, &ready);
    let previous = fs::read(root.join("draft/procedure.bpmn")).unwrap();
    for days in [7, 6] {
        choices["placements"][0]["waitSeconds"] = json!(days * DAY);
        let error = plan(root, &choices, false);
        assert!(error["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("before"));
        assert_eq!(
            fs::read(root.join("draft/procedure.bpmn")).unwrap(),
            previous
        );
    }
    choices["placements"][0]["reminderAfterSeconds"] = json!(5 * DAY);
    plan(root, &choices, true);
    choices["placements"][0]["office"] = json!("coastal");
    plan(root, &choices, false);
    choices["placements"][0]
        .as_object_mut()
        .unwrap()
        .remove("reminderAfterSeconds");
    plan(root, &choices, true);
    choices["placements"][1]["reminderAfterSeconds"] = json!(DAY);
    plan(root, &choices, false);
    prepare(root, "invalid");
    let error = run(root, "author", &["--draft"], false);
    assert_eq!(
        error["diagnostics"][0]["path"],
        "/workLists/central/reminder"
    );
}

#[test]
fn reminders_do_not_replace_decisions_move_the_deadline_or_disclose_the_application() {
    let dir = installation();
    let root = dir.path();
    prepare(root, "central@example.invalid");
    let choices = remind(7);
    let draft = plan(root, &choices, true);
    save(root, &draft);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], choices);
    let mut cases = examples();
    let mut later = cases[0].clone();
    later["id"] = json!("day-ten");
    later["reads"][0]["response"] = json!({"status":"approved","afterSeconds":10*DAY});
    try_example(root, &later, false);
    later["reads"][0]["reminder"] = json!("accepted");
    let tried = try_example(root, &later, true);
    assert_eq!(tried["case"]["outcome"], "end-1");
    let mut at_limit = later.clone();
    at_limit["reads"][0]["response"]["afterSeconds"] = json!(7 * DAY);
    try_example(root, &at_limit, false);
    at_limit["reads"][0]
        .as_object_mut()
        .unwrap()
        .remove("reminder");
    try_example(root, &at_limit, true);
    for status in ["refused", "retryable", "uncertain"] {
        let mut declined = later.clone();
        declined["reads"][0]["reminder"] = json!(status);
        assert_eq!(
            try_example(root, &declined, true)["case"]["outcome"],
            "end-1"
        );
    }
    cases.last_mut().unwrap()["reads"][0]["reminder"] = json!("uncertain");
    cases.push(later);
    let result = promote(root, &cases, true);
    let model = workflow_file(&result);
    let notice = &model["workflow"]["bindings"]["notify-work-1"];
    assert_eq!(
        model["operations"]["notify-work-1"]["uses"],
        "messaging.submit-message/v1"
    );
    assert_eq!(
        notice["input"],
        json!({"type":"literal","value":{
            "senderProfile":"transactional","to":{"email":"central@example.invalid"},
            "template":{"id":"check-current-reviews","version":"1"},"locale":"en","data":{}
        }})
    );
    assert_eq!(
        model["workflow"]["workLists"]["central"],
        json!({"label":"Central permits"})
    );
    let project = install(&result["files"]);
    let checked = project.path();
    prepare(checked, "central@example.invalid");
    let report = run(checked, "check", &["--explain", "--deny-warnings"], true);
    assert!(!report.to_string().contains("central@example.invalid"));
    let tests = run(checked, "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().unwrap().len(), 8);
    let actual = read_yaml(&checked.join("fixtures/day-ten.yaml"));
    assert_eq!(
        actual["expect"]["reminders"],
        json!([{
            "step":"wait-work-1","visit":1,"elapsedSeconds":7*DAY,"status":"accepted"
        }])
    );
    assert_eq!(actual["expect"]["workflowElapsedSeconds"], 10 * DAY);
    let expired = read_yaml(&checked.join("fixtures/undecided.yaml"));
    assert_eq!(expired["expect"]["workflowElapsedSeconds"], 14 * DAY);
    assert_eq!(expired["expect"]["followUp"], "coastal");
    let reopened = run(checked, "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["placements"], choices["placements"]);
    assert_eq!(reopened["choices"]["examples"], json!(cases));
    prepare(checked, "replacement@example.invalid");
    refuse_unverified_installation(checked);
}

#[test]
fn a_reminder_template_id_is_checked_where_it_is_written() {
    let temp = installation();
    let root = temp.path();
    prepare(root, "central@example.invalid");
    let path = root.join("dependencies.yaml");
    let mut dependencies = read_yaml(&path);
    dependencies["workLists"]["central"]["reminder"]["template"]["id"] = json!("Check Reviews");
    fs::write(&path, serde_json::to_string(&dependencies).unwrap()).unwrap();
    let report = run(root, "author", &[], false);
    assert_eq!(
        report["diagnostics"][0]["path"], "/workLists/central/reminder/template/id",
        "{report}"
    );
}

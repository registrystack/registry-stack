// SPDX-License-Identifier: Apache-2.0
//! Exercise the checked timer, observation evidence and original run limit.
use registry_coordinator::{definition::Definition, scenarios};
use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Command};

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/revise-application")
}

#[test]
fn the_checked_correction_has_its_own_timer_and_handover() {
    let result = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check", "--explain", "--deny-warnings"])
        .arg(project())
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(result.status.success(), "{report}");
    let wait = &report["correctionWindows"]["read-application"];
    assert_eq!(wait["timeoutSeconds"], 14 * 86400);
    assert_eq!(wait["step"], "await-revision");
    assert_eq!(wait["request"], "request-review");
    assert_eq!(wait["statusField"], "status");
    assert_eq!(wait["submittedAtField"], "submittedAt");
    assert_eq!(
        wait["statuses"],
        json!({"submitted":"submitted","draft":"draft","withdrawn":"withdrawn"})
    );
    assert_eq!(wait["expired"], "correction-overdue");
    assert_eq!(
        report["followUp"]["correction-overdue"]["office"],
        "permits"
    );
    assert_eq!(report["completionCutoffs"], json!(["await-review"]));
}

fn load(xml: &str, yaml: &str) -> registry_coordinator::Result<Definition> {
    let copy = tempfile::tempdir().unwrap();
    fs::copy(
        project().join("functions.rhai"),
        copy.path().join("functions.rhai"),
    )
    .unwrap();
    fs::write(copy.path().join("procedure.bpmn"), xml).unwrap();
    fs::write(copy.path().join("workflow.yaml"), yaml).unwrap();
    Definition::load(copy.path())
}

#[test]
fn correction_expiry_requires_a_request_for_changes_but_no_approval() {
    let xml = fs::read_to_string(project().join("procedure.bpmn")).unwrap();
    let yaml = fs::read_to_string(project().join("workflow.yaml")).unwrap();
    let changed = yaml
        .replace(
            "approval: {onExit: approved}",
            "approval: {onExit: approved}\n        correction: {onExit: changes-requested}",
        )
        .replace(
            "elements: [correction-overdue]",
            "elements: [correction-overdue]\n      requires: [{activity: permit-review, output: correction}]",
        );
    load(&xml, &changed).unwrap();

    let invalid = changed.replace("output: correction", "output: approval");
    let error = load(&xml, &invalid)
        .err()
        .expect("the correction timer can expire without approval");
    assert!(error.code.ends_with("procedure.activity"), "{error}");
    assert_eq!(
        error.field.as_deref(),
        Some("/workflow/activities/missing-correction")
    );
}

#[test]
fn one_output_can_belong_to_several_results() {
    let xml = fs::read_to_string(project().join("procedure.bpmn")).unwrap();
    let yaml = fs::read_to_string(project().join("workflow.yaml")).unwrap();
    let with = |exits: &str| {
        yaml.replace(
            "approval: {onExit: approved}",
            &format!("approval: {{onExit: approved}}\n        reply: {{onExit: {exits}}}"),
        )
        .replace(
            "elements: [correction-overdue]",
            "elements: [correction-overdue]\n      requires: [{activity: permit-review, output: reply}]",
        )
    };
    load(&xml, &with("[approved, changes-requested]")).unwrap();
    // The missing correction comes after neither of the first two, and an
    // output without a result or with an unknown one is a mistake.
    for (exits, activity) in [
        ("[approved, rejected]", "missing-correction"),
        ("[]", "permit-review"),
        ("[changes-requested, unknown]", "permit-review"),
    ] {
        let error = load(&xml, &with(exits)).err().expect(exits);
        assert!(error.code.ends_with("procedure.activity"), "{error}");
        assert_eq!(
            error.field.as_deref(),
            Some(format!("/workflow/activities/{activity}").as_str())
        );
    }
}

#[test]
fn the_expiry_and_reentry_must_match_the_checked_review() {
    let xml = fs::read_to_string(project().join("procedure.bpmn")).unwrap();
    let yaml = fs::read_to_string(project().join("workflow.yaml")).unwrap();
    let source = load(&xml, &yaml).unwrap();
    // Change only the resubmission period, leaving the decision timer intact.
    let (start, timer) = xml.split_once("id=\"CorrectionLimit\"").unwrap();
    let short = load(
        &format!(
            r#"{start}id="CorrectionLimit"{}"#,
            timer.replacen("P14D", "P8D", 1)
        ),
        &yaml,
    )
    .unwrap();
    assert_ne!(source.digest, short.digest);
    assert_eq!(
        short.explain().unwrap()["correctionWindows"]["read-application"]["timeoutSeconds"],
        8 * 86400
    );
    let mut delayed = fixture("correction-run-limit");
    delayed["expect"] = fixture("correction-overdue")["expect"].clone();
    delayed["expect"]["workflowElapsedSeconds"] = json!(12 * 86400);
    let cases = scenarios::decode(&delayed.to_string(), "fixture.yaml").unwrap();
    let report = scenarios::run(&short, &cases.cases[0]).unwrap();
    assert_eq!(report.call_attempts["request-review"], 1);
    let captioned = xml.replace(" name=\"Corrected application\"", "").replace(
        "Review result for this revision",
        "read-application.revision",
    );
    assert_eq!(load(&captioned, &yaml).unwrap().digest, source.digest);
    let crossed = xml
        .replace("messageRef=\"request-review.result\"", "messageRef=\"@\"")
        .replace(
            "messageRef=\"read-application.revision\"",
            "messageRef=\"request-review.result\"",
        )
        .replace(
            "messageRef=\"@\"",
            "messageRef=\"read-application.revision\"",
        );
    for changed in [
        xml.replace("P14D", "P0D"),
        xml.replace("rs:correction=\"true\"", ""),
        xml.replace(
            "attachedToRef=\"await-revision\"",
            "attachedToRef=\"await-review\"",
        ),
        xml.replace("read-application.revision", "notify.revision"),
        crossed.clone(),
        crossed
            .replace("Review result for this revision", "@")
            .replace("Corrected application", "Review result for this revision")
            .replace('@', "Corrected application"),
    ] {
        assert_ne!(changed, xml);
        assert!(load(&changed, &yaml).is_err());
    }
    let statuses = |codes: &str| {
        yaml.replace(
            "submittedAtField: submittedAt",
            &format!("submittedAtField: submittedAt\n      statuses: {codes}"),
        )
    };
    load(&xml, &statuses("{submitted: \"2\"}")).unwrap();
    for changed in [
        yaml.replace("request: request-review", "request: notify"),
        yaml.replace("office: permits", "office: unknown"),
        yaml.replace("statusField: status", ""),
        yaml.replace("submittedAtField: submittedAt", ""),
        yaml.replace("submittedAtField: submittedAt", "submittedAtField: status"),
        yaml.replace("statusField: status", "statusField: /data/domainData/state"),
        yaml.replace("cutoff: completedAt", ""),
        statuses("{submitted: LODGED, draft: LODGED}"),
        statuses("{submitted: LODGED, withdrawn: LODGED}"),
        statuses("{submitted: LODGED, draft: OPEN, withdrawn: OPEN}"),
        statuses("{draft: OPEN}"),
        statuses("{submitted: 2}"),
        statuses("{submitted: LODGED, approved: DONE}"),
    ] {
        assert_ne!(changed, yaml);
        assert!(load(&xml, &changed).is_err());
    }
}

fn fixture(name: &str) -> Value {
    Reader::new("fixture.yaml")
        .scan(&fs::read(project().join(format!("fixtures/{name}.yaml"))).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

/// Drop the review of revision 2, so the second read must not open one.
fn pass_over_the_second_read(case: &mut Value) {
    for pointer in ["/replies/request-review", "/waits/await-review/values"] {
        let list = case.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
        assert_eq!(list.len(), 3);
        list.remove(1);
    }
    let path = case["expect"]["path"].as_array_mut().unwrap();
    path.drain(4..8);
    case["replies"]["read-application"][2]["at"] = json!("2026-12-03T09:00:00Z");
}

/// Newer revisions that prove no submission made after `requested`.
fn unproven(record: &Value, requested: &str) -> Vec<Value> {
    [
        ("submittedAt", json!(requested)),
        ("submittedAt", json!("last Tuesday")),
        ("submittedAt", Value::Null),
        ("status", json!("ARCHIVED")),
        ("status", Value::Null),
    ]
    .map(|(field, value)| {
        let mut changed = record.clone();
        changed["data"]["domainData"][field] = value;
        changed
    })
    .into()
}

#[test]
fn an_unproven_revision_waits_for_a_newer_submission() {
    let mut doc = fixture("correct-twice");
    pass_over_the_second_read(&mut doc);
    let read = doc["replies"]["read-application"][1]["value"].clone();
    for revision in unproven(&read, "2026-12-02T08:59:59Z") {
        doc["replies"]["read-application"][1]["value"] = revision;
        let report = run(&doc).unwrap();
        assert_eq!(report["outcome"], "approved");
        assert_eq!(report["callAttempts"]["request-review"], 2);
        assert_eq!(report["callAttempts"]["read-application"], 3);
    }
}

#[test]
fn a_correction_without_a_later_read_names_what_answers_it() {
    let mut doc = fixture("correction-overdue");
    let read = fixture("correct-twice")["replies"]["read-application"][1]["value"].clone();
    let reads = doc["replies"]["read-application"].as_array_mut().unwrap();
    reads.truncate(2);
    reads[1]["value"] = unproven(&read, "2026-12-04T08:59:59Z").remove(0);
    let error = run(&doc).unwrap_err();
    assert_eq!(error.code, "scenario.reply");
    assert_eq!(error.field.as_deref(), Some("/replies/read-application"));
    let action = error.suggested_action.unwrap();
    assert!(action.contains("submittedAt between the changes request"));
}

#[test]
fn an_unproven_revision_reaches_the_office_when_the_correction_period_ends() {
    let read = fixture("correct-twice")["replies"]["read-application"][1]["value"].clone();
    for revision in unproven(&read, "2026-12-04T08:59:59Z") {
        let mut doc = fixture("correction-overdue");
        for index in [1, 2] {
            doc["replies"]["read-application"][index]["value"] = revision.clone();
        }
        let report = run(&doc).unwrap();
        assert_eq!(report["outcome"], "correction-overdue");
        assert_eq!(report["followUp"], "permits");
        assert_eq!(report["elapsedSeconds"], 17 * 86400);
        assert_eq!(report["callAttempts"]["request-review"], 1);
    }
}

#[test]
fn an_unproven_revision_leaves_only_the_whole_run_duty_at_a_shared_deadline() {
    let read = fixture("correct-twice")["replies"]["read-application"][2]["value"].clone();
    for revision in unproven(&read, "2026-12-17T08:59:59Z") {
        // Changes requested on day 16 leave 14 days, up to the run's day 30.
        let mut doc = fixture("correction-run-limit");
        let reads = doc["replies"]["read-application"].as_array_mut().unwrap();
        assert_eq!(reads[2]["at"], "2026-12-31T09:00:00Z");
        reads[2]["value"] = revision.clone();
        reads.insert(2, json!({"type":"success","value":revision}));
        let report = run(&doc).unwrap();
        assert_eq!(report["state"], "deadline-exceeded");
        assert_eq!(report["followUp"], "permits");
        assert_eq!(report["elapsedSeconds"], 30 * 86400);
        assert_eq!(report["callAttempts"]["request-review"], 2);
    }
}

fn run(doc: &Value) -> registry_coordinator::Result<Value> {
    let definition = Definition::load(&project())?;
    let cases = scenarios::decode(&doc.to_string(), "fixture.yaml")?;
    Ok(json!(scenarios::run(&definition, &cases.cases[0])?))
}

#[test]
fn the_selected_register_fields_govern_both_the_correction_and_the_next_decision() {
    let copy = tempfile::tempdir().unwrap();
    let root = copy.path();
    let original = |file: &str| fs::read_to_string(project().join(file)).unwrap();
    let yaml = original("workflow.yaml")
        .replace("statusField: status", "statusField: lifecycle")
        .replace(
            "submittedAtField: submittedAt",
            "submittedAtField: lodgedOn\n      statuses: {submitted: LODGED, draft: IN_PREP, withdrawn: PULLED}",
        );
    fs::write(root.join("workflow.yaml"), yaml).unwrap();
    fs::write(root.join("procedure.bpmn"), original("procedure.bpmn")).unwrap();
    fs::write(
        root.join("functions.rhai"),
        original("functions.rhai").replace(
            "domainData.status != \"submitted\"",
            "domainData.lifecycle != \"LODGED\"",
        ),
    )
    .unwrap();
    let source = Definition::load(root).unwrap();
    let snapshot = source.snapshot().unwrap();
    let definition = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(source.digest, definition.digest);
    for invalid in ["lifecycle", "/lodgedOn", ""] {
        let mut altered: Value = serde_json::from_str(&snapshot).unwrap();
        altered["workflow"]["correctionWindows"]["read-application"]["submittedAtField"] =
            json!(invalid);
        assert!(Definition::from_snapshot(&altered.to_string()).is_err());
    }
    for invalid in [
        json!({"submitted":"LODGED","draft":"LODGED"}),
        json!({"submitted":""}),
        json!({"draft":"IN_PREP"}),
        json!(null),
    ] {
        let mut altered: Value = serde_json::from_str(&snapshot).unwrap();
        altered["workflow"]["correctionWindows"]["read-application"]["statuses"] = invalid;
        assert!(Definition::from_snapshot(&altered.to_string()).is_err());
    }
    let explained = definition.explain().unwrap();
    let window = &explained["correctionWindows"]["read-application"];
    assert_eq!(window["statusField"], "lifecycle");
    assert_eq!(window["submittedAtField"], "lodgedOn");
    assert_eq!(
        window["statuses"],
        json!({"submitted":"LODGED","draft":"IN_PREP","withdrawn":"PULLED"})
    );

    let mut case = fixture("correct-twice");
    for read in case["replies"]["read-application"].as_array_mut().unwrap() {
        let fields = &mut read["value"]["data"]["domainData"];
        assert_eq!(fields["status"], "submitted");
        fields["lifecycle"] = json!("LODGED");
        fields["status"] = json!("withdrawn");
        if let Some(at) = fields.get_mut("submittedAt") {
            let value = at.take();
            fields["lodgedOn"] = value;
            fields["submittedAt"] = json!("2027-01-01T00:00:00Z");
        }
    }
    let rehearse = |doc: &Value| {
        let cases = scenarios::decode(&doc.to_string(), "fixture.yaml").unwrap();
        scenarios::run(&definition, &cases.cases[0]).map(|report| json!(report))
    };
    let report = rehearse(&case).unwrap();
    assert_eq!(report["outcome"], "approved");
    assert_eq!(report["callAttempts"]["request-review"], 3);
    assert_eq!(report["callAttempts"]["notify"], 1);
    // An earlier decision still fails against the selected register timestamp.
    let mut stale = case.clone();
    stale["waits"]["await-review"]["values"][1]["completedAt"] = json!("2026-12-02T08:59:59Z");
    assert_eq!(
        rehearse(&stale).unwrap_err().field.as_deref(),
        Some("/waits/await-review/values/1/completedAt")
    );
    // The conventional code, an unlisted code and a withheld status stay
    // unproven, as does a time under the example's name. The case passes over
    // each of them and reviews revision 3.
    pass_over_the_second_read(&mut case);
    let revision = &mut case["replies"]["read-application"][1]["value"]["data"]["domainData"];
    let lodged = revision["lodgedOn"].take();
    revision["submittedAt"] = lodged.clone();
    assert_eq!(
        rehearse(&case).unwrap()["callAttempts"]["request-review"],
        2
    );
    for unproven in [json!("submitted"), json!("ARCHIVED"), Value::Null] {
        let revision = &mut case["replies"]["read-application"][1]["value"]["data"]["domainData"];
        revision["lodgedOn"] = lodged.clone();
        revision["lifecycle"] = unproven;
        assert_eq!(
            rehearse(&case).unwrap()["callAttempts"]["request-review"],
            2
        );
    }
}

#[test]
fn the_last_read_must_establish_whether_a_timely_submission_exists() {
    let mut doc = fixture("correction-overdue");
    let report = run(&doc).unwrap();
    assert_eq!(report["callAttempts"]["request-review"], 1);
    assert_eq!(report["elapsedSeconds"], 17 * 86400);
    let last = &mut doc["replies"]["read-application"][2];
    last["value"] = fixture("correct-twice")["replies"]["read-application"][1]["value"].clone();
    last["at"] = json!("2026-12-19T09:00:00Z");
    last["value"]["data"]["domainData"]["submittedAt"] = json!("2026-12-18T09:00:01Z");
    doc["expect"]["workflowElapsedSeconds"] = json!(18 * 86400);
    assert_eq!(run(&doc).unwrap()["outcome"], "correction-overdue");
    doc["replies"]["read-application"][2]["value"]["data"]["domainData"]["submittedAt"] =
        json!("invalid");
    assert_eq!(run(&doc).unwrap()["outcome"], "correction-overdue");
}

#[test]
fn a_failed_read_is_not_proof_of_non_submission() {
    let mut doc = fixture("correction-overdue");
    doc["replies"]["read-application"][2] =
        json!({"type":"retryable","code":"credential-unavailable"});
    doc["expect"] = json!({"state":"retryable","outcome":{"type":"none"},"path":["read-application","request-review","await-review","decide","read-application"]});
    let report = run(&doc).unwrap();
    // The run is held, not overdue: the run limit's office owns it and no
    // outcome is recorded.
    assert_eq!(report["followUp"], "permits");
    assert!(report["outcome"].is_null());
    assert_eq!(report["callAttempts"]["request-review"], 1);
}

#[test]
fn each_review_must_follow_submission_of_its_own_revision() {
    let mut doc = fixture("correct-twice");
    doc["waits"]["await-review"]["values"][2]["completedAt"] = json!("2026-12-02T09:00:00Z");
    let error = run(&doc).unwrap_err();
    assert_eq!(error.code, "scenario.wait-event");
    assert_eq!(
        error.field.as_deref(),
        Some("/waits/await-review/values/2/completedAt")
    );

    // Equal instants are possible when the register reports whole seconds.
    doc["waits"]["await-review"]["values"][2]["completedAt"] = json!("2026-12-03T09:00:00Z");
    assert_eq!(run(&doc).unwrap()["outcome"], "approved");
    doc["waits"]["await-review"]["values"][1]["completedAt"] = json!("2026-12-02T08:59:59Z");
    let error = run(&doc).unwrap_err();
    assert_eq!(
        error.field.as_deref(),
        Some("/waits/await-review/values/1/completedAt")
    );
}

#[test]
fn the_submission_instant_is_inclusive_even_if_the_observation_is_delayed() {
    let mut doc = fixture("correct-twice");
    let second = &mut doc["replies"]["read-application"][1];
    second["at"] = json!("2026-12-19T09:00:00Z");
    second["value"]["data"]["domainData"]["submittedAt"] = json!("2026-12-18T09:00:00Z");
    doc["replies"]["read-application"][2]["value"]["data"]["domainData"]["submittedAt"] =
        json!("2026-12-20T09:00:00Z");
    for (index, day) in [4, 20, 21].into_iter().enumerate() {
        doc["waits"]["await-review"]["values"][index]["completedAt"] =
            json!(format!("2026-12-{day:02}T09:00:00Z"));
    }
    assert_eq!(run(&doc).unwrap()["callAttempts"]["request-review"], 3);
    doc["replies"]["read-application"][1]["value"]["data"]["domainData"]["submittedAt"] =
        json!("2026-12-18T09:00:01Z");
    doc["expect"] = fixture("correction-overdue")["expect"].clone();
    doc["expect"]["workflowElapsedSeconds"] = json!(18 * 86400);
    assert_eq!(run(&doc).unwrap()["callAttempts"]["request-review"], 1);
}

#[test]
fn draft_and_withdrawal_do_not_create_a_new_review() {
    for status in ["draft", "withdrawn"] {
        let mut doc = fixture("correction-overdue");
        let last = &mut doc["replies"]["read-application"][2];
        last["value"]["data"]["revisionId"] = json!("2");
        last["value"]["data"]["domainData"]["status"] = json!(status);
        assert_eq!(run(&doc).unwrap()["callAttempts"]["request-review"], 1);
    }
}

/// The same rule in a rehearsal, for a retained definition without a
/// correction window. A read there takes no time, so the year passes in the
/// first decision, and the correction opens and is answered after it.
#[test]
fn a_correction_without_a_window_goes_on_after_a_year() {
    let source = Definition::load(&project()).unwrap();
    let mut snapshot: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
    let workflow = snapshot["workflow"].as_object_mut().unwrap();
    workflow.remove("correctionWindows");
    workflow.remove("deadline");
    for field in ["outcomes", "steps", "followUp"] {
        workflow[field]
            .as_object_mut()
            .unwrap()
            .remove("correction-overdue");
    }
    workflow.insert("timezone".into(), json!("Africa/Dakar"));
    workflow.insert(
        "limit".into(),
        json!({"after":{"years":2},"anchor":{"type":"case-started"}}),
    );
    let wait = workflow["steps"]["await-review"].as_object_mut().unwrap();
    wait.remove("timeoutSeconds");
    wait.insert(
        "limit".into(),
        json!({"after":{"months":14},"anchor":{"type":"wait-opened"}}),
    );
    let definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();

    // Admitted on 1 December 2026. Changes are requested after 400 days and
    // the corrected application is approved a month later.
    let mut case = fixture("correct-twice");
    pass_over_the_second_read(&mut case);
    let reads = case["replies"]["read-application"].as_array_mut().unwrap();
    reads.remove(1);
    for read in reads {
        read.as_object_mut().unwrap().remove("at");
    }
    let results = &mut case["waits"]["await-review"]["values"];
    for (index, decided) in ["2028-01-05T09:00:00Z", "2028-02-05T09:00:00Z"]
        .into_iter()
        .enumerate()
    {
        results[index]["completedAt"] = json!(decided);
        results[index]["availableUntil"] = json!("2028-12-31T09:00:00Z");
    }
    case["expect"]
        .as_object_mut()
        .unwrap()
        .remove("workflowElapsedSeconds");
    let cases = scenarios::decode(&case.to_string(), "fixture.yaml").unwrap();
    let report = scenarios::run(&definition, &cases.cases[0]).unwrap();
    assert_eq!(report.state, "completed");
    assert_eq!(report.elapsed_seconds, 431 * 86_400);
}

#[test]
fn day_twelve_restarts_review_but_does_not_restart_the_run() {
    let doc = fixture("correction-run-limit");
    let report = run(&doc).unwrap();
    assert_eq!(report["callAttempts"]["request-review"], 2);
    assert_eq!(report["callAttempts"]["read-application"], 2);
    assert_eq!(report["elapsedSeconds"], 30 * 86400);
    assert_eq!(report["state"], "deadline-exceeded");
    assert_eq!(report["followUp"], "permits");
}

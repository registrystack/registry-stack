// SPDX-License-Identifier: Apache-2.0
#[path = "support/projects.rs"]
mod projects;
#[path = "support/replies.rs"]
mod replies;
#[path = "support/serial.rs"]
mod serial;
use registry_flow_core::{load, verify};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn starter(name: &str) -> PathBuf {
    projects::path(name)
}

fn copy(name: &str) -> tempfile::TempDir {
    let dst = tempfile::tempdir().unwrap();
    load(starter(name))
        .unwrap()
        .save_sources(dst.path())
        .unwrap();
    dst
}

fn edit(file: &Path, before: &str, after: &str) {
    let text = std::fs::read_to_string(file).unwrap();
    assert!(text.contains(before), "{before}");
    std::fs::write(file, text.replacen(before, after, 1)).unwrap();
}

#[test]
fn project_map_keys_are_closed_but_invalid_values_remain_value_errors() {
    for (before, after, code, path) in [
        (
            "  permit_issue:",
            "  extraProcess:",
            "config.unknown-key",
            "/processes/extraProcess",
        ),
        (
            "  register:",
            "  extraAlias:",
            "config.unknown-key",
            "/connections/extraAlias",
        ),
        (
            "role: permit-worker",
            "role: BadRole",
            "config.invalid-value",
            "/processes/permit_issue/asService/role",
        ),
    ] {
        let project = copy("permit");
        edit(&project.path().join("flow.yaml"), before, after);
        let errors = load(project.path()).unwrap_err();
        assert_eq!(
            (errors[0].code.as_str(), errors[0].path.as_str()),
            (code, path)
        );
    }
}

#[test]
fn unresolved_package_path_reports_the_io_kind_without_the_destination() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("private-destination");
    std::fs::write(&parent, b"existing").unwrap();
    let output = parent.join("package");
    let kind = output.canonicalize().unwrap_err().kind();
    let errors = load(starter("quote")).unwrap().build(&output).unwrap_err();
    assert_eq!(errors[0].code, "flow.package.output");
    assert!(errors[0].message.contains(&kind.to_string()));
    assert!(!errors[0].message.contains("private-destination"));
}

#[test]
fn project_file_errors_point_to_the_reference() {
    let check = |root: &Path| {
        let errors = load(root).unwrap_err();
        assert_eq!(errors[0].path, "/processes/quote/file");
        let source = errors[0].source.as_ref().unwrap();
        assert_eq!(source.file, root.join("flow.yaml").to_string_lossy());
        assert_eq!((source.line, source.column), (Some(7), Some(11)));
    };
    let project = copy("quote");
    edit(
        &project.path().join("flow.yaml"),
        "processes/quote.bpmn",
        "../quote.bpmn",
    );
    check(project.path());
    #[cfg(unix)]
    {
        let project = copy("quote");
        let file = project.path().join("processes/quote.bpmn");
        let outside = tempfile::tempdir().unwrap();
        let moved = outside.path().join("quote.bpmn");
        std::fs::rename(&file, &moved).unwrap();
        std::os::unix::fs::symlink(moved, file).unwrap();
        check(project.path());
    }
}

#[test]
fn oversized_document_keeps_its_project_path() {
    let project = copy("quote");
    let manifest = project.path().join("flow.yaml");
    std::fs::write(
        &manifest,
        vec![b' '; registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES + 1],
    )
    .unwrap();
    let errors = load(project.path()).unwrap_err();
    assert_eq!(errors[0].code, "yaml.too-large");
    assert_eq!(
        errors[0].source.as_ref().unwrap().file,
        manifest.to_string_lossy()
    );
}

#[test]
fn replay_the_native_refusal_and_stop_for_real_observations() {
    let project = load(starter("permit")).unwrap();
    let example = &project.examples["examples/refused.json"];
    let mut replies = std::collections::BTreeMap::new();
    let replay = |r: &std::collections::BTreeMap<String, Value>| {
        serial::run(&project.plan, "permit_issue", &example.input, r).unwrap()
    };
    assert_eq!(replay(&replies).next.unwrap().step, "read");
    replies.insert(
        "read".to_owned(),
        replies::replies(&project, "refused")["read"].clone(),
    );
    let p = replay(&replies);
    let next = p.next.unwrap();
    assert_eq!(p.rule["fee"], "standard");
    assert_eq!(next.initiator.as_deref(), Some("fixture:clerk-8"));
    assert_eq!(
        next.values,
        json!({"subject":"fixture:application-17-v2","venue":"East Hall","day":"2027-05-04","band":"higher"})
    );
    let p = replay(&replies::replies(&project, "refused"));
    assert_eq!(p.end.as_deref(), Some("refused"));
    assert_eq!(p.output, json!({"reason":"Venue unavailable"}));
    assert!(project.test().diagnostics.is_empty());
}

#[test]
fn exact_outputs_and_disclosures_are_independent_assertions() {
    let dir = copy("permit");
    edit(
        &dir.path().join("decisions/fee_band.dmn"),
        "<outputEntry><text>\"higher\"",
        "<outputEntry><text>\"lower\"",
    );
    let result = load(dir.path()).unwrap().test();
    for field in ["fee.band", "review.band"] {
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.field == field && d.message.contains("differs from the expectation")),
            "{field}"
        );
    }
    // The ordered comparison stops at the first differing call.
    let mut project = load(dir.path()).unwrap();
    project
        .examples
        .get_mut("examples/approved.json")
        .unwrap()
        .expect
        .calls[1]
        .values["band"] = json!("lower");
    assert!(project
        .test()
        .diagnostics
        .iter()
        .any(|d| d.field == "issue.band"));
}

#[test]
fn standalone_quote_distinguishes_absence_and_wire_errors() {
    let p = load(starter("quote")).unwrap();
    let quote = |input: Value| serial::run(&p.plan, "quote", &input, &Default::default());
    for (input, band) in [
        (json!({}), "missing"),
        (json!({"level":0}), "unlisted"),
        (json!({"level":2}), "lower"),
        (json!({"level":3}), "higher"),
        (json!({"level":5}), "higher"),
        (json!({"level":6}), "unlisted"),
    ] {
        assert_eq!(quote(input).unwrap().output, json!({"band":band}));
    }
    for input in [
        json!({"level":null}),
        json!({"level":"3"}),
        json!({"level":true}),
        json!({"level":3.0}),
        json!({"level":100}),
        json!({"level":2,"foo":1}),
    ] {
        assert!(quote(input).is_err());
    }
}

#[test]
fn reject_ambiguous_decisions_unsafe_sources_and_extensions() {
    for (file, before, after, expected) in [
        (
            "decisions/fee_band.dmn",
            "[3..5]",
            "[2..5]",
            "flow.decision.overlap",
        ),
        (
            "decisions/fee_band.dmn",
            "[3..5]",
            "[4..5]",
            "flow.decision.gap",
        ),
        (
            "processes/issue.bpmn",
            "from=\"fee.band\"",
            "value=\"higher\"",
            "review.band",
        ),
        (
            "processes/issue.bpmn",
            "from=\"read.socialLevel\"",
            "from=\"start.revision\"",
            "fee.level",
        ),
        (
            "processes/issue.bpmn",
            "from=\"review.receipt\"",
            "from=\"read.application\"",
            "issue.approval",
        ),
        (
            "processes/issue.bpmn",
            "from=\"review.publicReason\"",
            "from=\"review.receipt\"",
            "refused.reason",
        ),
        (
            "processes/issue.bpmn",
            "<flow:event",
            "<flow:secret/><flow:event",
            "flow.xml.unsupported",
        ),
        (
            "processes/issue.bpmn",
            "expressionLanguage=\"urn:registry:flow:condition:1\"",
            "",
            "flow.route.language",
        ),
        (
            "processes/issue.bpmn",
            "<definitions",
            "<!DOCTYPE definitions><definitions",
            "flow.xml.invalid",
        ),
        (
            "processes/issue.bpmn",
            "<flow:input name=\"day\" from=\"read.day\"/>",
            "",
            "review.day",
        ),
    ] {
        let d = copy("permit");
        edit(&d.path().join(file), before, after);
        let errors = load(d.path()).expect_err(expected);
        assert!(
            errors
                .iter()
                .any(|d| d.code == expected || d.field == expected),
            "{expected}: {errors:?}"
        );
    }
    let timed = copy("permit");
    std::fs::copy(
        starter("permit-timed").join("processes/issue.bpmn"),
        timed.path().join("processes/issue.bpmn"),
    )
    .unwrap();
    assert!(load(timed.path())
        .err()
        .unwrap()
        .iter()
        .any(|d| d.code == "flow.timer.capability"));
}

#[test]
fn timed_permit_needs_its_own_export_and_waits_for_terminal_expiry() {
    let timed = load(starter("permit-timed")).unwrap();
    let ordinary = load(starter("permit")).unwrap();
    assert_ne!(
        timed.plan.provider_digests["offices"],
        ordinary.plan.provider_digests["offices"]
    );
    assert_eq!(
        timed.plan.provider_digests["register"],
        ordinary.plan.provider_digests["register"]
    );
    let result = timed.test();
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    assert_eq!(result.examples.len(), 6);
    let e = &timed.examples["examples/expired.json"];
    let mut replies = replies::replies(&timed, "expired");
    replies.remove("review");
    let waiting = serial::run(&timed.plan, &e.process, &e.input, &replies).unwrap();
    assert!(waiting.end.is_none());
    assert_eq!(waiting.next.unwrap().deadline_seconds, Some(2_592_000));
    let expired = &result.examples["examples/expired.json"];
    assert_eq!(expired.end.as_deref(), Some("timed_out"));
    assert!(expired
        .calls
        .iter()
        .all(|call| call.operation != "register.action"));
    assert_eq!(expired.output, json!({}));
}

#[test]
fn verify_approved_bytes_and_exact_file_inventory() {
    let project = load(starter("permit")).unwrap();
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("built");
    let digest = project.build(&out).unwrap();
    assert_eq!(verify(&out, &digest).unwrap().digest().unwrap(), digest);
    assert!(verify(&out, &format!("sha256:{}", "0".repeat(64))).is_err());
    std::fs::write(out.join("extra"), b"extra").unwrap();
    assert!(verify(&out, &digest).is_err());
    let clean = d.path().join("other");
    assert_eq!(project.build(&clean).unwrap(), digest);
    edit(
        &clean.join("processes/issue.bpmn"),
        "Read submitted",
        "Read the submitted",
    );
    assert!(verify(&clean, &digest).is_err());
}

#[test]
fn shared_change_reaches_both_consumers_but_never_the_independent_copy() {
    let dir = copy("shared");
    let baseline = load(dir.path()).unwrap();
    let before = baseline.digest().unwrap();
    let path = dir.path().join("decisions/fee_band.dmn");
    edit(&path, "[3..5]", "[4..5]");
    edit(&path, "<text>2</text>", "<text>[2..3]</text>");
    let after = load(dir.path()).unwrap();
    let review = after.review(&baseline);
    assert_eq!(
        review.processes.keys().cloned().collect::<Vec<_>>(),
        ["amendment", "issuance"]
    );
    assert_eq!(review.examples.len(), 2);
    assert_eq!(review.copies["frozen_fee"]["source"], "fee_band");
    assert_ne!(before, after.digest().unwrap());
    for name in ["amendment", "issuance", "exception"] {
        let project = |p: &registry_flow_core::Project| {
            serial::run(&p.plan, name, &json!({"level":3}), &Default::default())
                .unwrap()
                .output
        };
        assert_eq!(project(&baseline)["band"], "higher");
        assert_eq!(
            project(&after)["band"],
            if name == "exception" {
                "higher"
            } else {
                "lower"
            }
        );
    }
    assert!(after.build(dir.path().join("unapproved")).is_err());
}

#[test]
fn applicant_data_does_not_widen_a_notification_and_acknowledgement_is_bound() {
    let p = load(starter("notify")).unwrap();
    let input = json!({"eventId":"fixture:move-1","recordRef":"fixture:resident-8"});
    let run = |r| serial::run(&p.plan, "notify", &input, &r);
    let next = run(Default::default()).unwrap().next.unwrap();
    assert_eq!(
        next.values,
        json!({"eventRef":"fixture:move-1","record":"fixture:resident-8"})
    );
    assert!(run([(
        next.step.clone(),
        json!({"status":"acknowledged","ack":"fixture:other"})
    )]
    .into())
    .is_err());
    assert!(run([(
        next.step,
        json!({"status":"acknowledged","ack":"fixture:move-1","street":"secret"})
    )]
    .into())
    .is_err());
    assert!(p.test().diagnostics.is_empty());
}

#[test]
fn documents_need_confirmed_grant_and_delivery_while_refusal_sends_only_the_reason() {
    let p = load(starter("documents")).unwrap();
    let report = p.test();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    assert_eq!(report.examples["examples/refused.json"].calls.len(), 2);
    assert_eq!(
        report.examples["examples/refused.json"].calls[1].values,
        json!({"to":"+12025550132","reason":"Name mismatch"})
    );
    assert_eq!(report.examples["examples/rejected.json"].calls.len(), 3);
    let approved = &p.examples["examples/approved.json"];
    let mut replies = replies::replies(&p, "approved");
    replies.remove("notice");
    let waiting = serial::run(&p.plan, "approve_document", &approved.input, &replies).unwrap();
    assert_eq!(waiting.next.unwrap().step, "notice");
    assert!(waiting.end.is_none());
    replies.insert(
        "notice".into(),
        json!({"status":"queued","message":"fixture:sms-1"}),
    );
    assert!(serial::run(&p.plan, "approve_document", &approved.input, &replies).is_err());
    let dir = copy("documents");
    let file = dir.path().join("processes/approve_document.bpmn");
    edit(
        &file,
        "name=\"version\" from=\"store.version\"",
        "name=\"version\" from=\"store.document\"",
    );
    assert!(load(dir.path())
        .unwrap_err()
        .iter()
        .any(|d| d.field == "grant.version"));
}

#[test]
fn office_answers_are_typed_and_can_never_provide_approval() {
    let p = load(starter("office")).unwrap();
    let r = p.test();
    assert!(r.diagnostics.is_empty(), "{:?}", r.diagnostics);
    let example = &p.examples["examples/answered.json"];
    assert_eq!(
        r.examples["examples/answered.json"].end.as_deref(),
        Some("clear")
    );
    for field in ["capacity", "conditions", "access"] {
        let mut replies = replies::replies(&p, "answered");
        replies
            .get_mut("fire")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(serial::run(&p.plan, "inspection", &example.input, &replies).is_err());
    }
    let mut replies = replies::replies(&p, "answered");
    replies.get_mut("fire").unwrap()["receipt"] = json!("fixture:approval");
    assert!(serial::run(&p.plan, "inspection", &example.input, &replies).is_err());
}

#[test]
fn catalogue_extension_requires_no_interpreter_change() {
    let dir = copy("notify");
    let file = dir
        .path()
        .join("contracts/providers/partner.local_office.json");
    let mut provider: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    provider["operations"]["notify_secondary"] = provider["operations"]["notify"].clone();
    provider["operations"]["notify_secondary"][0]["recipient"] = json!("secondary");
    std::fs::write(&file, serde_json::to_vec(&provider).unwrap()).unwrap();
    edit(
        &dir.path().join("processes/notify.bpmn"),
        "receiver.notify",
        "receiver.notify_secondary",
    );
    for e in ["acknowledged", "rejected"] {
        edit(
            &dir.path().join(format!("examples/{e}.json")),
            "receiver.notify",
            "receiver.notify_secondary",
        );
    }
    let updated = load(dir.path()).unwrap();
    assert!(updated.test().diagnostics.is_empty());
    assert_eq!(
        updated
            .plan
            .operation(&updated.plan.processes["notify"].steps["send"])
            .unwrap()
            .recipient
            .as_str(),
        "secondary"
    );
    provider["operations"]
        .as_object_mut()
        .unwrap()
        .remove("notify_secondary");
    std::fs::write(&file, serde_json::to_vec(&provider).unwrap()).unwrap();
    let errors = load(dir.path()).unwrap_err();
    assert!(errors
        .iter()
        .any(|d| d.field == "send" && d.code == "flow.operation.unavailable"));
}

#[test]
fn native_gate_refuses_unknown_keys_substitution_control_flow_and_unsafe_retries() {
    for (file, before, after) in [
        (
            "flow.yaml",
            "role: permit-worker",
            "role: permit-worker, asCaller: true",
        ),
        (
            "flow.yaml",
            "id: event_permits",
            "id: event_permits, id: another",
        ),
        ("flow.yaml", "permit-worker", "${FLOW_SECRET}"),
        (
            "flow.yaml",
            "processes/issue.bpmn",
            "../sibling/process.bpmn",
        ),
        (
            "processes/issue.bpmn",
            "xsi:type=",
            "language=\"other\" xsi:type=",
        ),
        (
            "processes/issue.bpmn",
            "fee.band = \"higher\"",
            "fee.band = \"lower\"",
        ),
        (
            "processes/issue.bpmn",
            "targetRef=\"issued\"",
            "targetRef=\"read\"",
        ),
        (
            "processes/issue.bpmn",
            "<flow:event",
            "<wrong:event xmlns:wrong=\"urn:different\"",
        ),
        (
            "processes/issue.bpmn",
            "<flow:event",
            "<flow:event endpoint=\"https://example.test\"",
        ),
        (
            "contracts/providers/casework.municipal.json",
            "\"activity\": \"request-decision\"",
            r#""activity": "request-decision", "recovery":{"method":"lookup","settlement":"by-key","reconciliationIntervalSeconds":30,"protection":"none","maximumAttempts":2,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400}"#,
        ),
        (
            "contracts/providers/breg.events.json",
            "\"activity\": \"run-registry-action\"",
            r#""activity": "run-registry-action", "recovery":{"method":"lookup","settlement":"by-key","protection":"none","maximumAttempts":3,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400}"#,
        ),
        (
            "contracts/providers/breg.events.json",
            "\"exclusiveKey\": \"application\"",
            "\"exclusiveKey\": \"unknown\"",
        ),
        (
            "examples/refused.json",
            "\"revision\": 2",
            "\"revision\": 2, \"revision\": 1",
        ),
        (
            "examples/refused.json",
            "\"revision\": 2",
            "\"revision\": 9007199254740993",
        ),
    ] {
        let d = copy("permit");
        edit(&d.path().join(file), before, after);
        assert!(load(d.path()).is_err(), "{file} {before}");
    }
}

#[test]
fn the_catalogue_and_target_offer_only_supported_handlers() {
    use registry_flow_core::{target::Handler, Activity};
    assert!(serde_json::from_value::<Activity>(json!("notify-a-system")).is_err());
    for name in ["reviewed", "notification"] {
        assert!(serde_json::from_value::<Handler>(json!(name)).is_err());
    }
    assert!(serde_json::from_value::<Activity>(json!("http-request")).is_ok());
}

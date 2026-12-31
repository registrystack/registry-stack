// SPDX-License-Identifier: Apache-2.0
#[path = "support/projects.rs"]
mod projects;
use registry_flow_core::{
    authoring::analyze_sources,
    load, load_sources,
    scaffold::{draft, Draft, Variant},
    Index, Project,
};

fn example(name: &str) -> Project {
    load(projects::path(name)).unwrap()
}

fn fragments(d: &Draft) -> String {
    d.fragments
        .iter()
        .map(|f| f.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn checked_inputs(p: &Project, at: &str) -> Index<Vec<String>> {
    serde_json::from_value(p.objects()[at]["eligibleInputs"].clone()).unwrap()
}

#[test]
fn replacement_rechecks_compatible_fields_without_reusing_private_evidence() {
    let files = example("issuance").sources().clone();
    let at = Some(("issuance", "notify"));
    let original = analyze_sources(files.clone(), at, Some("outbox.deliver"));
    let unchanged = &original.authoring.drafts[0];
    assert!(fragments(unchanged).contains(r#"<flow:source role="permission" step="applicant"/>"#));

    let revised = analyze_sources(files, at, Some("custody.release"));
    assert!(revised.project.is_ok() && revised.findings.is_empty());
    let replacement = revised
        .authoring
        .drafts
        .iter()
        .find(|d| d.settings["policy"] == "current_licences")
        .unwrap();
    let xml = fragments(replacement);
    let wiring = revised
        .authoring
        .wiring("custody.release", &replacement.settings)
        .unwrap();
    assert!(wiring.complete && wiring.combined);
    assert!(!xml.contains("<flow:source"));
    assert!(xml.contains(r#"name="application" from="confirmed.mandate""#));
    assert!(xml.contains(r#"name="document" from="licence_copy.document""#));
    assert!(xml.contains(r#"name="version" from="licence_copy.version""#));
    assert!(replacement
        .companion_edits
        .iter()
        .any(|e| e.file == "processes/service.bpmn"
            && e.insertion_point.contains("notify")
            && e.text.contains("permission")
            && e.text.contains("Remove")));
    assert!(
        !replacement.complete && replacement.diff.is_none() && !replacement.questions.is_empty()
    );
}

#[test]
fn a_required_initiator_is_verified_only_with_the_completed_mapping() {
    let permit = example("permit");
    let mut files = example("blank").sources().clone();
    let export = "contracts/providers/casework.municipal.json";
    files.insert(export.into(), permit.sources()[export].clone());
    files
        .get_mut("flow.yaml")
        .unwrap()
        .extend_from_slice(b"\nconnections: {offices: casework.municipal}\n");
    let blank = analyze_sources(files, Some(("request", "finish")), Some("offices.review"));
    assert!(blank.project.is_ok() && blank.findings.is_empty());
    let incomplete = &blank.authoring.drafts[0];
    let impact = serde_json::to_value(incomplete.impact.as_ref().unwrap()).unwrap();
    assert_eq!(impact["verifiedInitiator"], false);
    assert_eq!(impact["requiresInitiator"], true);
    assert!(incomplete.questions.iter().any(|q| q.contains("initiator")));
    assert!(!incomplete.complete && incomplete.diff.is_none());

    let checked = analyze_sources(
        permit.sources().clone(),
        Some(("permit_issue", "review")),
        Some("offices.review"),
    );
    let review = &checked.authoring.drafts[0];
    assert!(review.previous.as_ref().unwrap().verified_initiator);
    assert!(review.impact.as_ref().unwrap().verified_initiator);
    assert!(review.questions.is_empty());
}

#[test]
fn event_replacement_reuses_the_modelers_message_definition_and_outgoing_link() {
    let mut files = example("permit").sources().clone();
    let file = "processes/issue.bpmn";
    edit(
        &mut files,
        file,
        r#"<message id="submission""#,
        r#"<message id="Message_1""#,
    );
    edit(
        &mut files,
        file,
        r#"<messageEventDefinition messageRef="submission"/>"#,
        r#"<outgoing>s0</outgoing><messageEventDefinition id="MessageEventDefinition_1" messageRef="Message_1"/>"#,
    );
    let result = analyze_sources(
        files,
        Some(("permit_issue", "start")),
        Some("register.application_submitted"),
    );
    assert!(result.project.is_ok() && result.findings.is_empty());
    let xml = fragments(&result.authoring.drafts[0]);
    assert!(xml.contains(r#"<message id="Message_1"/>"#));
    assert!(xml.contains(r#"messageRef="Message_1""#));
    assert!(xml.contains(r#"id="MessageEventDefinition_1""#));
    assert!(xml.contains("<outgoing>s0</outgoing>"));
}

#[test]
fn event_ids_that_cannot_be_quoted_safely_stay_on_the_original_node() {
    let mut files = example("permit").sources().clone();
    let file = "processes/issue.bpmn";
    edit(
        &mut files,
        file,
        r#"<messageEventDefinition messageRef="submission"/>"#,
        r#"<messageEventDefinition id="unexpected&quot;PRIVATE_MARKER" messageRef="submission"/>"#,
    );
    let result = analyze_sources(
        files,
        Some(("permit_issue", "start")),
        Some("register.application_submitted"),
    );
    assert!(result.project.is_ok());
    let item = &result.authoring.drafts[0];
    assert!(!serde_json::to_string(item)
        .unwrap()
        .contains("PRIVATE_MARKER"));
    let xml = fragments(item);
    assert!(xml.contains("<flow:event") && !xml.contains("<message"));
    assert!(item
        .companion_edits
        .iter()
        .any(|e| e.text.contains("Keep the existing message")));
    assert!(!item.complete && item.diff.is_none());
}

#[test]
fn event_replaces_only_the_blank_start_and_identifies_other_required_edits() {
    let blank = example("blank");
    let permit = example("permit");
    let original = blank.sources().clone();
    let event = &permit.plan.contracts["register"].events["application_submitted"];
    let d = draft(
        Some(&blank),
        Some(&blank.plan.processes["request"]),
        Some("start"),
        "register.application_submitted",
        Variant::Event(event),
        &Index::new(),
        false,
    );
    let xml = fragments(&d);
    assert!(xml.contains("xmlns:flow=\"urn:registry:flow:1\""));
    assert!(xml.contains("http://www.omg.org/spec/BPMN/20100524/MODEL"));
    assert!(xml.contains("startEvent id=\"start\""));
    assert!(xml.contains("<flow:event ref=\"register.application_submitted\" version=\"1\""));
    let message_id = xml
        .split("message id=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(xml.contains(&format!(
        "messageEventDefinition messageRef=\"{message_id}\""
    )));
    let report = serde_json::to_string(&d).unwrap();
    for item in [
        "flow.yaml",
        "callers",
        "contracts/requests/request.schema.json",
        "binding",
        "examples/",
        "processes/request.bpmn",
        "insertionPoint",
    ] {
        assert!(report.contains(item), "{item}");
    }
    assert!(!d.complete && d.diff.is_none() && !d.questions.is_empty());
    assert_eq!(blank.sources(), &original);
}

#[test]
fn permit_review_reuses_the_actual_four_mappings_gateway_and_all_destinations() {
    let p = example("permit");
    let process = &p.plan.processes["permit_issue"];
    let op = p.plan.operation(&process.steps["review"]).unwrap();
    let d = draft(
        Some(&p),
        Some(process),
        Some("permit_issue.review"),
        "offices.review",
        Variant::Operation(op),
        &checked_inputs(&p, "permit_issue.review"),
        true,
    );
    let xml = fragments(&d);
    for (name, from) in [
        ("subject", "read.application"),
        ("venue", "read.venue"),
        ("day", "read.day"),
        ("band", "fee.band"),
    ] {
        assert!(xml.contains(&format!("name=\"{name}\" from=\"{from}\"")));
    }
    assert_eq!(d.settings["policy"], "street_event");
    assert!(!xml.contains("<exclusiveGateway"));
    for (code, destination) in [
        ("approved", "issue"),
        ("rejected", "refused"),
        ("superseded", "replaced"),
        ("cancelled", "cancelled"),
    ] {
        assert!(d
            .routes
            .iter()
            .any(|r| r.code == code && r.target.as_deref() == Some(destination)));
    }
    assert!(!d.complete && d.diff.is_none());
    let mut files = p.sources().clone();
    files.extend(d.proposed.clone());
    let candidate = load_sources(files).unwrap();
    assert!(candidate.test().diagnostics.is_empty());
    assert_eq!(
        candidate.plan.processes["permit_issue"].routes.len(),
        process.routes.len()
    );
}

// A second, checked selection for the same recipient, purpose and disclosure.
// Use the ordinary reader to check both selections and the actual candidate.
fn versioned_notice() -> Project {
    let mut files = example("notify").sources().clone();
    let provider = files
        .get_mut("contracts/providers/partner.local_office.json")
        .unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(provider).unwrap();
    let ops = json["operations"]["notify"].as_array_mut().unwrap();
    let mut next = ops[0].clone();
    next["settings"] = serde_json::json!({"action":"record_change","version":"2"});
    ops.push(next);
    *provider = serde_json::to_vec(&json).unwrap();
    load_sources(files).unwrap()
}

fn edit(files: &mut Index<Vec<u8>>, file: &str, before: &str, after: &str) {
    let original = std::str::from_utf8(&files[file]).unwrap();
    assert!(original.contains(before));
    files.insert(
        file.into(),
        original.replacen(before, after, 1).into_bytes(),
    );
}

fn check(files: Index<Vec<u8>>) -> bool {
    load_sources(files).is_ok_and(|candidate| candidate.test().diagnostics.is_empty())
}

fn notice_draft(p: &Project) -> Draft {
    let mut files = p.sources().clone();
    edit(
        &mut files,
        "processes/notify.bpmn",
        "ref=\"receiver.notify\"",
        "ref=\"receiver.notify\" version=\"2\"",
    );
    let changed = load_sources(files).unwrap();
    let verified = checked_inputs(&changed, "notify.send");
    let selection = &p.plan.contracts["receiver"].operations["notify"][1];
    draft(
        Some(p),
        Some(&p.plan.processes["notify"]),
        Some("send"),
        "receiver.notify",
        Variant::Operation(selection),
        &verified,
        true,
    )
}

#[test]
fn only_after_real_verification_can_the_patch_be_copied_to_a_fresh_project() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let p = versioned_notice();
    let before = p.sources().clone();
    let mut d = notice_draft(&p);
    assert_eq!(d.proposed.len(), 1);
    assert!(!d.complete && d.diff.is_none());
    assert!(!d.verify_with(&p, |_| false));
    assert!(!d.complete && d.diff.is_none());
    let mut d = notice_draft(&p);
    assert!(d.verify_with(&p, check));
    assert!(d.complete);
    let patch = d.diff.as_deref().unwrap();
    assert!(patch.contains("version=\"2\""));
    assert!(!patch.contains("examples/"));
    assert!(!patch.contains("name=\"Notify the local office\""));
    assert!(!format!("{d:?}").contains("targetNamespace"));
    assert!(!serde_json::to_string(&d).unwrap().contains("proposed"));
    let dir = tempfile::tempdir().unwrap();
    p.save_sources(dir.path()).unwrap();
    for args in [&["apply", "--check", "-"][..], &["apply", "-"][..]] {
        let mut child = Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(patch.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
    let applied = load(dir.path()).unwrap();
    assert!(applied.test().diagnostics.is_empty());
    assert_eq!(
        applied.sources()["processes/notify.bpmn"],
        d.proposed["processes/notify.bpmn"]
    );
    assert_eq!(p.sources(), &before);
}

#[test]
fn a_manual_template_never_selects_an_unchecked_source_role_or_destination() {
    let p = example("permit");
    let step = &p.plan.processes["permit_issue"].steps["review"];
    let op = p.plan.operation(step).unwrap();
    let d = draft(
        None,
        None,
        None,
        "offices.review",
        Variant::Operation(op),
        &Index::new(),
        false,
    );
    let xml = fragments(&d);
    let report = serde_json::to_string(&d).unwrap();
    assert!(xml.contains("userTask") && xml.contains("policy=\"street_event\""));
    assert!(!xml.contains(" from=") && !xml.contains("targetRef=\"\""));
    for key in [
        "receipt",
        "publicReason",
        "approved",
        "rejected",
        "asService",
        "revision",
        "permits-office",
        "street-event",
    ] {
        assert!(report.contains(key), "{key}");
    }
    assert!(!d.questions.is_empty() && !d.complete && d.proposed.is_empty() && d.diff.is_none());
    let blank = example("blank");
    let process = &blank.plan.processes["request"];
    let mut read = p.plan.contracts["register"].operations["read"][0].clone();
    read.outputs.get_mut("status").unwrap().codes =
        serde_json::from_value(serde_json::json!(["current", "absent"])).unwrap();
    for (reference, op, element) in [
        ("register.read", &read, "serviceTask"),
        ("offices.review", op, "userTask"),
    ] {
        let draft = draft(
            Some(&blank),
            Some(process),
            Some("finish"),
            reference,
            Variant::Operation(op),
            &Index::new(),
            false,
        );
        let xml = fragments(&draft);
        assert!(xml.contains(element) && xml.contains("exclusiveGateway"));
        assert!(xml.contains("id=\"finish\"") && xml.contains("sourceRef=\"start\""));
        assert!(!xml.contains(" from="));
        assert!(!draft.complete && draft.diff.is_none());
        assert!(draft.routes.iter().all(|r| r.target.is_none()));
        assert!(draft.questions.iter().any(|q| q.contains("targetRef")));
    }
}

#[test]
fn a_default_route_retains_every_checked_code_including_the_business_refusal() {
    let mut files = example("permit").sources().clone();
    let file = "processes/issue.bpmn";
    edit(
        &mut files,
        file,
        "id=\"result\"",
        "id=\"result\" default=\"s11\"",
    );
    edit(&mut files,file,"<conditionExpression xsi:type=\"bpmn:tFormalExpression\">review.status = \"rejected\"</conditionExpression>","");
    let mut contract: serde_json::Value =
        serde_json::from_slice(&files["contracts/providers/casework.municipal.json"]).unwrap();
    let outputs = &mut contract["operations"]["review"][0]["outputs"];
    outputs["status"]["codes"]
        .as_array_mut()
        .unwrap()
        .push("declined".into());
    outputs["publicReason"]["on"]
        .as_array_mut()
        .unwrap()
        .push("declined".into());
    files.insert(
        "contracts/providers/casework.municipal.json".into(),
        serde_json::to_vec(&contract).unwrap(),
    );
    let p = load_sources(files).unwrap();
    let process = &p.plan.processes["permit_issue"];
    let op = p.plan.operation(&process.steps["review"]).unwrap();
    let d = draft(
        Some(&p),
        Some(process),
        Some("review"),
        "offices.review",
        Variant::Operation(op),
        &checked_inputs(&p, "permit_issue.review"),
        true,
    );
    for code in ["rejected", "declined"] {
        assert!(d
            .routes
            .iter()
            .any(|r| r.code == code && r.default && r.target.as_deref() == Some("refused")));
    }
}

#[test]
fn request_start_needs_machine_approval_and_shared_schema_is_still_in_use() {
    let mut files = example("blank").sources().clone();
    let other = std::str::from_utf8(&files["processes/request.bpmn"])
        .unwrap()
        .replace("process id=\"request\"", "process id=\"other\"");
    files.insert("processes/other.bpmn".into(), other.into_bytes());
    files.get_mut("flow.yaml").unwrap().extend_from_slice(
        b"\n  other:\n    file: processes/other.bpmn\n    callers: {machine: {roles: [intake]}}\n",
    );
    let p = load_sources(files).unwrap();
    let office = example("office");
    let request = &office.plan.contracts["intake"].requests["inspection"];
    let d = draft(
        Some(&p),
        Some(&p.plan.processes["request"]),
        Some("start"),
        "intake.inspection",
        Variant::Request(request),
        &Index::new(),
        false,
    );
    let xml = fragments(&d);
    assert!(xml.contains("flow:request ref=\"intake.inspection\""));
    assert!(!xml.contains("version=") && !xml.contains("messageEventDefinition"));
    let report = serde_json::to_string(&d).unwrap();
    assert!(!report.contains("contracts/requests/request.schema.json"));
    assert!(report.contains("machine") && report.contains("intake"));
    let permit = example("permit");
    let d = draft(
        Some(&permit),
        Some(&permit.plan.processes["permit_issue"]),
        Some("start"),
        "intake.inspection",
        Variant::Request(request),
        &Index::new(),
        false,
    );
    assert!(d.questions.iter().any(|q| q.contains("machine")));
    assert!(!d.complete && d.proposed.is_empty());
}

#[test]
fn incompatible_points_and_unverified_data_do_not_become_instructions() {
    let p = example("permit");
    let process = &p.plan.processes["permit_issue"];
    let op = p.plan.operation(&process.steps["read"]).unwrap();
    for at in [
        "start",
        "result",
        "s9",
        "issued",
        "review",
        "other.read",
        "invalid /MARKER",
    ] {
        let d = draft(
            Some(&p),
            Some(process),
            Some(at),
            "register.read",
            Variant::Operation(op),
            &Index::new(),
            false,
        );
        assert!(d.blocker.is_some() && d.diff.is_none() && d.proposed.is_empty());
        let report = serde_json::to_string(&d).unwrap();
        assert!(report.contains("sequenceFlow") && !report.contains("MARKER"));
    }
    let inputs = Index::from([
        ("recordId".into(), vec!["start.recordId".into()]),
        ("revision".into(), vec!["start.revision".into()]),
    ]);
    let d = draft(
        Some(&p),
        Some(process),
        Some("s0"),
        "register.read",
        Variant::Operation(op),
        &inputs,
        false,
    );
    assert!(!fragments(&d).contains(" from="));
    assert!(!d.complete && d.diff.is_none());
    let d = draft(
        None,
        None,
        None,
        "untrusted /\"MARKER",
        Variant::Operation(op),
        &Index::new(),
        true,
    );
    assert!(d.blocker.is_some() && d.fragments.is_empty());
    assert!(!serde_json::to_string(&d).unwrap().contains("MARKER"));
}

#[test]
fn a_required_timer_is_separate_from_the_business_outcomes() {
    let p = example("permit-timed");
    let process = &p.plan.processes["permit_issue"];
    let mut op = p.plan.operation(&process.steps["review"]).unwrap().clone();
    op.deadline_required = true;
    let d = draft(
        None,
        None,
        None,
        "offices.review",
        Variant::Operation(&op),
        &Index::new(),
        false,
    );
    let xml = fragments(&d);
    for item in [
        "boundaryEvent",
        "attachedToRef",
        "timerEventDefinition",
        "timeDuration",
    ] {
        assert!(xml.contains(item));
    }
    assert!(!xml.contains("PT0S") && !d.complete && d.diff.is_none());
    assert!(d.questions.iter().any(|q| q.contains("expiry")));
    let d = draft(
        Some(&p),
        Some(process),
        Some("review"),
        "offices.review",
        Variant::Operation(&op),
        &checked_inputs(&p, "permit_issue.review"),
        true,
    );
    assert!(!fragments(&d).contains("<boundaryEvent"));
    assert!(serde_json::to_string(&d)
        .unwrap()
        .contains("deadlineSeconds"));
}

#[test]
fn one_outcome_insertion_keeps_the_chosen_condition_edge_and_explicit_links() {
    let file = "processes/approve_document.bpmn";
    let mut files = example("documents").sources().clone();
    edit(
        &mut files,
        file,
        "<definitions ",
        "<definitions id=\"render\" ",
    );
    edit(&mut files,file,"<exclusiveGateway id=\"result\" gatewayDirection=\"Diverging\"/>",
        "<exclusiveGateway id=\"result\" gatewayDirection=\"Diverging\"><outgoing>s2</outgoing><outgoing>s3</outgoing></exclusiveGateway>");
    edit(
        &mut files,
        file,
        "</serviceTask>",
        "<incoming>s2</incoming><outgoing>s5</outgoing></serviceTask>",
    );
    let p = load_sources(files).unwrap();
    let process = &p.plan.processes["approve_document"];
    let op = p.plan.operation(&process.steps["make"]).unwrap();
    let verified = checked_inputs(&p, "approve_document.make");
    let render = || {
        draft(
            Some(&p),
            Some(process),
            Some("s2"),
            "renderer.render",
            Variant::Operation(op),
            &verified,
            true,
        )
    };
    let mut d = render();
    assert_eq!(
        serde_json::to_string(&d).unwrap(),
        serde_json::to_string(&render()).unwrap()
    );
    assert!(d
        .routes
        .iter()
        .any(|r| r.code == "rendered" && r.target.as_deref() == Some("make")));
    let mut files = p.sources().clone();
    files.extend(d.proposed.clone());
    let checked = load_sources(files).unwrap();
    let changed = &checked.plan.processes["approve_document"];
    let edge = &changed.routes["s2"];
    assert_eq!(edge.source, "result");
    assert_eq!(edge.condition.as_ref().unwrap().code, "approved");
    assert_ne!(edge.target, "make");
    assert_ne!(edge.target, "render");
    let inserted = &changed.steps[&edge.target];
    assert_eq!(inserted.reference, "renderer.render");
    assert_eq!(changed.routes[&inserted.outgoing[0]].target, "make");
    assert_eq!(changed.steps["make"].incoming, inserted.outgoing);
    assert!(!checked.test().diagnostics.is_empty());
    assert!(!d.verify_with(&p, check));
    assert!(!d.complete && d.diff.is_none());
}

#[test]
fn private_context_and_modified_proposals_are_never_emitted() {
    let mut files = versioned_notice().sources().clone();
    edit(
        &mut files,
        "processes/notify.bpmn",
        "<flow:call ref=",
        "<!-- PRIVATE_MARKER --><flow:call ref=",
    );
    let p = load_sources(files).unwrap();
    let mut d = notice_draft(&p);
    assert!(!d.verify_with(&p, check));
    assert!(d.diff.is_none());
    assert!(!serde_json::to_string(&d)
        .unwrap()
        .contains("PRIVATE_MARKER"));
    assert!(!format!("{d:?}").contains("PRIVATE_MARKER"));
    let p = versioned_notice();
    let mut d = notice_draft(&p);
    d.proposed
        .insert("examples/unsafe.json".into(), b"PRIVATE_MARKER".to_vec());
    assert!(!d.verify_with(&p, |_| panic!("unexpected change reached the verifier")));
    assert!(!d.complete && d.diff.is_none());
    assert!(!serde_json::to_string(&d)
        .unwrap()
        .contains("PRIVATE_MARKER"));
    assert!(!format!("{d:?}").contains("PRIVATE_MARKER"));
}

#[cfg(feature = "schema")]
#[test]
fn omitted_collections_are_optional_in_the_draft_schema() {
    let doc = serde_json::to_value(schemars::schema_for!(Draft)).unwrap();
    for (definition, names) in [
        (
            &doc,
            &["inputs", "outputs", "roles", "machineRoles", "routes"][..],
        ),
        (&doc["$defs"]["Port"], &["on", "choices", "potential"]),
        (&doc["$defs"]["Deadline"], &["permittedDeadlineSeconds"]),
    ] {
        let required = definition["required"].as_array().unwrap();
        for &name in names {
            assert!(definition["properties"][name].is_object());
            assert!(!required.iter().any(|key| key == name), "{name}");
        }
    }
}

#[cfg(feature = "schema")]
#[test]
fn a_draft_blocker_does_not_claim_the_flow_diagnostic_schema_name() {
    let doc = serde_json::to_value(schemars::schema_for!(Draft)).unwrap();
    assert!(doc["properties"]["blocker"]["properties"]["message"].is_object());
    assert!(doc["required"]
        .as_array()
        .unwrap()
        .iter()
        .all(|key| key != "blocker"));
    assert!(doc["$defs"].get("Diagnostic").is_none());
}

#[cfg(feature = "schema")]
#[test]
fn report_schema_is_closed_and_does_not_include_the_file_overlay() {
    let schema = serde_json::to_value(schemars::schema_for!(Draft)).unwrap();
    assert_eq!(schema["additionalProperties"], false);
    let properties = schema["properties"].as_object().unwrap();
    assert!(properties.contains_key("companionEdits"));
    assert!(!properties.contains_key("proposed"));
    assert!(!properties.contains_key("pending"));
}

#[test]
fn changed_disclosures_and_ambiguous_choices_need_a_person() {
    let p = example("permit");
    let process = &p.plan.processes["permit_issue"];
    let mut op = p.plan.operation(&process.steps["review"]).unwrap().clone();
    op.recipient = registry_platform_yaml::LocalId::new("other-office").unwrap();
    op.purpose = registry_platform_yaml::LocalId::new("other-purpose").unwrap();
    let mut field = op.inputs["venue"].clone();
    field.optional = true;
    op.inputs.insert("detail".into(), field);
    let mut verified = checked_inputs(&p, "permit_issue.review");
    verified.insert("detail".into(), vec!["read.venue".into()]);
    verified
        .get_mut("venue")
        .unwrap()
        .push("other.venue".into());
    verified.remove("day");
    let mut d = draft(
        Some(&p),
        Some(process),
        Some("review"),
        "offices.review",
        Variant::Operation(&op),
        &verified,
        false,
    );
    let xml = fragments(&d);
    assert!(xml.contains("name=\"venue\" from=\"read.venue\""));
    assert!(!xml.contains("name=\"detail\" from=") && !xml.contains("name=\"day\" from="));
    let report = serde_json::to_string(&d).unwrap();
    for item in [
        "other-office",
        "permits-office",
        "other-purpose",
        "street-event",
        "detail",
        "optional",
        "day",
    ] {
        assert!(report.contains(item), "{item}");
    }
    assert!(!d.verify_with(&p, |_| panic!("unapproved data transfer")));
    assert!(!d.complete && d.diff.is_none());
}

#[test]
fn changing_one_tuple_leaves_links_comments_and_layout_byte_identical() {
    let mut files = versioned_notice().sources().clone();
    let file = "processes/notify.bpmn";
    edit(
        &mut files,
        file,
        "<definitions ",
        r#"<definitions xmlns:di="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" "#,
    );
    edit(
        &mut files,
        file,
        "</serviceTask>",
        "<incoming>s0</incoming><outgoing>s1</outgoing><!-- PRIVATE_NOTE --></serviceTask>",
    );
    edit(
        &mut files,
        file,
        "</definitions>",
        r#"  <di:BPMNDiagram id="diagram">
    <di:BPMNPlane id="plane" bpmnElement="notify">
      <di:BPMNShape id="box" bpmnElement="send">
        <dc:Bounds x="10" y="20" width="80" height="50"/>
      </di:BPMNShape>
    </di:BPMNPlane>
  </di:BPMNDiagram>
</definitions>"#,
    );
    let p = load_sources(files).unwrap();
    let mut d = notice_draft(&p);
    assert!(d.verify_with(&p, check));
    let expected = std::str::from_utf8(&p.sources()[file]).unwrap().replacen(
        "ref=\"receiver.notify\"",
        "ref=\"receiver.notify\" version=\"2\"",
        1,
    );
    assert_eq!(d.proposed[file], expected.as_bytes());
    let xml = fragments(&d);
    assert!(xml.contains("<incoming>s0</incoming>") && xml.contains("<outgoing>s1</outgoing>"));
    let report = serde_json::to_string(&d).unwrap();
    assert!(!report.contains("PRIVATE_NOTE") && !report.contains("BPMNShape"));
}

#[test]
fn an_invalid_choice_or_setting_is_value_free_and_a_stale_source_is_refused() {
    let p = versioned_notice();
    let mut d = notice_draft(&p);
    let mut files = p.sources().clone();
    files
        .get_mut("flow.yaml")
        .unwrap()
        .extend_from_slice(b"\n# PRIVATE_MARKER\n");
    let stale = load_sources(files).unwrap();
    assert!(!d.verify_with(&stale, |_| panic!("stale project reached the verifier")));
    assert!(d.diff.is_none() && !d.complete);
    let mut operation = p.plan.contracts["receiver"].operations["notify"][1].clone();
    let mut inputs = checked_inputs(&p, "notify.send");
    inputs.insert("eventRef".into(), vec!["PRIVATE_MARKER /bad".into()]);
    for invalid_setting in [false, true] {
        if invalid_setting {
            operation
                .settings
                .insert("version".into(), "PRIVATE_MARKER /\"".into());
            inputs.clear();
        }
        let d = draft(
            Some(&p),
            Some(&p.plan.processes["notify"]),
            Some("send"),
            "receiver.notify",
            Variant::Operation(&operation),
            &inputs,
            true,
        );
        assert!(d.blocker.is_some() && d.diff.is_none() && d.proposed.is_empty());
        assert!(!serde_json::to_string(&d)
            .unwrap()
            .contains("PRIVATE_MARKER"));
    }
}

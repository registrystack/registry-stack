// SPDX-License-Identifier: Apache-2.0
//! Independent home and no office or credentials.
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn report(root: &Path, args: &[&str], exit: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .env("HOME", root)
        .current_dir(root)
        .args(args)
        .args(["--format", "json"])
        .output()
        .unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{args:?} {:?}",
        value["diagnostics"]
    );
    assert_eq!(value["ok"], exit == 0);
    value
}
#[test]
fn explicit_test_without_examples_cannot_succeed() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    report(root, &["init", "desk"], 0);
    let received = root.join("desk/examples/received.json");
    if received.is_file() {
        fs::remove_file(received).unwrap();
    }
    let test = report(root, &["test", "desk"], 1);
    assert_eq!(test["diagnostics"][0]["code"], "flow.test.empty");
    for action in ["check", "inspect"] {
        let r = report(root, &[action, "desk"], 0);
        assert_eq!(r["simulated"], false);
        assert_eq!(r["simulation"]["run"], 0);
        assert_eq!(r["projectStatus"], "valid");
    }
}
#[test]
fn failed_call_returns_the_verified_receipt_substitution() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    report(root, &["init", "desk", "--template", "permit"], 0);
    let path = root.join("desk/processes/issue.bpmn");
    let source = fs::read_to_string(&path)
        .unwrap()
        .replace(r#"from="review.receipt""#, r#"from="read.application""#);
    fs::write(&path, &source).unwrap();
    let r = report(root, &["check", "desk"], 1);
    let d = &r["diagnostics"][0];
    assert_eq!(d["code"], "flow.mapping.origin");
    assert_eq!(d["mapping"]["eligibleInputs"], json!(["review.receipt"]));
    assert_eq!(d["mapping"]["complete"], true);
    assert_eq!(d["mapping"]["process"], "permit_issue");
    assert_eq!(d["mapping"]["input"], "approval");
    let expected = &d["mapping"]["expected"];
    assert_eq!(expected["type"], "reference");
    assert_eq!(expected["origin"]["field"], "receipt");
    assert_eq!(expected["origin"]["settings"]["policy"], "street_event");
    assert_eq!(expected["on"], json!(["approved"]));
    assert_eq!(d["source"]["line"], 45);
    assert_eq!(r["projectStatus"], "invalid");
    assert_eq!(r["simulation"]["run"], 0);
    assert_eq!(r["target"]["status"], "not-checked");
    let invalid = report(root, &["check", "desk", "--target", "absent.json"], 3);
    assert_eq!(invalid["target"]["status"], "unresolved");
    assert!(invalid["diagnostics"].as_array().unwrap().len() > 1);
    let partial = report(
        root,
        &["inspect", "desk", "--at", "permit_issue", "issue"],
        1,
    );
    assert_eq!(partial["authoring"]["partial"], true);
    let at = &partial["authoring"]["at"];
    assert_eq!(at["current"]["approval"], "read.application");
    assert_eq!(
        at["eligibleInputs"]["approval"],
        d["mapping"]["eligibleInputs"]
    );
    assert_eq!(at["complete"], d["mapping"]["complete"]);
    assert!(partial["authoring"]["activities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["reference"] == "offices.review"));
    assert!(partial.get("digest").is_none() && partial.get("plan").is_none());
    assert_eq!(fs::read_to_string(path).unwrap(), source);
}
#[test]
fn inquiry_uses_edge_scope_without_affecting_the_package() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let init = report(root, &["init", "draft", "--template", "permit"], 0);
    let valid = report(
        root,
        &["inspect", "draft", "--at", "permit_issue", "issue"],
        0,
    );
    assert_eq!(valid["digest"], init["digest"]);
    assert_eq!(
        valid["apiVersion"],
        "id.registrystack.org/formats/flow/report/v1alpha2"
    );
    assert_eq!(
        valid["authoring"]["at"]["eligibleInputs"]["approval"],
        json!(["review.receipt"])
    );
    assert!(valid["authoring"]["at"]["references"]["review.publicReason"].is_null());
    assert_eq!(
        valid["authoring"]["at"]["references"]["review.receipt"]["type"],
        "reference"
    );
    for (edge, receipt, reason) in [
        ("s10", true, false),
        ("s11", false, true),
        ("changed_while_waiting", false, false),
        ("withdrawn_while_waiting", false, false),
    ] {
        let view = report(root, &["inspect", "draft", "--at", "permit_issue", edge], 0);
        assert_eq!(view["digest"], init["digest"]);
        let at = &view["authoring"]["at"];
        assert_eq!(at["edge"], true);
        assert_eq!(at["id"], edge);
        for (field, available) in [("review.receipt", receipt), ("review.publicReason", reason)] {
            assert_eq!(
                at["references"].get(field).is_some(),
                available,
                "{edge} {field}"
            );
            assert_eq!(
                at["unavailable"].get(field).is_some(),
                !available,
                "{edge} {field}"
            );
        }
    }
    let review = report(root, &["review", "draft"], 0);
    assert_eq!(review["review"]["digest"], init["digest"]);
    assert!(review["review"].get("summary").is_some());
    report(
        root,
        &["inspect", "draft", "--at", "permit_issue", "absent"],
        1,
    );
    report(root, &["inspect", "draft", "--at", "permit_issue"], 2);
    report(root, &["review", "draft", "--against", "absent"], 3);
}

#[test]
fn text_inspect_explains_the_selected_scope_and_the_owner_contract() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    report(root, &["init", "desk", "--template", "permit"], 0);
    let output = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .env("HOME", root)
        .current_dir(root)
        .args(["inspect", "desk", "--at", "permit_issue", "issue"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for detail in [
        "Current approval ← review.receipt",
        "Eligible for approval · review.receipt",
        "Unavailable here · review.publicReason · only when rejected",
        "permits-office · street-event",
        "Recovery by lookup · up to 1 attempt",
        "maximum 2000 characters",
        "flow inspect . --at permit_issue issue --scaffold register.action",
    ] {
        assert!(text.contains(detail), "missing {detail}");
    }
    assert!(output.stderr.is_empty());
}

#[test]
fn local_decisions_do_not_suggest_a_provider_draft() {
    let output = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .args([
            "inspect",
            "../../products/flow/examples/quote",
            "--at",
            "quote",
            "fee",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("fee_band"));
    assert!(!text.contains("--scaffold fee_band"));
}

#[test]
fn the_blank_project_has_one_synthetic_example_and_an_observed_end() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let init = report(root, &["init", "desk"], 0);
    assert_eq!(init["starter"]["ends"], json!(["received"]));
    for action in ["check", "inspect", "test"] {
        let r = report(root, &[action, "desk"], 0);
        let simulation = &r["simulation"];
        assert_eq!(simulation["mode"], "synthetic");
        assert_eq!(simulation["liveCalls"], 0);
        assert_eq!(simulation["passed"], 1);
        assert_eq!(simulation["run"], 1);
        assert_eq!(simulation["skipped"], 0);
        assert_eq!(simulation["results"][0]["mode"], "synthetic");
        assert_eq!(
            simulation["coverage"]["exercised"],
            json!([
                {"process":"request","node":"received","edge":null,"code":null}
            ])
        );
        assert_eq!(simulation["coverage"]["untested"], json!([]));
    }
    fs::write(root.join("desk/flow.yaml"), "kind: FlowProject\n").unwrap();
    let invalid = report(root, &["test", "desk"], 1);
    assert_eq!(invalid["simulated"], false);
    assert_eq!(invalid["simulation"]["run"], 0);
    for k in ["discovered", "skipped", "coverage"] {
        assert!(invalid["simulation"].get(k).is_some_and(Value::is_null));
    }
    assert!(invalid["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .all(|d| d["code"] != "flow.test.empty"));
}

#[test]
fn the_test_output_does_not_count_an_incorrect_expectation_as_a_pass() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    report(root, &["init", "desk"], 0);
    let path = root.join("desk/examples/received.json");
    let mut example: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    example["expect"]["end"] = json!("wrong");
    example["expect"]["route"] = json!(["start", "wrong"]);
    fs::write(&path, serde_json::to_vec(&example).unwrap()).unwrap();
    let body = report(root, &["test", "desk"], 1);
    let simulation = &body["simulation"];
    assert_eq!(body["projectStatus"], "valid");
    assert_eq!(simulation["run"], 1);
    assert_eq!(simulation["failed"], 1);
    assert_eq!(simulation["passed"], 0);
    assert_eq!(simulation["coverage"]["exercised"], json!([]));
    let entry = &simulation["results"][0];
    assert_eq!(entry["status"], "failed");
    assert_eq!(entry["mode"], "synthetic");
    assert!(entry.get("end").is_none());
    let refs = entry["diagnostics"].as_array().unwrap();
    assert!(refs.len() >= 2);
    for index in refs {
        let diagnostic = &body["diagnostics"][index.as_u64().unwrap() as usize];
        assert_eq!(diagnostic["file"], entry["file"]);
    }
    let raw = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .current_dir(root)
        .args(["test", "desk"])
        .output()
        .unwrap();
    assert_eq!(raw.status.code(), Some(1));
    let output = String::from_utf8(raw.stdout).unwrap();
    assert!(
        output.contains("0 passed") && output.contains("1 failed"),
        "{output}"
    );
    assert!(
        output.contains("examples/received.json (simulation failed)"),
        "{output}"
    );
    assert!(!output.contains("(simulated) → received"), "{output}");
}

#[test]
fn an_empty_project_has_the_same_concrete_example_guidance_in_both_commands() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    report(root, &["init", "desk"], 0);
    fs::remove_file(root.join("desk/examples/received.json")).unwrap();
    let inspect = report(root, &["inspect", "desk"], 0);
    let test = report(root, &["test", "desk"], 1);
    let guide = inspect["simulation"]["guide"].as_str().unwrap();
    assert_eq!(guide, test["diagnostics"][0]["suggestedAction"]);
    for key in [
        "example/v1alpha1",
        "responses",
        "expect.calls",
        "expect.disclosures",
        "initiator",
        "deadlineSeconds",
        "expect.route",
        "expect.end",
        "expect.output",
    ] {
        assert!(guide.contains(key), "{key} missing in {guide}");
    }
}

#[test]
fn the_owner_sees_disclosure_changes_even_if_the_procedure_did_not_change() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    // These are the applicant's promises, independent of the installed export.
    let promises = json!({
        "read":{"operation":"register.read","recipient":"events","purpose":"permit-review",
            "settings":{"projection":"permit_review"},"fields":["recordId","revision"],"verifiedInitiator":false},
        "review":{"operation":"offices.review","recipient":"permits-office","purpose":"street-event",
            "settings":{"policy":"street_event"},"fields":["band","day","subject","venue"],"verifiedInitiator":true},
        "issue":{"operation":"register.action","recipient":"events","purpose":"permit-issuance",
            "settings":{"action":"issue_permit"},"fields":["application","approval","band"],"verifiedInitiator":false}
    });
    for name in ["proposed", "local"] {
        report(home, &["init", name, "--template", "permit"], 0);
        let path = home.join(name).join("examples/approved.json");
        let mut example: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        example["expect"]["disclosures"] = promises.clone();
        fs::write(path, serde_json::to_vec_pretty(&example).unwrap()).unwrap();
    }
    let before = report(home, &["review", "local"], 0);
    let against = ["review", "proposed", "--against", "local"];
    let graph = home.join("proposed/processes/issue.bpmn");
    let original = fs::read_to_string(&graph).unwrap();
    fs::write(
        &graph,
        original.replace("Review application", "Consider application"),
    )
    .unwrap();
    let renamed = report(home, &against, 0);
    fs::write(&graph, original).unwrap();
    let path = home.join("proposed/contracts/providers/casework.municipal.json");
    let original = fs::read_to_string(&path).unwrap();
    for (from, to) in [
        ("permits-office", "neighbour-office"),
        ("street-event", "archive-review"),
    ] {
        fs::write(&path, original.replace(from, to)).unwrap();
        let changed = report(home, &against, 1);
        assert!(changed["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d.to_string().contains("approved.json")));
        let review = &changed["review"];
        assert_ne!(review["digest"], before["review"]["digest"]);
        assert_eq!(review["baselineDigest"], before["review"]["digest"]);
        assert_eq!(
            review["baselineNote"],
            "Local baseline, approval unverified."
        );
        let widened = review["widenings"]
            .as_array()
            .expect("owner disclosure comparison");
        assert!(widened.iter().any(|row| row.to_string().contains(to)));
        let r = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .current_dir(home)
            .args(against)
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(1));
        let out = String::from_utf8(r.stdout).unwrap();
        for marker in [
            from,
            to,
            "venue",
            "approved",
            "rejected",
            "read.application",
            "Local baseline, approval unverified.",
        ] {
            assert!(out.contains(marker), "missing {marker}");
        }
        for raw in [
            "fixture:clerk-8",
            "East Hall",
            "fixture:approval-1",
            "fixture:permit-1",
        ] {
            assert!(!changed.to_string().contains(raw) && !out.contains(raw));
        }
    }
    assert_eq!(renamed["review"]["widenings"], json!([]));
}

#[test]
fn text_inspect_preserves_provenance_groups_private_evidence_and_trigger_identity() {
    for (name, facts) in [
        (
            "permit",
            &[
                "approval ← casework.municipal.review.receipt",
                "policy=street_event",
                "approval.subject ← breg.events.read.application",
                "approval.band ← fee_band.band",
                "approval.band.level ← breg.events.read.socialLevel",
                "same occurrence · revision",
            ][..],
        ),
        (
            "renewal-files",
            &[
                "Private prerequisite ← breg.licensing.read.subject",
                "Initiator ← breg.licensing.read.initiator",
                "start.recordId",
                "breg.licensing.renewal_filed version 1",
                "minimum 1",
            ][..],
        ),
    ] {
        let project = format!("../../products/flow/examples/{name}");
        let result = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .args(["inspect", &project])
            .output()
            .unwrap();
        assert!(result.status.success());
        let shown = String::from_utf8(result.stdout).unwrap();
        for detail in facts {
            assert!(shown.contains(detail), "missing {detail} in {name}");
        }
        assert!(!shown.contains("fixture:"));
    }
}

#[test]
fn an_unreadable_baseline_preserves_the_proposal_findings_and_never_approves_it() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    report(home, &["init", "desk", "--template", "permit"], 0);
    let bpmn = home.join("desk/processes/issue.bpmn");
    let original = fs::read_to_string(&bpmn).unwrap();
    fs::write(
        &bpmn,
        original.replace("review.receipt", "read.application"),
    )
    .unwrap();
    for cmd in ["review", "summary"] {
        let rejected = report(home, &[cmd, "desk", "--against", "unavailable"], 3);
        assert!(rejected.get(cmd).is_none());
        assert_eq!(rejected["projectStatus"], "invalid");
        let diagnostics = rejected["diagnostics"].as_array().unwrap();
        assert!(diagnostics
            .iter()
            .any(|d| d["code"] == "flow.mapping.origin"));
        assert!(diagnostics
            .iter()
            .any(|d| d["code"] == "flow.io.read"
                && d["message"].as_str().unwrap().contains("baseline")));
    }
    fs::write(bpmn, original).unwrap();
    let report = report(home, &["review", "desk", "--against", "unavailable"], 3);
    assert_eq!(report["projectStatus"], "valid");
    assert!(report.get("review").is_none());
}

#[path = "../../registry-flow-core/tests/support/trial_project.rs"]
mod trial_project;

#[test]
fn discovery_stops_at_the_trial_limit_before_packaging_the_unchanged_sources() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let files = trial_project::wide_last();
    for (name, data) in &files {
        let file = root.join("supply").join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, data).unwrap();
    }
    let before = report(root, &["check", "supply"], 0);
    let at = ["inspect", "supply", "--at", "supply", "batch"];
    let result = report(root, &at, 0);
    assert_eq!(result["authoring"]["trials"]["supply"], 16_384);
    let point = &result["authoring"]["at"];
    assert_eq!(point["complete"], false);
    assert!(point["blocker"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(result["digest"], before["digest"]);
    let text = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        .env("HOME", root)
        .current_dir(root)
        .args(at)
        .output()
        .unwrap();
    assert!(text.status.success() && text.stderr.is_empty());
    assert!(String::from_utf8(text.stdout)
        .unwrap()
        .to_lowercase()
        .contains("incomplete"));
    let packaged = report(root, &["build", "supply", "--output", "bundle"], 0);
    assert!(packaged["digest"].is_string());
    assert_eq!(packaged["digest"], before["digest"]);
    for (name, data) in files {
        assert_eq!(fs::read(root.join("supply").join(name)).unwrap(), data);
    }
}

#[test]
fn competing_read_repairs_keep_consumer_location_and_the_complete_revision_group() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    report(root, &["init", "desk", "--template", "permit"], 0);
    // Keep this a static check. The original cases describe just one read.
    fs::rename(root.join("desk/examples"), root.join("original_examples")).unwrap();
    let file = root.join("desk/processes/issue.bpmn");
    let source = fs::read_to_string(&file).unwrap();
    let clone = source
        [source.find("<serviceTask ").unwrap()..source.find("<businessRuleTask").unwrap()]
        .replace("id=\"read\"", "id=\"other\"")
        .replace("id=\"submitted\"", "id=\"again\" default=\"no_other\"");
    let checked=source.replacen("<businessRuleTask",&format!("{clone}<businessRuleTask"),1)
        .replace("sourceRef=\"submitted\" targetRef=\"fee\"","sourceRef=\"submitted\" targetRef=\"other\"")
        .replace("</process>",r#"<endEvent id="changed_again"/>
    <sequenceFlow id="check_other" sourceRef="other" targetRef="again"/>
    <sequenceFlow id="no_other" sourceRef="again" targetRef="changed_again"/>
    <sequenceFlow id="current_again" sourceRef="again" targetRef="fee">
      <conditionExpression xsi:type="bpmn:tFormalExpression">other.status = "current"</conditionExpression>
    </sequenceFlow>
  </process>"#);
    fs::write(&file, &checked).unwrap();
    let baseline = report(root, &["check", "desk"], 0);
    for (name, field) in [
        ("subject", "application"),
        ("venue", "venue"),
        ("day", "day"),
    ] {
        let mixed = checked.replacen(
            &format!("from=\"read.{field}\""),
            &format!("from=\"other.{field}\""),
            1,
        );
        fs::write(&file, &mixed).unwrap();
        let bad = report(root, &["check", "desk"], 1);
        let primary = &bad["diagnostics"][0];
        assert_eq!(primary["path"], format!("/review/{name}"));
        assert_eq!(primary["code"], "flow.mapping.origin");
        let line = primary["source"]["line"].as_u64().unwrap() as usize;
        assert!(mixed
            .lines()
            .nth(line - 1)
            .unwrap()
            .contains(&format!("name=\"{name}\"")));
        for input in ["subject", "venue", "day"] {
            let item = bad["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["mapping"]["input"] == input)
                .unwrap();
            assert_eq!(item["mapping"]["expected"]["origin"]["group"], "revision");
            assert_eq!(item["mapping"]["complete"], false);
            assert!(!item["mapping"]["reason"]
                .as_str()
                .unwrap()
                .contains("<flow:input"));
        }
        let text = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .env("HOME", root)
            .current_dir(root)
            .args(["check", "desk"])
            .output()
            .unwrap();
        let why = String::from_utf8(text.stderr).unwrap();
        assert!(why.contains("same source and version") && why.contains("No single edit"));
        assert_eq!(fs::read_to_string(&file).unwrap(), mixed);
    }
    fs::write(file, checked).unwrap();
    assert_eq!(
        report(root, &["check", "desk"], 0)["digest"],
        baseline["digest"]
    );
}

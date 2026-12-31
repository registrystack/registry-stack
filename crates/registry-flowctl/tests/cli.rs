// SPDX-License-Identifier: Apache-2.0
use std::process::Command;

#[test]
fn create_and_check_without_service_or_database() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["init", "--template", "permit", "draft"],
        vec!["check", "draft"],
        vec!["test", "draft"],
        vec!["build", "draft", "--output", "bundle"],
    ] {
        let r = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .current_dir(dir.path())
            .args(&args)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(r.status.success(), "{args:?} {r:?}");
        assert!(r.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["diagnostics"], serde_json::json!([]));
    }
}

#[test]
fn the_certificate_is_available_only_after_approval_and_storage() {
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_flow"))
        .current_dir(dir.path())
        .args([
            "init",
            "desk",
            "--template",
            "documents",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let result = Command::new(env!("CARGO_BIN_EXE_flow"))
        .current_dir(dir.path())
        .args(["test", "desk", "--format", "json"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let process = &report["plan"]["processes"]["approve_document"];
    assert_eq!(
        process["definition"]["callers"],
        serde_json::json!({"page": {}})
    );
    let fields = &report["plan"]["local"]["certificate"];
    assert_eq!(fields.as_object().unwrap().len(), 2);
    for field in ["name", "to"] {
        assert_eq!(fields[field]["basis"], "unclassified");
    }
    let steps = &process["steps"];
    assert_eq!(steps["grant"]["settings"]["selector"], "initiator");
    for step in ["store", "grant"] {
        assert_eq!(
            steps[step]["inputs"]["application"]["from"],
            "review.receipt"
        );
    }
    let steps = |file: &str| {
        report["examples"][file]["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|call| call["step"].as_str().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        steps("examples/saved.json"),
        ["review", "make", "store", "grant", "notice"]
    );
    assert_eq!(steps("examples/refused.json"), ["review", "reason"]);
    assert_eq!(steps("examples/rejected.json"), ["review", "make", "store"]);
}

#[test]
fn inspect_exposes_checked_sources_by_consuming_port() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let r = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .current_dir(dir.path())
            .args(args)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(r.status.success(), "{args:?} {r:?}");
        assert!(r.stderr.is_empty());
        serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap()
    };
    run(&["init", "draft", "--template", "permit"]);
    let view = run(&["inspect", "draft"]);
    assert_eq!(view["command"], "inspect");
    let objects = &view["objects"];
    for (consumer, port, producer) in [
        ("review", "band", "fee.band"),
        ("issue", "approval", "review.receipt"),
        ("issue", "band", "fee.band"),
        ("review", "subject", "read.application"),
    ] {
        assert_eq!(
            objects[format!("permit_issue.{consumer}")]["eligibleInputs"][port],
            serde_json::json!([producer])
        );
    }
    assert_eq!(
        objects["permit_issue.start"]["outputs"]["revision"]["type"],
        "integer"
    );
    assert_eq!(
        objects["permit_issue.review"]["recipient"],
        "permits-office"
    );
    assert_eq!(
        objects["permit_issue.review"]["inputTypes"]["subject"]["type"],
        "reference"
    );
    assert_eq!(
        view["examples"]["examples/refused.json"]["disclosures"]["review"]["verifiedInitiator"],
        true
    );
    let digest = run(&["build", "draft", "--output", "bundle"]);
    assert_eq!(
        run(&[
            "verify",
            "bundle",
            "--digest",
            digest["digest"].as_str().unwrap()
        ])["digest"],
        view["digest"]
    );
}

#[test]
fn text_inspection_and_review_show_business_meaning_and_affected_fields() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str], code: i32| {
        let r = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(code), "{args:?} {r:?}");
        (
            String::from_utf8(r.stdout).unwrap(),
            String::from_utf8(r.stderr).unwrap(),
        )
    };
    for name in ["draft", "approved"] {
        run(&["init", name, "--template", "permit"], 0);
    }
    let (review, err) = run(&["inspect", "draft"], 0);
    assert!(err.is_empty());
    for fact in [
        "permit_issue",
        "Review application",
        "permits-office",
        "street_event",
        "review.band",
        "fee.band",
        "issue.approval",
        "review.receipt",
    ] {
        assert!(review.contains(fact), "missing {fact} in {review}");
    }
    let file = dir.path().join("draft/decisions/fee_band.dmn");
    let source = std::fs::read_to_string(&file).unwrap();
    std::fs::write(
        &file,
        source.replace(
            r#"<outputEntry><text>"higher""#,
            r#"<outputEntry><text>"lower""#,
        ),
    )
    .unwrap();
    let (review, err) = run(&["review", "draft", "--against", "approved"], 1);
    for fact in [
        "permit_issue",
        "standard",
        "higher → lower",
        "examples/refused.json",
        "examples/approved.json",
    ] {
        assert!(review.contains(fact), "missing {fact}");
    }
    assert!(
        err.contains("fee.band") && err.contains("At review"),
        "{err}"
    );
    // Timeline examples stop at the first differing call. Once the review
    // agrees, the register must still see the change.
    let path = dir.path().join("draft/examples/approved.json");
    let mut expected: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    expected["expect"]["values"]["fee.band"] = "lower".into();
    expected["expect"]["calls"][1]["values"]["band"] = "lower".into();
    std::fs::write(path, expected.to_string()).unwrap();
    let (_, issue) = run(&["review", "draft", "--against", "approved"], 1);
    assert!(issue.contains("At issue"), "{issue}");
    for secret in ["fixture:clerk-8", "East Hall", "Venue unavailable"] {
        assert!(!review.contains(secret));
        assert!(!err.contains(secret));
    }
    let (_, err) = run(&["build", "draft", "--output", "invalid"], 1);
    assert!(err.contains("At issue, the field band differs"), "{err}");
    assert!(!dir.path().join("invalid").exists());

    // The local quote has no provider replies and shows the two fee codes.
    run(&["init", "quote", "--template", "quote"], 0);
    run(&["init", "baseline", "--template", "quote"], 0);
    let fee = dir.path().join("quote/decisions/fee_band.dmn");
    let source = std::fs::read_to_string(&fee).unwrap();
    std::fs::write(
        &fee,
        source.replace(
            r#"<outputEntry><text>"higher""#,
            r#"<outputEntry><text>"lower""#,
        ),
    )
    .unwrap();
    let (_, err) = run(&["build", "quote", "--output", "invalid"], 1);
    assert!(err.contains("/expect/values/fee.band"), "{err}");
    assert!(err.contains("/expect/output/band"), "{err}");
    let (review, _) = run(&["review", "quote", "--against", "baseline"], 1);
    assert!(review.contains("standard · higher → lower"), "{review}");
    assert!(!dir.path().join("invalid").exists());
}

/// Run `flow check` and return its report and what a person reads.
fn checked(dir: &std::path::Path, extra: &[&str], exit: i32) -> (serde_json::Value, String) {
    let run = |format: &str| {
        let r = Command::new(env!("CARGO_BIN_EXE_flow"))
            .env_clear()
            .current_dir(dir)
            .args(["check", "draft"])
            .args(extra)
            .args(["--format", format])
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(exit), "{extra:?} {r:?}");
        let text = [r.stdout.clone(), r.stderr].concat();
        (r.stdout, String::from_utf8(text).unwrap())
    };
    (
        serde_json::from_slice(&run("json").0).unwrap(),
        run("text").1,
    )
}

#[test]
fn check_names_who_starts_each_flow_and_finds_a_wrong_role_while_writing() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    assert!(Command::new(env!("CARGO_BIN_EXE_flow"))
        .current_dir(dir)
        .args(["init", "draft", "--template", "quote"])
        .status()
        .unwrap()
        .success());
    let manifest = dir.join("draft/flow.yaml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let page = "{page: {}}";
    assert!(text.contains(page));
    let callers = |new: &str| std::fs::write(&manifest, text.replace(page, new)).unwrap();
    std::fs::write(
        dir.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  officer: {actorKind: human, accessProfiles: {casework: [officer]}}
  tax-office: {actorKind: service, accessProfiles: {flow: [intake]}}
",
    )
    .unwrap();
    let service = ["--service", "service.yaml"];
    let uncompared = "The role names were not compared with service.yaml.";

    callers("{page: {roles: [officer]}, machine: {roles: [tax-office]}}");
    let sentence = r#""quote" can be started by people with the role officer and by systems with the role tax-office."#;
    let (report, screen) = checked(dir, &[], 0);
    assert_eq!(report["starts"]["quote"], sentence);
    assert_eq!(report["rolesCompared"], false);
    assert!(screen.contains(sentence) && screen.contains(uncompared));
    let (report, screen) = checked(dir, &service, 0);
    assert_eq!(report["rolesCompared"], true);
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    assert!(screen.contains(sentence) && !screen.contains(uncompared));

    callers("{page: {roles: [oficer]}, machine: {roles: [officer]}}");
    checked(dir, &[], 0);
    let (report, screen) = checked(dir, &service, 1);
    let codes: Vec<_> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["code"].as_str().unwrap(), d["source"]["file"].as_str()))
        .collect();
    assert_eq!(
        codes,
        [
            ("flow.callers.role-unknown", Some("draft/flow.yaml")),
            ("flow.callers.role-kind", Some("draft/flow.yaml")),
        ]
    );
    assert!(screen.contains("service.yaml has no role oficer."));

    let (report, _) = checked(dir, &["--service", "absent.yaml"], 3);
    assert_eq!(report["diagnostics"][0]["code"], "flow.io.service");
    assert_eq!(report["rolesCompared"], false);
}

fn check_starter(template: &str) -> (serde_json::Value, String) {
    let dir = tempfile::tempdir().unwrap();
    assert!(Command::new(env!("CARGO_BIN_EXE_flow"))
        .current_dir(dir.path())
        .args(["init", "draft", "--template", template])
        .status()
        .unwrap()
        .success());
    checked(dir.path(), &["--deny-warnings"], 0)
}

#[test]
fn a_page_for_everybody_is_an_ordinary_start() {
    for (template, process) in [("blank", "request"), ("quote", "quote")] {
        let (report, screen) = check_starter(template);
        assert_eq!(report["diagnostics"], serde_json::json!([]));
        assert_eq!(
            report["plan"]["processes"][process]["definition"]["callers"],
            serde_json::json!({"page": {}}),
            "{template}"
        );
        assert!(screen.contains(&format!(
            r#""{process}" can be started by anybody who signs in."#
        )));
        // No role is named, so there is nothing to compare.
        assert!(report.get("rolesCompared").is_none());
    }
}

#[test]
fn shared_and_classification_still_show_how_a_system_calls() {
    for (template, process, role) in [
        ("shared", "issuance", "counter-intake"),
        ("classification", "assess_request", "intake"),
    ] {
        let (report, _) = check_starter(template);
        assert_eq!(
            report["plan"]["processes"][process]["definition"]["callers"],
            serde_json::json!({"machine":{"roles":[role]}})
        );
    }
}

#[test]
fn only_an_officer_can_ask_for_a_fire_assessment_from_a_page() {
    let (report, _) = check_starter("office");
    let plan = &report["plan"];
    assert_eq!(
        plan["processes"]["inspection"]["definition"]["callers"],
        serde_json::json!({"page":{"roles":["officer"]}})
    );
    for field in ["venue", "day"] {
        assert_eq!(plan["local"]["inspection"][field]["basis"], "unclassified");
    }
}

// SPDX-License-Identifier: Apache-2.0
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn flow(dir: &Path, args: &[&str], exit: i32) -> (String, String) {
    let r = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        // A coverage build writes its profile here, not into the project.
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|path| ("LLVM_PROFILE_FILE", path)))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(exit), "{args:?} {r:?}");
    (
        String::from_utf8(r.stdout).unwrap(),
        String::from_utf8(r.stderr).unwrap(),
    )
}

fn report(dir: &Path, args: &[&str], exit: i32) -> Value {
    let args = &[args, &["--format", "json"]].concat();
    let (out, err) = flow(dir, args, exit);
    assert!(err.is_empty());
    serde_json::from_str(&out).unwrap()
}

fn starter(name: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    flow(dir.path(), &["init", "draft", "--template", name], 0);
    dir
}

fn edit(dir: &Path, file: &str, before: &str, after: &str) {
    let path = dir.join("draft").join(file);
    let source = fs::read_to_string(&path).unwrap();
    assert!(source.contains(before));
    fs::write(path, source.replace(before, after)).unwrap();
}

#[test]
fn init_reports_the_io_kind_without_the_destination() {
    let dir = tempfile::tempdir().unwrap();
    let destination = "private-destination";
    fs::write(dir.path().join(destination), b"existing").unwrap();
    let result = report(dir.path(), &["init", destination], 3);
    let finding = &result["diagnostics"][0];
    assert_eq!(finding["code"], "flow.init.destination");
    assert!(finding["message"]
        .as_str()
        .unwrap()
        .contains(&std::io::ErrorKind::AlreadyExists.to_string()));
    assert!(!result.to_string().contains(destination));
}

#[test]
fn project_reader_diagnostics_have_standard_members_and_related_paths() {
    let dir = starter("quote");
    edit(
        dir.path(),
        "flow.yaml",
        "kind: FlowProject",
        "kind: FlowProject\nkind: FlowProject",
    );
    let args = ["check", "draft"];
    let r = report(dir.path(), &args, 1);
    let d = &r["diagnostics"][0];
    assert_eq!(d["code"], "yaml.duplicate-key");
    let finding: registry_platform_yaml::Diagnostic = serde_json::from_value(d.clone()).unwrap();
    assert_eq!(d, &json!(finding));
    assert_eq!(d["source"]["file"], "draft/flow.yaml");
    assert_eq!(d["related"][0]["file"], "draft/flow.yaml");
    let (out, err) = flow(dir.path(), &args, 1);
    assert!(err.contains("note: draft/flow.yaml"), "{err}");
    assert!(out.ends_with("1 error, 0 warnings in 1 file\n"), "{out}");
}

#[test]
fn the_default_starter_uses_the_current_project_and_example_formats() {
    let dir = tempfile::tempdir().unwrap();
    let result = report(dir.path(), &["init", "draft"], 0);
    assert_eq!(
        result["apiVersion"],
        "id.registrystack.org/formats/flow/report/v1alpha2"
    );
    let draft = dir.path().join("draft");
    let project = fs::read_to_string(draft.join("flow.yaml")).unwrap();
    assert!(project.contains("apiVersion: id.registrystack.org/formats/flow/project/v1alpha2"));
    let example: Value =
        serde_json::from_slice(&fs::read(draft.join("examples/received.json")).unwrap()).unwrap();
    assert_eq!(
        example["apiVersion"],
        "id.registrystack.org/formats/flow/example/v1alpha2"
    );
    assert_eq!(example["events"], json!([]));
    let tested = report(dir.path(), &["test", "draft", "--trace"], 0);
    let trace = tested["trace"]["examples/received.json"]
        .as_array()
        .unwrap();
    assert_eq!(trace.last().unwrap(), "received · End");
}

#[test]
fn a_retired_file_names_the_current_format_in_the_report_and_terminal() {
    for (name, format) in [
        ("flow.yaml", "project"),
        ("contracts/providers/breg.events.json", "provider"),
        ("examples/approved.json", "example"),
    ] {
        let dir = starter("permit");
        let current = format!("id.registrystack.org/formats/flow/{format}/v1alpha2");
        edit(
            dir.path(),
            name,
            &current,
            &current.replace("v1alpha2", "v1alpha1"),
        );
        let args = ["check", "draft"];
        let body = report(dir.path(), &args, 1);
        assert_eq!(
            body["apiVersion"],
            "id.registrystack.org/formats/flow/report/v1alpha2"
        );
        let d = &body["diagnostics"][0];
        assert_eq!(d["code"], "config.retired-api-version", "{name}: {d}");
        assert_eq!(d["source"]["file"], format!("draft/{name}"));
        assert_eq!(d["path"], "/apiVersion");
        assert!(
            d["suggestedAction"].as_str().unwrap().contains("v1alpha2"),
            "{d}"
        );
        let (_, err) = flow(dir.path(), &args, 1);
        assert!(
            err.contains("config.retired-api-version") && err.contains("v1alpha2"),
            "{err}"
        );
    }
}

#[test]
fn the_cli_explains_how_to_remove_the_capability_declaration() {
    for (name, before, after, required) in [
        (
            "flow.yaml",
            "kind: FlowProject",
            "kind: FlowProject\ncapabilityVersion: 2",
            &["Remove", "capabilityVersion"][..],
        ),
        (
            "contracts/providers/breg.events.json",
            r#""kind": "FlowProvider""#,
            r#""kind": "FlowProvider", "capabilityVersion": 2"#,
            &["Remove", "capabilityVersion", "export", "digest"][..],
        ),
    ] {
        let dir = starter("permit");
        edit(dir.path(), name, before, after);
        let args = ["check", "draft"];
        let body = report(dir.path(), &args, 1);
        let d = &body["diagnostics"][0];
        assert_eq!(d["code"], "config.removed-key", "{name}: {d}");
        assert_eq!(d["source"]["file"], format!("draft/{name}"));
        assert_eq!(d["path"], "/capabilityVersion");
        let remedy = d["suggestedAction"].as_str().unwrap();
        let (_, err) = flow(dir.path(), &args, 1);
        assert!(
            err.contains("config.removed-key") && err.contains(remedy),
            "{err}"
        );
        for word in required {
            assert!(remedy.contains(word), "{remedy}");
        }
    }
}

#[test]
fn blank_starter_tests_the_request_through_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (init, err) = flow(root, &["init", "draft"], 0);
    assert!(err.is_empty());
    assert!(init.contains("flow test"), "{init}");
    let r = report(root, &["test", "draft"], 0);
    assert_eq!(r["simulated"], true);
    assert_eq!(r["examples"].as_object().unwrap().len(), 1);
    let receipt = &r["examples"]["examples/received.json"];
    assert_eq!(receipt["route"], json!(["start", "received"]));
    assert_eq!(receipt["end"], "received");
    assert_eq!(receipt["calls"], json!([]));
    let (out, err) = flow(root, &["test", "draft"], 0);
    assert!(err.is_empty());
    for fact in [
        "simulated",
        "1 passed · received · 0 external calls (simulation)",
    ] {
        assert!(out.contains(fact), "{out}");
    }

    edit(
        root,
        "examples/received.json",
        r#""end": "received""#,
        r#""end": "other""#,
    );
    let mismatch = report(root, &["test", "draft"], 1);
    assert_eq!(mismatch["diagnostics"][0]["code"], "flow.example.mismatch");
    let (out, err) = flow(root, &["test", "draft"], 1);
    assert!(err.contains("flow.example.mismatch"), "{err}");
    assert!(
        out.contains("examples/received.json (simulation failed)"),
        "{out}"
    );
}

#[test]
fn only_test_refuses_a_valid_project_without_examples() {
    let dir = starter("quote");
    let root = dir.path();
    fs::rename(root.join("draft/examples"), root.join("saved")).unwrap();
    let args = ["test", "draft"];
    let r = report(root, &args, 1);
    assert_eq!(r["status"], "domain-refusal");
    assert_eq!(r["ok"], false);
    assert_eq!(r["simulated"], false);
    assert_eq!(r["simulation"]["run"], 0);
    assert_eq!(r["simulation"]["passed"], 0);
    assert_eq!(r["simulation"]["failed"], 0);
    assert_eq!(r["examples"], json!({}));
    assert_eq!(r["diagnostics"][0]["code"], "flow.test.empty");
    let (out, err) = flow(root, &args, 1);
    assert!(out.contains("0 examples run"), "{out}");
    assert!(
        err.contains("examples/") && err.contains("flow test"),
        "{err}"
    );
    for command in ["check", "inspect"] {
        let r = report(root, &[command, "draft"], 0);
        assert_eq!(r["simulated"], false);
        assert_eq!(r["diagnostics"], json!([]));
    }

    edit(root, REQUEST, r#", "maximum": 99"#, "");
    let invalid = report(root, &args, 1);
    assert_eq!(invalid["simulated"], false);
    assert_eq!(invalid["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(invalid["diagnostics"][0]["code"], "flow.request.schema");
    assert_eq!(
        invalid["diagnostics"][0]["source"]["file"],
        format!("draft/{REQUEST}")
    );
}

#[test]
fn failed_simulations_count_even_without_a_trace() {
    let dir = starter("quote");
    let root = dir.path();
    edit(
        root,
        "examples/quote-ordinary.json",
        r#""level": 3"#,
        r#""level": 100"#,
    );
    fs::rename(
        root.join("draft/examples/quote-missing.json"),
        root.join("saved.json"),
    )
    .unwrap();
    let args = ["test", "draft"];
    let r = report(root, &args, 1);
    assert_eq!(r["simulated"], true);
    assert_eq!(r["examples"], json!({}));
    assert_eq!(r["diagnostics"][0]["code"], "flow.value.invalid");
    let (out, err) = flow(root, &args, 1);
    assert!(err.contains("flow.value.invalid"), "{err}");
    for fact in [
        "examples/quote-ordinary.json (simulation failed)",
        "0 passed · 1 failed · 0 skipped · 0 external calls (simulation)",
    ] {
        assert!(out.contains(fact), "{out}");
    }
}

#[test]
fn nested_package_is_refused_before_even_creating_parents() {
    let dir = starter("quote");
    let root = dir.path();
    for (project, output) in [
        ("draft", "draft/dist"),
        ("draft/flow.yaml", "./draft/../draft/out/package"),
        ("draft", "draft"),
    ] {
        let r = report(root, &["build", project, "--output", output], 1);
        let d = &r["diagnostics"][0];
        assert_eq!(d["code"], "flow.package.inside-project");
        assert!(d["suggestedAction"].as_str().unwrap().contains("outside"));
        assert!(!root.join("draft/dist").exists());
        assert!(!root.join("draft/out").exists());
        flow(root, &["check", "draft"], 0);
    }
}

#[test]
fn sibling_package_is_preserved_on_conflict() {
    let dir = starter("quote");
    let root = dir.path();
    let args = ["build", "draft", "--output", "draft-package"];
    let built = report(root, &args, 0);
    let conflict = report(root, &args, 1);
    assert_eq!(
        conflict["diagnostics"][0]["code"],
        "flow.package.output-exists"
    );
    flow(
        root,
        &[
            "verify",
            "draft-package",
            "--digest",
            built["digest"].as_str().unwrap(),
        ],
        0,
    );
    flow(root, &["check", "draft"], 0);
}

const REQUEST: &str = "contracts/requests/quote.schema.json";

#[test]
fn missing_integer_bound_identifies_local_request_and_property() {
    for (bound, fragment) in [
        ("maximum", r#", "maximum": 99"#),
        ("minimum", r#", "minimum": 0"#),
    ] {
        let dir = starter("quote");
        edit(dir.path(), REQUEST, fragment, "");
        let r = report(dir.path(), &["check", "draft"], 1);
        let d = &r["diagnostics"][0];
        assert_eq!(d["code"], "flow.request.schema");
        assert_eq!(d["artifact"], "JSONSchema");
        assert_eq!(d["objectId"], "quote");
        assert_eq!(d["path"], format!("/properties/level/{bound}"));
        assert_eq!(d["source"]["file"], format!("draft/{REQUEST}"));
        assert_eq!(d["source"]["line"], 4);
        assert_eq!(d["source"]["column"], 18);
        assert_eq!(d["examples"].as_array().unwrap().len(), 2);
        let (_, err) = flow(dir.path(), &["check", "draft"], 1);
        assert!(err.contains(bound) && err.contains("integer"), "{err}");
    }
}

#[test]
fn local_decision_typos_point_to_the_manifest_and_the_consuming_step() {
    for (file, before, after, id) in [
        ("processes/quote.bpmn", "fee_band", "fee_bnd", "fee_bnd"),
        ("flow.yaml", "[decisions/fee_band.dmn]", "[]", "fee_band"),
    ] {
        let dir = starter("quote");
        edit(dir.path(), file, before, after);
        let r = report(dir.path(), &["check", "draft"], 1);
        let d = &r["diagnostics"][0];
        assert_eq!(d["code"], "flow.decision.unknown");
        assert_eq!(d["file"], "processes/quote.bpmn");
        assert_eq!(d["objectId"], "fee");
        let (_, err) = flow(dir.path(), &["check", "draft"], 1);
        for word in [id, "decisions", "flow.yaml"] {
            assert!(err.contains(word), "{err}");
        }
        assert!(!err.contains("install") && !err.contains("role"));
    }
}

#[test]
fn unused_project_files_remain_errors_at_their_own_paths() {
    for name in ["README.md", "contracts/requests/spare.schema.json"] {
        let dir = starter("quote");
        let draft = dir.path().join("draft");
        fs::copy(draft.join(REQUEST), draft.join(name)).unwrap();
        let r = report(dir.path(), &["check", "draft"], 1);
        let d = &r["diagnostics"][0];
        assert_eq!(d["code"], "flow.project.unreferenced");
        assert_eq!(d["file"], name);
        assert_eq!(d["source"]["file"], format!("draft/{name}"));
        assert!(d["suggestedAction"].as_str().unwrap().contains("outside"));
    }
    let dir = starter("shared");
    edit(
        dir.path(),
        "processes/exception.bpmn",
        "frozen_fee",
        "fee_band",
    );
    let r = report(dir.path(), &["check", "draft"], 1);
    let d = &r["diagnostics"][0];
    assert_eq!(d["code"], "flow.decision.unused");
    assert_eq!(d["source"]["file"], "draft/decisions/frozen_fee.dmn");
    assert_eq!(d["source"]["line"], 3);
}

#[test]
fn decision_witnesses_name_each_consumer_and_matching_rules_in_text() {
    for (starter_id, range, level, rules, steps) in [
        (
            "shared",
            "[4..5]",
            3,
            json!([]),
            &["amendment.fee", "issuance.fee"][..],
        ),
        (
            "quote",
            "[2..5]",
            2,
            json!(["reduced", "standard"]),
            &["quote.fee"][..],
        ),
    ] {
        let dir = starter(starter_id);
        edit(dir.path(), "decisions/fee_band.dmn", "[3..5]", range);
        let r = report(dir.path(), &["check", "draft"], 1);
        let errors = r["diagnostics"].as_array().unwrap();
        assert_eq!(errors.len(), steps.len());
        for d in errors {
            assert_eq!(
                d["counterexample"],
                json!({"inputs":{"level":level},"rules":rules})
            );
        }
        let (_, err) = flow(dir.path(), &["check", "draft"], 1);
        assert_eq!(
            err.matches(&format!("level={level}")).count(),
            steps.len(),
            "{err}"
        );
        for step in steps {
            assert!(err.contains(step), "{err}");
        }
        for rule in rules.as_array().unwrap() {
            assert!(err.contains(rule.as_str().unwrap()), "{err}");
        }
        assert!(!err.contains("exception"));
    }
}

#[test]
fn init_lists_bundled_templates_and_suggests_the_closest_name() {
    let dir = tempfile::tempdir().unwrap();
    let (help, _) = flow(dir.path(), &["init", "--help"], 0);
    for name in [
        "blank",
        "quote",
        "permit",
        "permit-timed",
        "shared",
        "office",
        "notify",
        "documents",
    ] {
        assert!(help.contains(name), "{help}");
    }
    let args = ["init", "draft", "--template", "qoute"];
    let (_, err) = flow(dir.path(), &args, 2);
    assert!(
        err.contains("similar value") && err.contains("quote") && !err.contains("flow.yaml"),
        "{err}"
    );
    assert_eq!(report(dir.path(), &args, 2)["status"], "usage-error");
    assert!(!dir.path().join("draft").exists());
}

#[test]
fn machine_help_publishes_starter_choices() {
    let dir = tempfile::tempdir().unwrap();
    let catalog = report(dir.path(), &["init", "--help"], 0);
    assert_eq!(catalog, report(dir.path(), &["help"], 0));
    let init = catalog["binaries"][0]["subcommands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "init")
        .unwrap();
    let template = init["options"]
        .as_array()
        .unwrap()
        .iter()
        .find(|opt| opt["display"] == "--template <TEMPLATE>")
        .unwrap();
    let names = template["possible_values"].as_array().unwrap();
    assert_eq!(names.len(), 10);
    for template in [
        "blank",
        "classification",
        "documents",
        "notify",
        "office",
        "permit",
        "permit-timed",
        "quote",
        "shared",
        "waiting-room",
    ] {
        assert!(names.contains(&json!(template)), "{template}");
    }
}

#[test]
fn inspection_identifies_allowed_sources_and_shared_consumers() {
    let permit = starter("permit");
    let (out, err) = flow(permit.path(), &["inspect", "draft"], 0);
    assert!(err.is_empty(), "{err}");
    assert!(
        out.contains("Eligible sources for issue.approval · review.receipt"),
        "{out}"
    );
    let shared = starter("shared");
    let (out, err) = flow(shared.path(), &["inspect", "draft"], 0);
    assert!(err.is_empty(), "{err}");
    assert!(
        out.contains("decision/fee_band used by amendment.fee, issuance.fee"),
        "{out}"
    );
    assert!(
        out.contains("decision/frozen_fee used by exception.fee"),
        "{out}"
    );
}

#[test]
fn unavailable_declared_sources_are_distinct_from_malformed_files() {
    for name in [
        "contracts/providers/breg.events.json",
        "processes/issue.bpmn",
    ] {
        let dir = starter("permit");
        let file = dir.path().join("draft").join(name);
        fs::remove_file(&file).unwrap();
        let body = report(dir.path(), &["check", "draft"], 3);
        assert_eq!(body["projectStatus"], "unknown");
        assert_eq!(body["diagnostics"][0]["code"], "flow.io.read");
        assert_eq!(body["diagnostics"][0]["file"], name);
        fs::write(&file, b"{").unwrap();
        let body = report(dir.path(), &["check", "draft"], 1);
        assert_eq!(body["projectStatus"], "invalid");
    }
}

#[test]
fn the_starter_identifies_its_example_and_the_next_command() {
    let dir = tempfile::tempdir().unwrap();
    let (text, _) = flow(dir.path(), &["init", "desk"], 0);
    for term in ["examples/received.json", "received", "flow test desk"] {
        assert!(text.contains(term), "{term} missing in {text}");
    }
    let body = report(dir.path(), &["init", "desk2"], 0);
    assert_eq!(
        body["starter"]["examples"],
        json!(["examples/received.json"])
    );
    assert_eq!(body["starter"]["next"], "flow test desk2");
    let (help, _) = flow(dir.path(), &["--help"], 0);
    assert!(!help.contains("v1alpha1"), "{help}");
    for term in ["--scaffold", "--target", "v1alpha2"] {
        assert!(help.contains(term), "{term} missing in {help}");
    }
}

#[test]
fn a_deeply_nested_process_is_refused_with_a_report() {
    let dir = starter("quote");
    let process = dir.path().join("draft/processes/quote.bpmn");
    for depth in [33, 2_000, 100_000] {
        fs::write(
            &process,
            format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth)),
        )
        .unwrap();
        let result = report(dir.path(), &["check", "draft"], 1);
        let finding = &result["diagnostics"][0];
        assert_eq!(finding["code"], "flow.xml.invalid", "{result}");
        // The first element past the limit.
        assert_eq!(finding["source"]["line"], 1, "{result}");
        assert_eq!(finding["source"]["column"], 32 * 3 + 1, "{result}");
    }
}

/// Casework recognises a repeated request by its key. A contract that gives up
/// after one still runs, so the check says so without refusing the project.
#[test]
fn a_question_that_leaves_only_once_is_a_warning_with_its_repair() {
    const CONTRACT: &str = "contracts/providers/casework.licensing.json";
    let dir = tempfile::tempdir().unwrap();
    let project = registry_flow_core::load("../../products/flow/examples/renewal-sites").unwrap();
    project.save_sources(&dir.path().join("draft")).unwrap();
    let args = ["check", "draft"];
    let strict = ["check", "draft", "--deny-warnings"];
    assert_eq!(report(dir.path(), &strict, 0)["diagnostics"], json!([]));

    edit(
        dir.path(),
        CONTRACT,
        r#""maximumAttempts": 3"#,
        r#""maximumAttempts": 1"#,
    );
    edit(
        dir.path(),
        CONTRACT,
        r#""protection": "business-key""#,
        r#""protection": "none""#,
    );
    let r = report(dir.path(), &args, 0);
    assert_eq!(
        (&r["ok"], &r["projectStatus"]),
        (&json!(true), &json!("valid"))
    );
    let found = r["diagnostics"].as_array().unwrap();
    let mut steps: Vec<_> = found
        .iter()
        .map(|d| {
            assert_eq!(d["code"], "flow.operation.sent-once");
            assert_eq!(d["severity"], "warning");
            assert!(d["source"]["line"].is_u64(), "{d}");
            let fix = d["suggestedAction"].as_str().unwrap();
            assert!(fix.contains("business-key") && fix.contains("maximumAttempts to 3"));
            (d["file"].as_str().unwrap(), d["objectId"].as_str().unwrap())
        })
        .collect();
    steps.sort_unstable();
    assert_eq!(
        steps,
        [
            ("processes/check_file.bpmn", "ask"),
            ("processes/service.bpmn", "decide"),
            ("processes/visit.bpmn", "ask"),
        ]
    );
    let (out, err) = flow(dir.path(), &args, 0);
    assert!(err.contains("warning"), "{err}");
    assert!(out.contains("0 errors, 3 warnings"), "{out}");
    assert_eq!(report(dir.path(), &strict, 1)["ok"], false);

    let accepted: Vec<_> = found
        .iter()
        .map(|d| json!({"code":d["code"],"scope":d["scope"],"reason":"The office is asked by hand."}))
        .collect();
    let file = json!({"apiVersion":registry_platform_yaml::CHECK_ACCEPTANCES_API_VERSION,
        "kind":registry_platform_yaml::CHECK_ACCEPTANCES_KIND,"acceptances":accepted});
    fs::write(
        dir.path().join("draft/check-acceptances.yaml"),
        file.to_string(),
    )
    .unwrap();
    let r = report(dir.path(), &strict, 0);
    for d in r["diagnostics"].as_array().unwrap() {
        assert_eq!(d["acceptedReason"], "The office is asked by hand.");
    }
}

#[path = "../../registry-flow-core/tests/support/recheck.rs"]
mod recheck;

#[test]
fn check_names_the_values_that_end_no_wait_and_still_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let event = recheck::event("withdrawn", r#"filing.state = "withdrawn""#, None);
    for (name, data) in recheck::project(&event) {
        let path = dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
    let (out, err) = flow(dir.path(), &["check", "."], 0);
    assert!(err.is_empty(), "{err}");
    assert!(
        out.contains("case/review stays open when filing.state is current or replaced."),
        "{out}"
    );
    let result = report(dir.path(), &["check", "."], 0);
    assert_eq!(
        result["plan"]["processes"]["case"]["rechecks"]["review"]["open"],
        json!(["current", "replaced"])
    );
}

#[test]
fn a_bare_404_is_a_warning_that_only_a_strict_check_refuses() {
    let dir = tempfile::tempdir().unwrap();
    registry_flow_core::load("../../products/flow/examples/district-hours")
        .unwrap()
        .save_sources(&dir.path().join("draft"))
        .unwrap();
    let strict = ["check", "draft", "--deny-warnings"];
    // The example proves its 404 with a fact in the body.
    assert_eq!(report(dir.path(), &strict, 0)["diagnostics"], json!([]));
    let provider = dir
        .path()
        .join("draft/contracts/providers/partner.hours.json");
    let mut export: Value = serde_json::from_slice(&fs::read(&provider).unwrap()).unwrap();
    let missing = &mut export["operations"]["hours"][0]["http"]["responses"]["404"];
    missing.as_object_mut().unwrap().remove("when");
    fs::write(&provider, export.to_string()).unwrap();
    for (args, exit) in [(&["check", "draft"][..], 0), (&strict[..], 1)] {
        let result = report(dir.path(), args, exit);
        assert_eq!(result["ok"], exit == 0);
        let finding = &result["diagnostics"][0];
        assert_eq!(finding["severity"], "warning");
        assert_eq!(finding["code"], "flow.external.unproven-refusal");
        assert_eq!(finding["objectId"], "lookup");
        assert_eq!(finding["file"], "processes/opening.bpmn");
    }
    // A reason for another warning does not cover this one.
    let found = report(dir.path(), &strict, 1)["diagnostics"][0].clone();
    for (code, exit) in [
        ("flow.operation.sent-once", 1),
        ("flow.external.unproven-refusal", 0),
    ] {
        let reason = "The partner only sends an empty 404.";
        let file = json!({"apiVersion":registry_platform_yaml::CHECK_ACCEPTANCES_API_VERSION,
            "kind":registry_platform_yaml::CHECK_ACCEPTANCES_KIND,
            "acceptances":[{"code":code,"scope":found["scope"],"reason":reason}]});
        fs::write(
            dir.path().join("draft/check-acceptances.yaml"),
            file.to_string(),
        )
        .unwrap();
        let result = report(dir.path(), &strict, exit);
        let finding = result["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["code"] == "flow.external.unproven-refusal")
            .unwrap();
        assert_eq!(finding["severity"], "warning");
        assert_eq!(finding["acceptedReason"] == reason, exit == 0);
    }
}

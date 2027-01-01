// SPDX-License-Identifier: Apache-2.0
//! Compare typed assistance with explicit inspection of disposable synthetic projects.
use registry_flow_core::{authoring::navigate, load};
use serde_json::{json, Value};
use std::{path::Path, process::Command};

const DECISION: &str = "../../products/flow/examples/decision";
const QUOTE: &str = "../../products/flow/examples/quote";
const LIBRARY: &str = "tests/fixtures/library-hours";

fn inspect(root: &Path, process: &str, id: &str, success: bool) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_flow"))
        .env_clear()
        // A coverage build writes its profile here, not into the project.
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|path| ("LLVM_PROFILE_FILE", path)))
        .current_dir(root)
        .args(["inspect", ".", "--at", process, id, "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(result.status.success(), success);
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["command"], "inspect");
    assert_eq!(report["kind"], "FlowReport");
    assert_eq!(
        report["apiVersion"],
        "id.registrystack.org/formats/flow/report/v1alpha2"
    );
    report
}

#[test]
fn a_missing_connection_blocks_the_selection_even_when_the_original_files_still_exist() {
    let mut files = load(DECISION).unwrap().sources().clone();
    let missing = "contracts/providers/breg.licensing.json";
    files.remove(missing).unwrap();
    let copy = tempfile::tempdir().unwrap();
    for (name, source) in &files {
        let path = copy.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    let report = inspect(copy.path(), "decision", "company", false);
    assert_eq!(report["authoring"]["partial"], true);
    assert!(report["authoring"]["blocker"].is_string());
    let refusal = navigate(files, "decision", "company").unwrap_err();
    assert_eq!(
        refusal,
        [report["diagnostics"][0]["code"].as_str().unwrap()]
    );
    assert_eq!(refusal, ["flow.io.read"]);
    assert!(!format!("{refusal:?}").contains(missing));
}

#[test]
fn inspect_and_the_typed_projection_select_the_same_binding_and_input() {
    for (dir, process, step, port, source, reference, binding_file, owner, version) in [
        (
            DECISION,
            "decision",
            "company",
            "business",
            "read.businessId",
            "register.read",
            "contracts/providers/breg.licensing.json",
            Some("breg.licensing"),
            "1",
        ),
        (
            DECISION,
            "decision",
            "review",
            "businessName",
            "company.businessName",
            "offices.review",
            "contracts/providers/casework.licensing.json",
            Some("casework.licensing"),
            "1",
        ),
        (
            QUOTE,
            "quote",
            "fee",
            "level",
            "start.level",
            "fee_band",
            "decisions/fee_band.dmn",
            None,
            "v1alpha2",
        ),
        (
            LIBRARY,
            "hours",
            "request",
            "areaCode",
            "lookup.areaCode",
            "library.hours",
            "contracts/providers/library.directory.json",
            Some("library.directory"),
            "3",
        ),
    ] {
        let project = load(dir).unwrap();
        let copy = tempfile::tempdir().unwrap();
        project.save_sources(copy.path()).unwrap();
        let report = inspect(copy.path(), process, step, true);
        let answer = navigate(project.sources().clone(), process, step).unwrap();
        assert!(answer.complete && !answer.edge);
        let at = &report["authoring"]["at"];
        assert_eq!(answer.process, process);
        assert_eq!(answer.id, step);
        assert_eq!(answer.file, at["file"]);
        assert_eq!(answer.eligible_inputs[port], [source]);
        assert_eq!(json!(answer.eligible_inputs), at["eligibleInputs"]);
        let text = std::str::from_utf8(&project.sources()[&answer.file]).unwrap();
        assert_eq!(&text[answer.input_ranges[port].clone()], source);
        assert_eq!(&text[answer.id_range.unwrap()], step);
        let binding = answer.binding.unwrap();
        assert_eq!(binding.reference, reference);
        assert_eq!(binding.source, binding_file);
        assert_eq!(binding.provider.as_deref(), owner);
        assert_eq!(binding.version, version);
        assert_eq!(&text[binding.range.unwrap()], reference);
        if let Some((alias, _)) = reference.split_once('.') {
            assert_eq!(
                binding.digest.as_ref(),
                project.plan.provider_digests.get(alias)
            );
            assert_eq!(
                json!(binding.settings),
                report["plan"]["processes"][process]["steps"][step]["settings"]
            );
        } else {
            assert!(binding.digest.is_none());
        }
    }
}

#[test]
fn edges_keep_their_own_scope_and_an_unknown_point_cannot_inherit_it() {
    let files = load(DECISION).unwrap().sources().clone();
    let edge = navigate(files.clone(), "decision", "supported").unwrap();
    assert!(edge.complete && edge.edge && edge.binding.is_none());
    assert!(edge.eligible_inputs.is_empty());
    assert!(edge.available.iter().any(|k| k == "company.businessName"));
    assert!(!edge.available.iter().any(|k| k == "review.status"));
    assert_eq!(
        navigate(files, "other", "supported").unwrap_err(),
        ["flow.inspect.point"]
    );
}

#[test]
fn authority_and_scope_do_not_follow_a_matching_type_or_spelling() {
    let mut files = load(LIBRARY).unwrap().sources().clone();
    let answer = navigate(files.clone(), "hours", "request").unwrap();
    assert!(answer.available.iter().any(|k| k == "start.postcode"));
    assert_eq!(answer.eligible_inputs["areaCode"], ["lookup.areaCode"]);
    let binding = answer.binding.unwrap();
    assert_eq!(binding.version, "3");
    assert_eq!(binding.settings["version"], "2");
    let path = "processes/hours.bpmn";
    let changed = std::str::from_utf8(&files[path])
        .unwrap()
        .replace("lookup.areaCode", "start.postcode");
    files.insert(path.into(), changed.into_bytes());
    let refusal = navigate(files, "hours", "request").unwrap_err();
    assert!(refusal.iter().any(|code| code == "flow.mapping.origin"));
}

#[test]
fn inspection_does_not_simulate_an_example_or_return_its_values() {
    let project = load(LIBRARY).unwrap();
    let mut files = project.sources().clone();
    let path = "examples/enquiry.json";
    let changed = std::str::from_utf8(&files[path])
        .unwrap()
        .replace("09:00-17:00", "synthetic-marker")
        .replace("\"end\": \"listed\"", "\"end\": \"wrong\"");
    files.insert(path.into(), changed.into_bytes());
    let answer = navigate(files, "hours", "request").unwrap();
    assert!(answer.complete && answer.blocker.is_none());
    assert!(!format!("{answer:?}").contains("synthetic-marker"));
}

#[test]
fn a_named_table_wins_over_the_generic_decide_activity() {
    let files = load(QUOTE)
        .unwrap()
        .sources()
        .iter()
        .map(|(name, source)| {
            (
                name.replace("fee_band", "decide"),
                std::str::from_utf8(source)
                    .unwrap()
                    .replace("fee_band", "decide")
                    .into_bytes(),
            )
        })
        .collect();
    let binding = navigate(files, "quote", "fee").unwrap().binding.unwrap();
    assert_eq!(binding.source, "decisions/decide.dmn");
    assert_eq!(binding.reference, "decide");
}

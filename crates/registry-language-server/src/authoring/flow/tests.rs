// SPDX-License-Identifier: Apache-2.0
use super::super::*;
use super::query;
use crate::yaml::SourceMap;

const FLOW: &str = include_str!("../../../../../products/flow/examples/decision/flow.yaml");
const BPMN: &str =
    include_str!("../../../../../products/flow/examples/decision/processes/service.bpmn");
const BREG: &str = include_str!(
    "../../../../../products/flow/examples/decision/contracts/providers/breg.licensing.json"
);
const OFFICE: &str = include_str!(
    "../../../../../products/flow/examples/decision/contracts/providers/casework.licensing.json"
);
const PROJECT: &str = "desk/flow.yaml";
const PROCESS: &str = "desk/processes/service.bpmn";
const REGISTER: &str = "desk/contracts/providers/breg.licensing.json";

fn capture(process: &str) -> Snapshot {
    Snapshot {
        selection: PROJECT.into(),
        basis: Basis::Editing,
        files: [
            (PROJECT, FLOW),
            (PROCESS, process),
            (REGISTER, BREG),
            ("desk/contracts/providers/casework.licensing.json", OFFICE),
            ("other/contracts/providers/breg.licensing.json", BREG),
        ]
        .into_iter()
        .map(|(path, body)| File::source(path.into(), body, 4))
        .collect(),
    }
}

fn cursor(file: &str, text: &str, needle: &str, operation: Operation) -> Request {
    let at = SourceMap::new(text).position(text.find(needle).unwrap());
    Request {
        protocol: "registry-authoring/v1".into(),
        scope: "test".into(),
        operation,
        expected_revision: None,
        required_capabilities: vec![],
        target: None,
        position: Some(Cursor {
            file: file.into(),
            line: at.line,
            character: at.character,
            version: 4,
        }),
    }
}

fn run(
    snapshot: &Snapshot,
    file: &str,
    text: &str,
    needle: &str,
    operation: Operation,
) -> Response {
    let request = cursor(file, text, needle, operation);
    let mut response = Response::new(&request, snapshot.basis, "test".into());
    query(&request, snapshot, &mut response).unwrap();
    response
}

#[test]
fn a_connection_does_not_admit_another_root_or_an_incompatible_export() {
    for mode in [
        "removed",
        "name-only",
        "wrong-version",
        "wrong-owner",
        "duplicate",
    ] {
        let mut snapshot = capture(BPMN);
        match mode {
            "removed" => snapshot.files.retain(|f| f.path != REGISTER),
            "name-only" => snapshot.files[2].role = Role::Asset,
            "wrong-version" => {
                snapshot.files[2] =
                    File::source(REGISTER.into(), &BREG.replace("v1alpha2", "v2"), 4)
            }
            "wrong-owner" => {
                snapshot.files[2] = File::source(
                    REGISTER.into(),
                    &BREG.replace("breg.licensing", "breg.other"),
                    4,
                )
            }
            _ => {
                snapshot.files[2] = File::source(
                    REGISTER.into(),
                    &BREG.replacen('{', r#"{"kind":"FlowProvider","#, 1),
                    4,
                )
            }
        }
        let result = run(
            &snapshot,
            PROCESS,
            BPMN,
            "register.read",
            Operation::Definition,
        );
        assert!(
            result.locations.is_empty() && result.target.is_none(),
            "{mode}"
        );
        assert_eq!(result.coverage.status, Status::Unavailable);
        assert!(!result.coverage.reasons.is_empty());
        assert!(!result.coverage.reasons.join(" ").contains("breg.other"));
        let diagnostics = run(
            &snapshot,
            PROJECT,
            FLOW,
            "breg.licensing",
            Operation::Diagnostics,
        );
        assert!(diagnostics
            .diagnostics
            .iter()
            .any(|d| d.file == PROJECT && d.code.is_none()));
    }
}

#[test]
fn navigate_to_the_exact_operation_key_and_back_without_claiming_eligibility() {
    let text = BPMN
        .replace('\n', "\r\n")
        .replace("<flow:call ref=", "<!-- 🌤 --> <flow:call ref=");
    let snapshot = capture(&text);
    let result = run(
        &snapshot,
        PROCESS,
        &text,
        "register.read",
        Operation::Definition,
    );
    assert_eq!(result.locations.len(), 1);
    let location = &result.locations[0];
    let start = BREG.find("\"read\": [").unwrap() + 1;
    assert_eq!(location.file, REGISTER);
    assert_eq!(location.range, SourceMap::new(BREG).range(start, start + 4));
    assert_eq!(location.target.kind, "operation");
    assert_eq!(location.target.key, "read");
    assert_eq!(location.target.container.as_deref(), Some("breg.licensing"));
    assert!(result
        .facts
        .iter()
        .any(|fact| fact["version"] == "1" && fact["provider"] == "breg.licensing"));
    let uses = run(
        &snapshot,
        REGISTER,
        BREG,
        "read\": [",
        Operation::References,
    );
    assert_eq!(uses.locations.len(), 2);
    for (usage, (offset, name)) in uses
        .locations
        .iter()
        .zip(text.match_indices("register.read"))
    {
        assert_eq!(usage.file, PROCESS);
        assert_eq!(
            usage.range,
            SourceMap::new(&text).range(offset, offset + name.len())
        );
    }
    let alias = run(
        &snapshot,
        PROJECT,
        FLOW,
        "breg.licensing",
        Operation::Definition,
    );
    assert_eq!(alias.locations[0].file, REGISTER);
    assert_eq!(alias.locations[0].target.kind, "provider");
    let mapping = run(
        &snapshot,
        PROCESS,
        &text,
        "read.businessId",
        Operation::Completion,
    );
    assert_eq!(mapping.coverage.status, Status::Unavailable);
    assert!(mapping.completions.is_empty());
    assert!(!mapping.coverage.reasons.is_empty());
}

#[test]
fn standalone_decisions_resolve_to_their_dmn_id() {
    let manifest = include_str!("../../../../../products/flow/examples/quote/flow.yaml");
    let process = include_str!("../../../../../products/flow/examples/quote/processes/quote.bpmn");
    let table = include_str!("../../../../../products/flow/examples/quote/decisions/fee_band.dmn");
    let source = "processes/quote.bpmn";
    let destination = "decisions/fee_band.dmn";
    let snapshot = Snapshot {
        selection: "flow.yaml".into(),
        basis: Basis::Saved,
        files: [
            ("flow.yaml", manifest),
            (source, process),
            (destination, table),
        ]
        .into_iter()
        .map(|(path, body)| File::source(path.into(), body, 4))
        .collect(),
    };
    let result = run(&snapshot, source, process, "fee_band", Operation::Hover);
    let def = &result.locations[0];
    let offset = table.find("fee_band").unwrap();
    assert_eq!(def.file, destination);
    assert_eq!(def.range, SourceMap::new(table).range(offset, offset + 8));
    assert_eq!(def.target.kind, "decision");
    assert_eq!(def.target.key, "fee_band");
}

#[test]
fn unrelated_attributes_unsupported_namespaces_and_dtds_produce_no_steps() {
    for text in [
        BPMN.replace("urn:registry:flow:1", "urn:unrelated"),
        BPMN.replace("ref=\"register.read\"", "name=\"register.read\""),
        BPMN.replace("id=\"decision\"", "id=\"other\""),
        format!("<!DOCTYPE definitions>{BPMN}"),
    ] {
        let result = run(
            &capture(&text),
            PROCESS,
            &text,
            "register.read",
            Operation::Definition,
        );
        assert!(result.locations.is_empty());
        assert_ne!(result.coverage.status, Status::Complete);
    }
}

#[test]
fn a_local_decision_does_not_shadow_a_connection_alias() {
    let mut snapshot = capture(BPMN);
    let table = include_str!("../../../../../products/flow/examples/quote/decisions/fee_band.dmn")
        .replace("fee_band", "register");
    let manifest = format!("{FLOW}decisions: [decisions/register.dmn]\n");
    snapshot.files[0] = File::source(PROJECT.into(), &manifest, 4);
    snapshot.files.push(File::source(
        "desk/decisions/register.dmn".into(),
        &table,
        4,
    ));
    let result = run(
        &snapshot,
        PROCESS,
        BPMN,
        "register.read",
        Operation::Definition,
    );
    assert_eq!(result.locations.len(), 1);
    assert_eq!(result.locations[0].file, REGISTER);
}

#[test]
fn flow_round_hover_requires_a_v1alpha2_merge_and_both_attributes() {
    let gateway = r#"<exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="limit"/>"#;
    let text = BPMN.replace("</process>", &format!("{gateway}</process>"));
    let hover = |text: &str, profile: &str, needle: &str| {
        let mut snapshot = capture(text);
        snapshot.files[0] = File::source(PROJECT.into(), &FLOW.replace("v1alpha2", profile), 4);
        run(&snapshot, PROCESS, text, needle, Operation::Hover)
    };
    for needle in ["again", "3\" flow:exhausted", "limit"] {
        let result = hover(&text, "v1alpha2", needle);
        assert_eq!(result.coverage.status, Status::Partial);
        let fact = &result.facts[0];
        assert_eq!(fact["kind"], "flow-round");
        assert_eq!(fact["process"], "decision");
        assert_eq!(fact["step"], "again");
        assert_eq!(fact["maximumRounds"], 3);
        assert_eq!(fact["exhausted"], "limit");
    }
    assert!(hover(&text, "v1alpha1", "again").facts.is_empty());
    for invalid in [
        text.replace("flow:exhausted", "exhausted"),
        text.replace("flow:maximumRounds", "maximumRounds"),
        text.replace("exclusiveGateway", "parallelGateway"),
        text.replace("maximumRounds=\"3\"", "maximumRounds=\"1\""),
    ] {
        assert!(hover(&invalid, "v1alpha2", "again").facts.is_empty());
    }
}

#[test]
fn a_mapping_has_a_point_for_the_owner_but_makes_no_eligibility_claim() {
    let result = run(
        &capture(BPMN),
        PROCESS,
        BPMN,
        "read.businessId",
        Operation::Hover,
    );
    assert!(result.locations.is_empty() && result.completions.is_empty());
    assert_eq!(result.coverage.status, Status::Partial);
    let fact = &result.facts[0];
    assert_eq!(fact["kind"], "flow-input");
    assert_eq!(fact["process"], "decision");
    assert_eq!(fact["step"], "company");
    assert_eq!(fact["input"], "business");
    assert!(fact.get("eligibleInputs").is_none());
}

#[test]
fn a_broken_variant_cannot_stand_in_for_an_operation() {
    for variants in [
        serde_json::json!([null]),
        serde_json::json!([{}]),
        serde_json::json!([]),
    ] {
        let mut snapshot = capture(BPMN);
        let mut contract: serde_json::Value = serde_json::from_str(BREG).unwrap();
        contract["operations"]["read"] = variants;
        snapshot.files[2] = File::source(REGISTER.into(), &contract.to_string(), 4);
        let result = run(
            &snapshot,
            PROCESS,
            BPMN,
            "register.read",
            Operation::Definition,
        );
        assert_eq!(result.coverage.status, Status::Unavailable);
        assert!(result.locations.is_empty() && result.target.is_none());
    }
}

#[test]
fn an_existing_stale_or_ambiguous_result_cannot_be_promoted_to_a_link() {
    let snapshot = capture(BPMN);
    let request = cursor(PROCESS, BPMN, "register.read", Operation::Definition);
    for status in [Status::Stale, Status::Ambiguous, Status::Unavailable] {
        let mut result = Response::new(&request, snapshot.basis, "test".into());
        result.coverage.status = status;
        query(&request, &snapshot, &mut result).unwrap();
        assert_eq!(result.coverage.status, status);
        assert!(result.locations.is_empty() && result.facts.is_empty() && result.target.is_none());
    }
}

#[test]
fn library_hours_keeps_the_export_revision_separate_from_the_call_setting() {
    let manifest =
        include_str!("../../../../registry-flowctl/tests/fixtures/library-hours/flow.yaml");
    let bpmn = include_str!(
        "../../../../registry-flowctl/tests/fixtures/library-hours/processes/hours.bpmn"
    );
    let contract = include_str!("../../../../registry-flowctl/tests/fixtures/library-hours/contracts/providers/library.directory.json");
    let process = "processes/hours.bpmn";
    let provider = "contracts/providers/library.directory.json";
    let snapshot = Snapshot {
        selection: "flow.yaml".into(),
        basis: Basis::Editing,
        files: [
            ("flow.yaml", manifest),
            (process, bpmn),
            (provider, contract),
        ]
        .into_iter()
        .map(|(path, body)| File::source(path.into(), body, 4))
        .collect(),
    };
    let result = run(
        &snapshot,
        process,
        bpmn,
        "library.hours",
        Operation::Definition,
    );
    assert_eq!(result.locations[0].file, provider);
    assert_eq!(result.facts[0]["version"], "3");
    assert_eq!(result.facts[0]["provider"], "library.directory");
    let point = run(
        &snapshot,
        process,
        bpmn,
        "lookup.areaCode",
        Operation::Hover,
    );
    assert_eq!(point.facts[0]["step"], "request");
    assert_eq!(point.facts[0]["input"], "areaCode");
}

#[test]
fn one_operation_is_found_among_many_complete_providers() {
    let mut snapshot = capture(BPMN);
    let mut contract: serde_json::Value = serde_json::from_str(BREG).unwrap();
    // Each provider exports the 512 operations Flow accepts in one contract.
    contract["operations"] = (0..512)
        .map(|n| {
            (
                format!("read-{n:03}"),
                serde_json::json!([{"activity":"read"}]),
            )
        })
        .collect::<serde_json::Map<_, _>>()
        .into();
    let mut connections = String::from("connections:\n");
    for n in 0..20 {
        contract["provider"] = serde_json::json!(format!("breg.a{n}"));
        connections.push_str(&format!("  a{n}: breg.a{n}\n"));
        snapshot.files.push(File::source(
            format!("desk/contracts/providers/breg.a{n}.json"),
            &contract.to_string(),
            4,
        ));
    }
    let manifest = FLOW.replace("connections:\n", &connections);
    snapshot.files[0] = File::source(PROJECT.into(), &manifest, 4);
    let result = run(
        &snapshot,
        PROCESS,
        BPMN,
        "register.read",
        Operation::Definition,
    );
    assert_eq!(result.locations.len(), 1, "{:?}", result.coverage);
    assert_eq!(result.locations[0].file, REGISTER);
    let all = run(
        &snapshot,
        PROCESS,
        BPMN,
        "register.read",
        Operation::Diagnostics,
    );
    assert!(all.diagnostics.is_empty(), "{:?}", all.diagnostics);
}

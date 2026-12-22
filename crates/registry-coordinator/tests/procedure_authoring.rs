// SPDX-License-Identifier: Apache-2.0
//! Starting a procedure must not require an existing workflow, diagram or examples.
use serde_json::Value;
use std::{fs, process::Command};

fn installation() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/journey-office")
}

fn repinned(edited: String) -> Value {
    use sha2::{Digest, Sha256};
    let original = installation();
    let root = tempfile::tempdir().unwrap();
    let pack = root.path().join("packs/district");
    fs::create_dir_all(&pack).unwrap();
    fs::write(pack.join("service.yaml"), &edited).unwrap();
    let mut changed = edited;
    for name in ["packs/district/pack.yaml", "dependencies.yaml"] {
        let text = fs::read_to_string(original.join(name)).unwrap();
        let (prefix, _) = text.rsplit_once("sha256:").unwrap();
        changed = format!("{prefix}sha256:{}\n", hex::encode(Sha256::digest(changed)));
        fs::write(root.path().join(name), &changed).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "author"])
        .arg(root.path())
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.success(), report["ok"].as_bool().unwrap());
    report
}

fn assert_envelope_mismatch(edited: String) {
    let report = repinned(edited);
    assert_eq!(
        report["ok"], false,
        "the planner offered a start that cannot be delivered"
    );
    assert!(report["activities"].is_null());
    assert_eq!(
        report["diagnostics"][0]["code"],
        "coordinator.pack.contract"
    );
    assert!(
        report["diagnostics"][0]["message"]
            .as_str()
            .is_some_and(|text| text.contains("envelope")),
        "{report}"
    );
}

#[test]
fn envelope_requires_a_positive_revision_of_the_selected_subject() {
    let service = fs::read_to_string(installation().join("packs/district/service.yaml")).unwrap();
    let revision = |schema: &str| {
        service.replace(
            "            recordReference:",
            &format!("            recordRevision: {schema}\n            recordReference:"),
        )
    };
    assert_eq!(repinned(revision("{enum: [-1, 1]}"))["ok"], true);
    assert_eq!(repinned(revision("{const: 1.0}"))["ok"], true);
    assert_envelope_mismatch(revision("{const: 0.5}"));
    assert_envelope_mismatch(revision("{const: 9223372036854775808}"));
    assert_envelope_mismatch(revision("{const: 0}"));
    assert_envelope_mismatch(revision("{enum: [-1, 0]}").replace("record", "proposal"));
    assert_envelope_mismatch(service.replace(
        "required: [recordReference]",
        "required: [recordReference]\n          additionalProperties: {const: -1}",
    ));
}

#[test]
fn envelope_source_is_a_resource_uri_independent_of_the_alias() {
    let service = fs::read_to_string(installation().join("packs/district/service.yaml")).unwrap();
    let source = |schema: &str| {
        service.replace(
            "        subject:",
            &format!("        source: {schema}\n        subject:"),
        )
    };
    assert_eq!(
        repinned(source("{enum: [relative, 'urn:example:district']}"))["ok"],
        true
    );
    assert_envelope_mismatch(source("{const: district}"));
    assert_envelope_mismatch(source("{enum: [relative, /relative]}"));
}

#[test]
fn envelope_parent_is_present_exactly_on_nonzero_hops_within_the_ceiling() {
    let service = fs::read_to_string(installation().join("packs/district/service.yaml")).unwrap();
    let cause = |schema: &str| {
        service.replace(
            "        subject:",
            &format!("        causation: {schema}\n        subject:"),
        )
    };
    let ceiling = registry_platform_hooks::HOP_CEILING;
    let child = |hop| {
        cause(&format!(
            "{{required: [parent], properties: {{hop: {{const: {hop}}}}}}}"
        ))
    };
    assert_eq!(repinned(child(ceiling))["ok"], true);
    assert_envelope_mismatch(child(0));
    assert_envelope_mismatch(child(ceiling + 1));
    assert_envelope_mismatch(cause("{properties: {parent: false, hop: {enum: [1, 2]}}}"));
}

fn accession_service(service: &str) -> String {
    service
        .replace("required: [subject, data]", "required: [subject]")
        .replace(
            "        data: {type: object, additionalProperties: false}\n",
            "",
        )
        .replace("subject", "data")
        .replace("recordReference", "accession")
}

#[test]
fn envelope_defers_pattern_properties_on_an_unmapped_subject() {
    let service = fs::read_to_string(installation().join("packs/district/service.yaml")).unwrap();
    let edited = accession_service(&service)
        .replace("        data:", "        subject: {patternProperties: {'^record': true}, additionalProperties: false}\n        data:");
    let report = repinned(edited);
    assert_eq!(report["ok"], true, "{report}");
}

#[test]
fn the_start_must_be_possible_on_a_record_or_proposal_envelope() {
    let service = fs::read_to_string(installation().join("packs/district/service.yaml")).unwrap();
    let data = accession_service(&service);
    for allowed in [
        data.clone(),
        service.replace("recordReference", "proposalReference"),
        service
            .replace("subject", "causation")
            .replace("recordReference", "parent"),
    ] {
        let report = repinned(allowed);
        assert_eq!(report["ok"], true, "{report}");
        assert_eq!(report["starts"].as_array().unwrap().len(), 3);
    }
    for impossible in [
        data.replace(
            "required: [data]\n      properties:\n        data:\n          type: object\n          required: [accession]\n          properties:\n            accession:",
            "required: [accession]\n      properties:\n        accession:",
        ).replace("/data/accession", "/accession"),
        service.replace("recordReference", "releaseReference"),
        service.replace("recordReference", "recordRevision"),
        service.replace("subject", "causation"),
        service.replace("        subject:", "        type: {const: other-event}\n        subject:"),
        service.replace("        subject:", "        dataschema: {const: 'urn:other'}\n        subject:"),
        service.replace("required: [subject, data]", "required: [subject, data]\n      additionalProperties: false"),
        service.replace("required: [subject, data]", "required: [subject, data]\n      additionalProperties: {enum: [other]}"),
        service.replace("required: [subject, data]", "required: [subject, data]\n      additionalProperties: {not: {const: application-submitted-v1}}"),
        service.replace("required: [subject, data]", "required: [subject, data]\n      additionalProperties: {not: {const: 'urn:example:district:application-submitted:v1'}}"),
        service.replace("required: [subject, data]\n      properties:", "required: [subject, data]\n      if: {}\n      then: {required: [other]}\n      properties:\n        other: {type: string}"),
        service.replace("required: [recordReference]\n          properties:", "required: [recordReference]\n          if: {}\n          then: {required: [other]}\n          properties:\n            other: {type: string}"),
        service.replace("required: [recordReference]", "required: [recordReference]\n          additionalProperties: false"),
        service.replace("required: [subject, data]\n      properties:", "required: [subject, data, other]\n      properties:\n        other: {type: string}"),
    ] {
        assert_envelope_mismatch(impossible);
    }
}

#[test]
fn invalid_information_never_unlocks_a_later_activity_even_when_repinned() {
    let service = fs::read_to_string(installation().join("packs/district/service.yaml")).unwrap();
    let names: Vec<_> = (0..64).map(|i| format!("field{i}")).collect();
    let properties = names
        .iter()
        .map(|name| format!("      {name}: {{type: string, minLength: 1, maxLength: 64}}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mappings = names
        .iter()
        .map(|name| format!("        {name}: {{type: input, path: /subject/recordReference}}"))
        .collect::<Vec<_>>()
        .join("\n");
    let oversized = service
        .replacen(
            "required: [application]\n    properties:",
            &format!(
                "required: [application, {}]\n    properties:\n{properties}",
                names.join(", ")
            ),
            1,
        )
        .replacen(
            "        application: {type: input",
            &format!("{mappings}\n        application: {{type: input"),
            1,
        );
    let ref_mismatch = service
        .replacen(
            "  application-reference:\n",
            "  application-reference:\n    $defs: {ref: {type: string}}\n",
            1,
        )
        .replacen(
            "    event:\n",
            "    event:\n      $defs: {ref: {type: integer}}\n",
            1,
        )
        .replacen(
            "application: {type: string, minLength: 1, maxLength: 64}",
            "application: {$ref: '#/$defs/ref'}",
            1,
        )
        .replacen(
            "recordReference: {type: string, minLength: 1, maxLength: 64}",
            "recordReference: {$ref: '#/$defs/ref'}",
            1,
        );
    let implicit_fields = service.replace(
        "required: [route, stop, planRevision]",
        "allOf: [{required: [route, stop, planRevision]}]",
    );
    let long_label = format!("label: {}", "x".repeat(513));
    for (before, after) in [
        ("label: Application submitted", "label: ' '"),
        ("label: Check whether the stop is served", "label: ''"),
        ("label: Find the selected journey", long_label.as_str()),
        (service.as_str(), ref_mismatch.as_str()),
        (service.as_str(), implicit_fields.as_str()),
        (
            "          required: [state, application]",
            "          required: [state, application]\n          allOf: [{properties: {state: {const: incomplete}}}]",
        ),
        (
            "          then: {required: [journey]}",
            "          then: {required: [journey], properties: {state: {const: incomplete}}}",
        ),
        (
            "required: [application]\n    properties:",
            "required: [application]\n    minProperties: 2\n    properties:\n      revision: {type: string}",
        ),
        (
            "[selected, incomplete]",
            "[selected, needs-review, needs_review]",
        ),
        (service.as_str(), oversized.as_str()),
        ("path: stops/assessment", "path: /admin"),
        ("path: stops/assessment", "path: stops/../assessment"),
        ("path: stops/assessment", "path: stops/assessment?extra=key"),
        ("path: stops/assessment", "path: 'stops/{application}'"),
        ("route: {slot: selection, field: route}", "route: {slot: request, field: application}"),
        ("route: {slot: selection, field: route}", "route: {slot: selection, field: application}"),
        ("route: {slot: selection, field: route}", "route: {slot: selection, field: stop}"),
        ("route: {slot: selection, field: route}", "route: {slot: selection, field: route, literal: test}"),
        ("route: {slot: selection, field: route}", "_route: {slot: selection, field: route}"),
        ("required: [route, stop, planRevision]", "required: [stop, planRevision]"),
        ("      stop: {type: string}", "      stop: {type: integer}"),
        ("pendingResult: pending", "pendingResult: unknown"),
        ("withheld, pending]", "pending-at-limit, pending]"),
        ("withheld, pending]", "pending_at_limit, pending]"),
        ("          then: {required: [journey]}\n", ""),
        (
            "      stop: {type: string}",
            "      stop: {type: string, typeRef: unknown}",
        ),
        (
            "intervalSeconds: 21600",
            "interpret: missing-function\n        intervalSeconds: 21600",
        ),
        (
            "types:\n",
            "types:\n  application_reference: {type: string}\n",
        ),
        (
            "type: object\n          required: [recordReference]",
            "type: string\n          required: [recordReference]",
        ),
        (
            "type: string, enum: [selected, incomplete]",
            "type: integer, enum: [selected, incomplete]",
        ),
        (
            "type: string, enum: [selected, incomplete]",
            "type: string, const: incomplete, enum: [selected, incomplete]",
        ),
        (
            "type: object\n      required: [status, body]",
            "type: bogus\n      required: [status, body]",
        ),
        ("[status, body]", "[body]"),
        ("status: {type: integer, const: 200}", "status: {type: integer, const: 403}"),
        ("status: {type: integer, const: 200}", "status: {type: integer, const: 204}"),
        ("status: {type: integer, const: 200}", "status: {type: integer, const: 205}"),
        ("status: {type: integer, const: 200}", "status: {type: integer, const: 200, minimum: 400}"),
        ("status: {type: integer, const: 200}", "status: {type: integer}"),
        ("decision: /body/state", "decision: /status"),
    ] {
        let edited = if before.contains("stop:") {
            service.replace(before, after)
        } else {
            service.replacen(before, after, 1)
        };
        assert_ne!(edited, service);
        let report = repinned(edited);
        assert_eq!(report["ok"], false, "{after}");
        assert!(report["activities"].is_null());
        assert!(!report["diagnostics"].as_array().unwrap().is_empty());
    }
}

fn describe(args: &[&str]) -> Value {
    let root = installation();
    for name in ["workflow.yaml", "procedure.bpmn", "fixtures"] {
        assert!(!root.join(name).exists());
    }
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "author"])
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.success(), report["ok"].as_bool().unwrap());
    report
}

#[test]
fn choosing_a_source_changes_the_available_work_before_there_is_a_graph() {
    let empty = describe(&[]);
    assert_eq!(empty["starts"].as_array().unwrap().len(), 3);
    assert_eq!(empty["starts"][0]["label"], "Application received");
    assert_eq!(empty["starts"][1]["label"], "Pupil registered");
    assert_eq!(empty["starts"][2]["label"], "Application submitted");
    let selection = |report: &Value| {
        report["activities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == "district.selection")
            .unwrap()
            .clone()
    };
    assert_eq!(
        selection(&empty)["missing"],
        serde_json::json!(["application-reference"])
    );
    let submitted = describe(&["--start", "district.submitted"]);
    assert_eq!(selection(&submitted)["missing"], serde_json::json!([]));
    let received = describe(&["--start", "district.received"]);
    assert_eq!(selection(&received), selection(&submitted));
    let pupil = describe(&["--start", "district.registered"]);
    assert_eq!(selection(&pupil)["missing"], selection(&empty)["missing"]);
    let unknown = describe(&["--start", "district.unknown"]);
    assert_eq!(unknown["ok"], false);
    assert!(unknown["activities"].is_null());
}

#[test]
fn the_report_requires_the_selected_exit_and_cannot_use_a_pupil_reference() {
    let after = |start: &str, exit: &str| describe(&["--start", start, "--after", exit]);
    let selected = after("district.submitted", "district.selection=selected");
    assert_eq!(selected["activities"][0]["id"], "district.assessment");
    assert_eq!(selected["activities"][0]["missing"], serde_json::json!([]));
    let incomplete = after("district.submitted", "district.selection=incomplete");
    assert_eq!(
        incomplete["activities"][0]["missing"],
        serde_json::json!(["journey-selection"])
    );
    for (start, exit) in [
        ("district.registered", "district.selection=selected"),
        ("district.submitted", "district.selection=unknown"),
        ("district.submitted", "district.assessment=served"),
    ] {
        assert_eq!(after(start, exit)["ok"], false, "{start} {exit}");
    }
}

#[test]
fn an_empty_installation_can_be_described_without_writing_a_project() {
    let root = tempfile::tempdir().unwrap();
    let command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "author"])
        .arg(root.path())
        .output()
        .unwrap();
    assert!(
        command.status.success(),
        "offline authoring unavailable: {}",
        String::from_utf8_lossy(&command.stderr)
    );
    let report: Value = serde_json::from_slice(&command.stdout).unwrap();
    assert_eq!(report["command"], "author");
    assert_eq!(report["capability"], "procedure-authoring/v1");
    assert_eq!(report["starts"], serde_json::json!([]));
    assert_eq!(report["activities"], serde_json::json!([]));
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

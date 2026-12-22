// SPDX-License-Identifier: Apache-2.0
use registry_coordinator::scenarios::{self, Reply};
use serde_json::json;

fn source(reply: &str, extra_expect: &str) -> String {
    format!(
        "apiVersion: {}\nkind: {}\nid: one-case\nadmittedAt: '2026-10-09T09:00:00Z'\ninput: {{nested: [null, {{optional: null}}]}}\nreplies:\n  call-one:\n  - {reply}\nexpect:\n  path: [call-one]\n  state: uncertain\n{extra_expect}",
        scenarios::API_VERSION, scenarios::KIND
    )
}

#[test]
fn authored_scenarios_decode_tagged_replies_and_preserve_foreign_nulls() {
    let document = scenarios::decode(
        &source(
            "{type: success, value: {nested: [null]}}",
            "  output: null\n",
        ),
        "fixture.yaml",
    )
    .unwrap();
    let case = &document.cases[0];
    assert_eq!(case.input, json!({"nested": [null, {"optional": null}]}));
    assert!(
        matches!(&case.replies["call-one"][0], Reply::Success {success} if success == &json!({"nested": [null]}))
    );
    assert_eq!(case.expect.output, Some(serde_json::Value::Null));
    assert!(case.expect.skip_outcome_check);

    for reply in [
        "{type: retryable, code: transport-unavailable}",
        "{type: refused, code: credential-refused}",
        "{type: declared-refusal, refusalCode: eligibility-not-met}",
        "{type: uncertain, code: transport-uncertain}",
        "{type: receipt-expired}",
    ] {
        scenarios::decode(&source(reply, "  outcome: {type: none}\n"), "fixture.yaml").unwrap();
    }

    let document = scenarios::decode(
        &source(
            "{type: declared-refusal, refusalCode: eligibility-not-met}",
            "",
        ),
        "fixture.yaml",
    )
    .unwrap();
    assert!(matches!(
        &document.cases[0].replies["call-one"][0],
        Reply::DeclaredRefusal { declared_refusal }
            if declared_refusal == "eligibility-not-met"
    ));
}

#[test]
fn declared_refusal_codes_are_nonempty_bounded_and_free_of_controls() {
    for (reply, code) in [
        (
            "{type: declared-refusal, refusalCode: ''}".to_owned(),
            "config.invalid-value",
        ),
        (
            format!(
                "{{type: declared-refusal, refusalCode: {}}}",
                "x".repeat(129)
            ),
            "config.invalid-value",
        ),
        (
            r#"{type: declared-refusal, refusalCode: "bad\u007fcode"}"#.to_owned(),
            "yaml.control-character",
        ),
    ] {
        let error = scenarios::decode(&source(&reply, ""), "fixture.yaml")
            .err()
            .expect("must refuse an invalid declared refusal code");
        let finding = error
            .diagnostics
            .iter()
            .find(|finding| finding.code == code)
            .unwrap_or_else(|| panic!("{error}"));
        assert_eq!(finding.path, "/replies/call-one/0/refusalCode");
        assert!(!error.to_string().contains(&reply));
    }
}

#[test]
fn authored_outcome_omission_and_explicit_absence_are_distinct() {
    let omitted =
        scenarios::decode(&source("{type: receipt-expired}", ""), "fixture.yaml").unwrap();
    let absent = scenarios::decode(
        &source("{type: receipt-expired}", "  outcome: {type: none}\n"),
        "fixture.yaml",
    )
    .unwrap();
    let named = scenarios::decode(
        &source(
            "{type: receipt-expired}",
            "  outcome: {type: named, value: accepted}\n",
        ),
        "fixture.yaml",
    )
    .unwrap();
    assert!(omitted.cases[0].expect.skip_outcome_check);
    assert!(!absent.cases[0].expect.skip_outcome_check);
    assert!(absent.cases[0].expect.outcome.is_none());
    assert!(!named.cases[0].expect.skip_outcome_check);
    assert_eq!(named.cases[0].expect.outcome.as_deref(), Some("accepted"));
}

#[test]
fn authored_scenarios_refuse_untyped_replies_unknown_members_and_substitution() {
    for (text, code, pointer) in [
        (
            source("{success: {}}", ""),
            "config.missing-key",
            "/replies/call-one/0",
        ),
        (
            source("{type: receipt-expired, receiptExpired: true}", ""),
            "config.unknown-key",
            "/replies/call-one/0/receiptExpired",
        ),
        (
            source("{type: success, value: {nested: '${PRIVATE_VALUE}'}}", ""),
            "config.substitution-not-allowed",
            "/replies/call-one/0/value/nested",
        ),
        (
            source("{type: receipt-expired}", "")
                .replace("path: [call-one]", "path: [call-one, call-one]"),
            "config.duplicate-item",
            "/expect/path/1",
        ),
        (
            source("{type: receipt-expired}", "  outcome: null\n"),
            "config.null-value",
            "/expect/outcome",
        ),
        (
            source("{type: receipt-expired}", "").replace("id: one-case", "id: Invalid"),
            "config.invalid-value",
            "/id",
        ),
        (
            source("{type: receipt-expired}", "").replace("call-one:", "Invalid:"),
            "config.invalid-value",
            "/replies/Invalid",
        ),
    ] {
        let error = scenarios::decode(&text, "private-fixture.yaml")
            .err()
            .expect("must refuse");
        let finding = error
            .diagnostics
            .iter()
            .find(|finding| finding.code == code)
            .unwrap_or_else(|| panic!("{error}"));
        assert_eq!(finding.path, pointer);
        let place = finding.source.as_ref().unwrap();
        assert_eq!(place.file, "private-fixture.yaml");
        assert!(place.line.is_some());
        assert!(!error.to_string().contains("PRIVATE_VALUE"));
    }
}

#[test]
fn authored_scenarios_refuse_aliases_duplicates_and_position_semantic_bounds() {
    for (text, code) in [
        (
            source("{type: success, value: &node {}}", ""),
            "yaml.anchor",
        ),
        (
            source("{type: success, value: {a: null, a: 1}}", ""),
            "yaml.duplicate-key",
        ),
        (source("{type: success, value: !!map {}}", ""), "yaml.tag"),
        (
            source("{type: receipt-expired}", "  workflowElapsedSeconds: -1\n"),
            "config.out-of-range",
        ),
        (
            source("{type: receipt-expired}", "")
                .replace("'2026-10-09T09:00:00Z'", "not-a-timestamp"),
            "coordinator.scenarios.invalid-timestamp",
        ),
        (
            source("{type: receipt-expired}", "").replace("path: [call-one]", "path: []"),
            "coordinator.scenarios.invalid-length",
        ),
    ] {
        let error = scenarios::decode(&text, "fixture.yaml")
            .err()
            .expect("must refuse");
        assert!(
            error.diagnostics.iter().any(|finding| finding.code == code),
            "{error}"
        );
    }
    let root = tempfile::tempdir().unwrap();
    let text = source("{type: receipt-expired}", "");
    std::fs::write(root.path().join("a.yaml"), &text).unwrap();
    std::fs::write(root.path().join("b.yaml"), &text).unwrap();
    let error = scenarios::load(root.path())
        .err()
        .expect("duplicate ID across fixtures must refuse");
    assert!(error
        .diagnostics
        .iter()
        .any(|finding| finding.code == "config.duplicate-id" && finding.path == "/id"));
}

#[test]
fn authored_scenario_case_ids_refuse_separator_collisions_at_both_values() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first.yaml");
    let second = root.path().join("second.yaml");
    let text = source("{type: receipt-expired}", "");
    std::fs::write(&first, &text).unwrap();
    std::fs::write(&second, text.replace("one-case", "one_case")).unwrap();
    let error = scenarios::load(root.path())
        .err()
        .expect("separator-lookalike fixture IDs must refuse");
    let diagnostic = error
        .diagnostics
        .iter()
        .find(|finding| finding.code == "coordinator.scenarios.case-id-collision")
        .unwrap_or_else(|| panic!("missing case collision: {error}"));
    assert_eq!(diagnostic.path, "/id");
    let source = diagnostic.source.as_ref().expect("second ID is positioned");
    assert_eq!(source.file, second.display().to_string());
    assert!(source.line.is_some());
    assert!(source.column.is_some());
    assert_eq!(diagnostic.related.len(), 1);
    assert_eq!(diagnostic.related[0].path, "/id");
    assert_eq!(diagnostic.related[0].file, first.display().to_string());
    assert!(diagnostic.related[0].line.is_some());
    assert!(diagnostic.related[0].column.is_some());
}

#[cfg(feature = "schema")]
#[test]
fn fixture_paths_allow_review_revisits_and_still_require_step_ids() {
    let schema: serde_json::Value =
        serde_json::from_str(&scenarios::fixture_schema().unwrap()).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let mut case = registry_platform_yaml::Reader::new("fixture.yaml")
        .scan(include_bytes!(
            "../../../products/coordinator/examples/revise-application/fixtures/correct-twice.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    assert!(validator.is_valid(&case));
    case["expect"]["path"][0] = json!("Invalid Step");
    assert!(!validator.is_valid(&case));
}

#[cfg(feature = "schema")]
#[test]
fn scenario_schema_keeps_foreign_payloads_and_closed_tagged_forms() {
    let schema: serde_json::Value =
        serde_json::from_str(&scenarios::fixture_schema().unwrap()).unwrap();
    assert_eq!(
        schema["properties"]["apiVersion"]["const"],
        scenarios::API_VERSION
    );
    assert_eq!(schema["properties"]["kind"]["const"], scenarios::KIND);
    assert_eq!(schema["properties"]["input"]["x-registry-foreign"], "json");
    assert_eq!(
        schema["$defs"]["AuthoredExpectation"]["properties"]["output"]["x-registry-foreign"],
        "json"
    );
    assert_eq!(schema["properties"]["replies"]["maxProperties"], 64);
    assert_eq!(schema["properties"]["waits"]["maxProperties"], 64);
    assert_eq!(
        schema["$defs"]["AuthoredWait"]["oneOf"][0]["properties"]["value"]["x-registry-foreign"],
        "json"
    );
    assert_eq!(schema["$defs"]["DeclaredRefusalCode"]["minLength"], 1);
    assert_eq!(schema["$defs"]["DeclaredRefusalCode"]["maxLength"], 128);
    assert_eq!(
        schema["$defs"]["DeclaredRefusalCode"]["pattern"],
        "^[^\\u0000-\\u001F\\u007F-\\u009F]+$"
    );
    let refusal_code = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema["$defs"]["DeclaredRefusalCode"])
        .unwrap();
    assert!(refusal_code.is_valid(&json!("eligibility-not-met")));
    assert!(!refusal_code.is_valid(&json!("bad\u{85}code")));
    for tagged in ["AuthoredReply", "AuthoredWait"] {
        assert!(schema["$defs"][tagged]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .all(|variant| variant["additionalProperties"] == false
                && variant["properties"]["type"]["const"].is_string()));
    }
}

#[test]
fn scenario_file_uses_the_shared_capacity_without_relaxing_work_bounds() {
    // Comment padding changes file capacity only. It does not expand a payload,
    // graph, or synthetic reply list past its separate semantic bounds.
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("scenarios.yaml");
    let text = format!(
        "#{}\n{}",
        " harmless comment".repeat(17_000),
        source("{type: receipt-expired}", "")
    );
    assert!(text.len() > 262_144 && text.len() < 1_048_576);
    std::fs::write(&path, text).unwrap();
    let document = scenarios::load(&path).unwrap();
    assert_eq!(document.cases.len(), 1);
    assert!(matches!(
        &document.cases[0].replies["call-one"][0],
        Reply::ReceiptExpired {
            receipt_expired: true
        }
    ));
}

#[test]
fn scenario_file_encoding_refusal_comes_from_the_shared_reader() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("scenarios.yaml");
    std::fs::write(&path, b"\xff").unwrap();
    let error = scenarios::load(&path)
        .err()
        .expect("invalid UTF-8 must refuse");
    assert_eq!(error.code, "yaml.not-utf8");
    assert_eq!(
        error.diagnostics[0].source.as_ref().unwrap().file,
        path.display().to_string()
    );
}

#[test]
fn oversized_scenario_file_is_reported_by_the_shared_reader() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("scenarios.yaml");
    std::fs::write(
        &path,
        format!(
            "#{}\n{}",
            "x".repeat(1_048_576),
            source("{type: receipt-expired}", "")
        ),
    )
    .unwrap();
    let error = scenarios::load(&path).err().expect("oversized file");
    assert_eq!(error.code, "yaml.too-large");
    assert_eq!(
        error.diagnostics[0].source.as_ref().unwrap().file,
        path.display().to_string()
    );
}

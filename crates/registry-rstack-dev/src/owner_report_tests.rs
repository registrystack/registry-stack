// SPDX-License-Identifier: Apache-2.0

use super::*;

const CASEWORK: &str =
    include_str!("../../../products/casework/examples/formats/reports/check-report.json");
const BREG_IDENTITY_FACTS: &str =
    include_str!("../../../products/breg/examples/formats/identity-facts-report.json");

fn decode(bytes: &[u8], format: Format) -> Result<(), Box<Diagnostic>> {
    let (report, exit) = check_bytes("synthetic.json", bytes, format);
    if exit == 0 {
        Ok(())
    } else {
        Err(Box::new(
            report.into_diagnostics().into_iter().next().unwrap(),
        ))
    }
}

#[test]
fn casework_checks_resolved_branch_and_exact_numeric_tokens() {
    let report = |count: &str| {
        let value: Value = serde_json::from_str(CASEWORK).unwrap();
        let marker = "replace-count";
        let mut value = value;
        value["filesChecked"] = json!(marker);
        serde_json::to_string(&value)
            .unwrap()
            .replace(&format!("\"{marker}\""), count)
    };
    for count in ["0", &usize::MAX.to_string()] {
        assert!(decode(report(count).as_bytes(), Format::CaseworkReport).is_ok());
    }
    for count in ["-1", "1.0", "1e0"] {
        let error = decode(report(count).as_bytes(), Format::CaseworkReport).unwrap_err();
        assert_eq!(error.path, "/filesChecked");
    }
    assert!(decode(
        report("18446744073709551616").as_bytes(),
        Format::CaseworkReport
    )
    .is_err());
    let mut check: Value = serde_json::from_str(CASEWORK).unwrap();
    check["status"] = json!("domain-refusal");
    assert!(decode(&serde_json::to_vec(&check).unwrap(), Format::CaseworkReport).is_err());
    check["status"] = json!("complete");
    check["unexpected"] = json!(true);
    assert!(decode(&serde_json::to_vec(&check).unwrap(), Format::CaseworkReport).is_err());
    check.as_object_mut().unwrap().remove("unexpected");
    check["command"] = json!("package");
    assert!(decode(&serde_json::to_vec(&check).unwrap(), Format::CaseworkReport).is_err());
}

#[test]
fn casework_native_u32_counts_use_the_selected_command_branch() {
    let mut report = json!({
        "ok": true, "command": "generate-identity-facts", "status": "complete",
        "apiVersion": "id.registrystack.org/formats/casework/report/v1",
        "kind": "CaseworkReport", "version": "synthetic", "diagnostics": [],
        "output": "synthetic.json", "product": "casework",
        "claims": u32::MAX, "accessProfiles": 0, "assertionIssuers": 0,
    });
    let decode =
        |report: &Value| decode(&serde_json::to_vec(report).unwrap(), Format::CaseworkReport);
    assert!(decode(&report).is_ok());
    report["claims"] = json!(u64::from(u32::MAX) + 1);
    assert_eq!(decode(&report).unwrap_err().path, "/claims");
}

#[test]
fn breg_reads_only_completed_identity_facts_report_structure() {
    let format = Format::BregIdentityFactsReport;
    let mut report: Value = serde_json::from_str(BREG_IDENTITY_FACTS).unwrap();
    report["artifacts"][0]["path"] = json!("never-open-this/identity-facts.yaml");
    let check = |value: &Value| decode(&serde_json::to_vec(value).unwrap(), format);
    assert!(check(&report).is_ok());

    for (pointer, value) in [
        ("/command", json!("explain")),
        ("/status", json!("domain-refusal")),
        ("/artifacts/0/sha256", json!("synthetic-private-digest")),
        ("/artifacts/0/byteLength", json!(0)),
        ("/explanation/identityFacts/claims", json!(65)),
    ] {
        let mut refused = report.clone();
        *refused.pointer_mut(pointer).unwrap() = value;
        let issue = check(&refused).unwrap_err();
        assert_eq!(issue.path, pointer);
        assert!(!issue.message.contains("synthetic-private-digest"));
        assert!(issue.source.unwrap().column.is_some());
    }

    let mut wrong_kind = report;
    wrong_kind["kind"] = json!("PlatformIdentityFacts");
    let issue = check(&wrong_kind).unwrap_err();
    assert_eq!(issue.path, "/kind");
    assert!(issue.message.contains("BRegCtlReport"));
    assert!(decode(BREG_IDENTITY_FACTS.as_bytes(), Format::CaseworkReport).is_err());
}

#[test]
fn breg_reports_native_integer_bounds_through_diagnostic_references() {
    let format = Format::BregIdentityFactsReport;
    for (pointer, value) in [
        ("/diagnostics/0/source/column", 0),
        ("/diagnostics/0/source/line", MAXIMUM_DOCUMENT_BYTES + 2),
    ] {
        let mut report: Value = serde_json::from_str(BREG_IDENTITY_FACTS).unwrap();
        *report.pointer_mut(pointer).unwrap() = json!(value);
        let issue = decode(&serde_json::to_vec(&report).unwrap(), format).unwrap_err();
        assert_eq!(issue.path, pointer);
        assert_eq!(issue.code, "config.out-of-range");
        assert!(issue.message.contains("from 1 to 1048577"));
    }
}

#[test]
fn plain_reader_refuses_duplicate_trailing_and_oversized_json() {
    assert!(parse(br#"{"a":{"b":1,"b":2}}"#).is_err());
    assert!(parse(br#"{} {}"#).is_err());
    assert!(parse(&vec![b' '; MAXIMUM_DOCUMENT_BYTES + 1]).is_err());
}

#[test]
fn integer_constraints_follow_refs_and_selected_union_arms() {
    let schema = compile(json!({
        "$defs": {"bound": {"type": ["integer", "null"], "minimum": 0, "maximum": 65535}},
        "oneOf": [
            {"type": "object", "required": ["type", "count"],
             "properties": {"type": {"const": "count"}, "count": {"$ref": "#/$defs/bound"}}},
            {"type": "object", "required": ["type", "count"],
             "properties": {"type": {"const": "number"}, "count": {"type": "number"}}}
        ]
    }))
    .unwrap();
    for (raw, valid) in [
        (br#"{"type":"count","count":65535}"#.as_slice(), true),
        (br#"{"type":"count","count":null}"#, true),
        (br#"{"type":"count","count":65536}"#, false),
        (br#"{"type":"count","count":1e0}"#, false),
        (br#"{"type":"number","count":1e0}"#, true),
    ] {
        assert_eq!(schema.validator.is_valid(&parse(raw).unwrap()), valid);
    }
    let signed =
        compile(json!({"type": "integer", "minimum": i64::MIN, "maximum": i64::MAX})).unwrap();
    assert!(signed.validator.is_valid(&json!(i64::MIN)));
    assert!(signed.validator.is_valid(&json!(i64::MAX)));
    assert!(!signed.validator.is_valid(&json!(i64::MAX as u64 + 1)));
    assert!(!signed
        .validator
        .is_valid(&parse(b"-9223372036854775809").unwrap()));
    let unsigned = compile(json!({"type": "integer", "minimum":0, "maximum": u64::MAX})).unwrap();
    for n in [(1u64 << 53) - 1, (1u64 << 53) + 1, u64::MAX - 1, u64::MAX] {
        assert!(unsigned.validator.is_valid(&json!(n)));
    }
}

#[test]
fn hosted_file_check_reports_structure_and_redacts_parser_errors() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let run = |bytes: &[u8]| {
        std::fs::write(file.path(), bytes).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let status = crate::run(
            crate::Args {
                entry: crate::Entry::Check {
                    project: file.path().to_owned(),
                    deny_warnings: false,
                    json: true,
                    owner_report_format: Some(Format::CaseworkReport),
                },
            },
            &mut out,
            &mut err,
        );
        assert!(err.is_empty());
        (status, String::from_utf8(out).unwrap())
    };
    let (status, output) = run(CASEWORK.as_bytes());
    assert_eq!(status, std::process::ExitCode::SUCCESS);
    let report: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(report["assessment"], "owner-report-structure");
    let (status, output) =
        run(b"{\n\"synthetic-private-member\": 1, \"synthetic-private-member\": 2}");
    assert_eq!(status, std::process::ExitCode::from(1));
    assert!(!output.contains("synthetic-private-member"));
    let report: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(report["diagnostics"][0]["source"]["line"], 2);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "rstack.dev.owner-report-invalid"
    );
}

#[test]
fn saved_report_retains_positions_and_numeric_bounds_without_echoing_input() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let source = CASEWORK
        .replace("\"filesChecked\": 1", "\"filesChecked\": -918204")
        .replace(
            "\"networkAccess\": false",
            "\"networkAccess\": \"synthetic-private-value\"",
        );
    std::fs::write(file.path(), source).unwrap();
    let (report, exit) = check_file(file.path(), Format::CaseworkReport);
    assert_eq!(exit, 1);
    assert_eq!(report.error_count(), 2);
    let diagnostics = report.diagnostics();
    assert_eq!(diagnostics[0].code, "config.out-of-range");
    assert_eq!(diagnostics[0].path, "/filesChecked");
    assert!(diagnostics[0].message.contains(&usize::MAX.to_string()));
    let position = diagnostics[0].source.as_ref().unwrap();
    assert_eq!((position.line, position.column), (Some(9), Some(19)));
    assert_eq!(diagnostics[1].path, "/networkAccess");
    assert_eq!(diagnostics[1].source.as_ref().unwrap().line, Some(10));
    let output = report.render_human();
    assert!(!output.contains("-918204"));
    assert!(!output.contains("synthetic-private-value"));
}

#[test]
fn saved_casework_report_names_the_replacement_for_the_alpha_envelope() {
    let source = CASEWORK.replace(
        "id.registrystack.org/formats/casework/report/v1\"",
        "id.registrystack.org/formats/casework/report/v1alpha2\"",
    );
    assert_ne!(source, CASEWORK);
    let (report, exit) = check_bytes("synthetic.json", source.as_bytes(), Format::CaseworkReport);
    assert_eq!(exit, 1);
    assert_eq!(report.error_count(), 1);
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.retired-api-version");
    assert_eq!(diagnostic.path, "/apiVersion");
    assert!(diagnostic
        .suggested_action
        .contains("id.registrystack.org/formats/casework/report/v1."));
}

#[test]
fn saved_report_retains_unknown_key_locations_and_all_envelope_refusals() {
    let version = CASEWORK
        .lines()
        .find(|line| line.starts_with("  \"version\": "))
        .expect("the saved report states its version")
        .trim_end_matches(',');
    let source = CASEWORK.replacen(
        version,
        &format!("{version},\n  \"private-canary-one\": true,\n  \"private-canary-two\": false"),
        1,
    );
    let (report, exit) = check_bytes("synthetic.json", source.as_bytes(), Format::CaseworkReport);
    assert_eq!(exit, 1);
    assert_eq!(report.error_count(), 2);
    for (diagnostic, line) in report.diagnostics().iter().zip([8, 9]) {
        let position = diagnostic.source.as_ref().unwrap();
        assert_eq!((position.line, position.column), (Some(line), Some(3)));
        assert_eq!(diagnostic.code, "config.unknown-key");
    }
    assert!(!report.render_human().contains("private-canary"));

    let source = CASEWORK.replace("CaseworkReport", "private-kind").replace(
        "\"id.registrystack.org/formats/casework/report/v1\"",
        "[\"private-version\"]",
    );
    let (report, exit) = check_bytes("synthetic.json", source.as_bytes(), Format::CaseworkReport);
    assert_eq!(exit, 1);
    assert_eq!(report.error_count(), 2);
    assert_eq!(report.diagnostics()[0].path, "/apiVersion");
    assert_eq!(report.diagnostics()[1].path, "/kind");
    assert!(!report.render_human().contains("private-"));
}

#[test]
fn near_limit_invalid_diagnostics_use_the_generic_fallback() {
    let mut report: Value = serde_json::from_str(CASEWORK).unwrap();
    let cell = json!("x".repeat(64));
    let cell_bytes = serde_json::to_vec(&cell).unwrap().len() + 1;
    let cap = MAXIMUM_DOCUMENT_BYTES;
    let overhead = serde_json::to_vec(&report).unwrap().len();
    report["diagnostics"] = json!(vec![cell; (cap - overhead) / cell_bytes]);
    let bytes = serde_json::to_vec(&report).unwrap();
    assert!((cap - cell_bytes..=cap).contains(&bytes.len()));
    let error = decode(&bytes, Format::CaseworkReport).unwrap_err();
    assert_eq!(error.path, "");
    assert_eq!(error.message, "Owner report violates the selected schema");
}

#[test]
fn ordinary_diagnostics_retain_exact_field_locations() {
    let mut report: Value = serde_json::from_str(CASEWORK).unwrap();
    report["policyBindings"][0]["digest"] = json!(false);
    let error = validate(&report, Format::CaseworkReport, None)
        .unwrap()
        .remove(0);
    assert_eq!(error.path, "/policyBindings/0/digest");
    assert_eq!(
        error.message,
        "Owner report violates the selected schema at this location"
    );
}

#[test]
fn dynamic_map_members_are_redacted_even_when_they_match_schema_names() {
    let document: Value = serde_json::from_str(super::CASEWORK).unwrap();
    let schema = compile(json!({
        "$defs": document["$defs"],
        "properties": {
            "condition": {"$ref": "#/$defs/RoutingCondition"},
            "stage": {"type": "string"}
        }
    }))
    .unwrap();
    for key in ["stage", "synthetic-private-map-key"] {
        let value = json!({"condition": {"fields": {(key): false}}});
        let error = schema.issues(&value, "", None).remove(0);
        assert_eq!(error.path, "/condition/fields");
        assert!(!format!("{error:?}").contains(key));
    }
}

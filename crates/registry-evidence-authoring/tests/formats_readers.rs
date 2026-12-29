#![allow(
    clippy::disallowed_macros,
    reason = "this test target embeds the public canonical fixtures; the library performs no I/O"
)]

use registry_evidence_authoring::{
    formats::{
        contains_environment_expression, envelope_lines, finding_code, read_authored,
        SUBSTITUTION_NOT_ALLOWED,
    },
    project::{self, PROJECT, PROJECT_API_VERSION, PROJECT_KIND},
    target::{
        AUTHORITY, AUTHORITY_API_VERSION, AUTHORITY_KIND, TARGET, TARGET_API_VERSION, TARGET_KIND,
    },
};
use registry_platform_yaml::Report;

const PROJECT_TEXT: &str =
    include_str!("../../../products/evidence/examples/standalone/evidence.yaml");
const TARGET_TEXT: &str =
    include_str!("../../../products/evidence/examples/standalone/local-target.yaml");
const AUTHORITY_TEXT: &str =
    include_str!("../../../products/evidence/examples/standalone/dev-authority.yaml");

fn codes(report: &Report) -> Vec<&str> {
    report
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect()
}

#[test]
fn the_normalized_project_reads_with_its_envelope() {
    let document = project::read_project("evidence.yaml", PROJECT_TEXT.as_bytes())
        .expect("the canonical project is valid");
    assert_eq!(document.document.envelope().kind, PROJECT_KIND);
    assert_eq!(
        document.document.envelope().api_version.as_deref(),
        Some(PROJECT_API_VERSION)
    );
}

#[test]
fn the_project_is_named_by_its_project_block() {
    let decoded = project::read_project("evidence.yaml", PROJECT_TEXT.as_bytes())
        .expect("the canonical project is valid");
    assert_eq!(decoded.value.project.id.as_str(), "standalone-evidence");
    assert_eq!(decoded.value.project.version, "1");
}

#[test]
fn top_level_id_and_version_are_unknown_keys() {
    let text = PROJECT_TEXT.replacen(
        "project:\n  id: standalone-evidence\n  version: \"1\"\n",
        "id: standalone-evidence\nversion: \"1\"\n",
        1,
    );
    assert_ne!(text, PROJECT_TEXT);
    let report = project::read_project("evidence.yaml", text.as_bytes())
        .expect_err("the retired top-level identity is refused");
    let found = report
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect::<Vec<_>>();
    assert!(found.contains(&("config.unknown-key", "/id")), "{found:?}");
    assert!(
        found.contains(&("config.unknown-key", "/version")),
        "{found:?}"
    );
}

#[test]
fn project_lookup_spelling_is_closed() {
    let current = PROJECT_TEXT.replace("selectorProfiles:", "lookups:");
    project::read_project("evidence.yaml", current.as_bytes()).expect("lookups reads");

    let mixed = current.replace("lookups:", "selectorProfiles: {}\nlookups:");
    let report = project::read_project("evidence.yaml", mixed.as_bytes())
        .expect_err("the obsolete key is refused even beside lookups");
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.unknown-key");
    assert_eq!(diagnostic.path, "/selectorProfiles");
    let source = diagnostic.source.as_ref().expect("a source position");
    assert_eq!((source.line, source.column), (Some(6), Some(1)));
}

#[test]
fn derivation_keys_are_canonical_and_retired_spellings_name_their_replacements() {
    let current = PROJECT_TEXT;
    let decoded = project::read_project("evidence.yaml", current.as_bytes())
        .expect("the canonical derivation fields read");
    let serialized = serde_json::to_value(decoded.value).unwrap();
    assert!(serialized["derivations"]["derive-adult-status"].is_object());
    assert!(serialized.get("functions").is_none());
    let derive = &serialized["assertionDefinitions"]["adult-status"]["derive"];
    assert_eq!(derive["derivation"], "derive-adult-status");
    assert!(derive.get("function").is_none());

    let cases = [
        (
            "derivations:\n",
            "functions:\n",
            "/functions",
            "derivations",
            1,
        ),
        (
            "derivations:\n",
            "functions: {}\nderivations:\n",
            "/functions",
            "derivations",
            1,
        ),
        (
            "      derivation: derive-adult-status\n",
            "      function: derive-adult-status\n",
            "/assertionDefinitions/adult-status/derive/function",
            "derive.derivation",
            7,
        ),
        (
            "      derivation: derive-adult-status\n",
            "      function: derive-adult-status\n      derivation: derive-adult-status\n",
            "/assertionDefinitions/adult-status/derive/function",
            "derive.derivation",
            7,
        ),
    ];
    for (spelling, retired, path, replacement, column) in cases {
        let authored = current.replacen(spelling, retired, 1);
        assert_ne!(authored, current);
        let report = project::read_project("evidence.yaml", authored.as_bytes())
            .expect_err("the obsolete key is refused");
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.removed-key" && diagnostic.path == path)
            .expect("the retired key is diagnosed at its own path");
        assert!(diagnostic.suggested_action.contains(replacement));
        let source = diagnostic.source.as_ref().expect("a source position");
        assert_eq!(source.column, Some(column));
        assert!(source.line.is_some());
    }
}

#[test]
fn authority_lookup_spelling_is_closed() {
    let project = project::read_project("evidence.yaml", PROJECT_TEXT.as_bytes())
        .expect("the canonical project reads");
    let current = AUTHORITY_TEXT.replace("selectorProfile:", "lookup:");
    registry_evidence_authoring::target::read_authority(
        "authority.yaml",
        current.as_bytes(),
        &project.value,
    )
    .expect("lookup reads");

    let mixed = current.replacen(
        "        lookup: record-by-id",
        "        lookup: record-by-id\n        selectorProfile: record-by-id",
        1,
    );
    assert_ne!(mixed, current);
    let report = registry_evidence_authoring::target::read_authority(
        "authority.yaml",
        mixed.as_bytes(),
        &project.value,
    )
    .expect_err("the obsolete key is refused even beside lookup");
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.unknown-key");
    assert_eq!(
        diagnostic.path,
        "/accessProfiles/standalone-service/grants/0/subjects/0/selectorProfile"
    );
    let source = diagnostic.source.as_ref().expect("a source position");
    assert_eq!((source.line, source.column), (Some(21), Some(9)));
}

#[test]
fn the_project_block_requires_a_version() {
    let text = PROJECT_TEXT.replacen("  version: \"1\"\n", "", 1);
    assert_ne!(text, PROJECT_TEXT);
    let report = project::read_project("evidence.yaml", text.as_bytes())
        .expect_err("a project without a version is refused");
    assert!(
        report
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "config.missing-key"
                && diagnostic.path == "/project"
                && diagnostic.message.contains("version")),
        "{:?}",
        report.diagnostics()
    );
}

#[test]
fn functions_are_keyed_by_their_id_and_carry_no_inner_id() {
    let decoded = project::read_project("evidence.yaml", PROJECT_TEXT.as_bytes())
        .expect("the canonical project is valid");
    assert_eq!(
        decoded
            .value
            .functions
            .keys()
            .map(|id| id.as_str())
            .collect::<Vec<_>>(),
        [
            "derive-adult-status",
            "derive-licence-status",
            "derive-parent-relationship",
            "derive-residence-region",
        ]
    );

    let text = PROJECT_TEXT.replacen(
        "  derive-adult-status:\n",
        "  derive-adult-status:\n    id: derive-adult-status\n",
        1,
    );
    assert_ne!(text, PROJECT_TEXT);
    let report = project::read_project("evidence.yaml", text.as_bytes())
        .expect_err("an inner function id is refused");
    assert!(
        report.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "config.unknown-key"
                && diagnostic.path == "/derivations/derive-adult-status/id"
        }),
        "{:?}",
        report.diagnostics()
    );
}

#[test]
fn a_function_id_written_twice_is_refused_at_the_second_key() {
    let text = PROJECT_TEXT.replacen(
        "  derive-residence-region:\n",
        "  derive-adult-status:\n    interface: assertion-derive/v1\n    source: functions/derive-adult-status.rhai\n  derive-residence-region:\n",
        1,
    );
    assert_ne!(text, PROJECT_TEXT);
    let report = project::read_project("evidence.yaml", text.as_bytes())
        .expect_err("a repeated Function id is refused");
    assert!(
        report.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "yaml.duplicate-key"
                && diagnostic.path == "/derivations/derive-adult-status"
        }),
        "{:?}",
        report.diagnostics()
    );
}

#[test]
fn the_normalized_project_refuses_retired_parallel_members() {
    let report = project::read_project(
        "evidence.yaml",
        format!("{PROJECT_TEXT}questions: []\naccessPolicies: []\n").as_bytes(),
    )
    .expect_err("retired parallel documents are refused");
    assert_eq!(codes(&report), ["config.unknown-key", "config.unknown-key"]);
}

#[test]
fn a_retired_output_id_is_refused_at_the_normalized_output() {
    let text = PROJECT_TEXT.replacen(
        "        concept: urn:example:concept:adult-status:v1\n",
        "        concept: urn:example:concept:adult-status:v1\n        id: retired\n",
        1,
    );
    let report = project::read_project("evidence.yaml", text.as_bytes())
        .expect_err("the retired member is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path.ends_with("/outputs/adult/id"))
        .expect("the retired member is addressed");
    assert_eq!(diagnostic.code, "config.unknown-key");
}

#[test]
fn normalized_documents_are_read_by_their_own_envelopes() {
    for (format, kind, api_version, text) in [
        (&PROJECT, PROJECT_KIND, PROJECT_API_VERSION, PROJECT_TEXT),
        (&TARGET, TARGET_KIND, TARGET_API_VERSION, TARGET_TEXT),
        (
            &AUTHORITY,
            AUTHORITY_KIND,
            AUTHORITY_API_VERSION,
            AUTHORITY_TEXT,
        ),
    ] {
        let decoded = read_authored("document.yaml", text.as_bytes(), format)
            .expect("a normalized file with its header is read");
        assert_eq!(decoded.envelope().kind, kind);
        assert_eq!(decoded.envelope().api_version.as_deref(), Some(api_version));

        let body = text.lines().skip(2).collect::<Vec<_>>().join("\n");
        let report = read_authored("document.yaml", body.as_bytes(), format)
            .expect_err("a file without its header is refused");
        assert_eq!(codes(&report), ["config.missing-envelope"]);
    }
}

#[test]
fn unknown_normalized_project_members_are_reported_at_their_keys() {
    let line = PROJECT_TEXT.lines().count();
    let text = format!("{PROJECT_TEXT}stray: \"MARKER\"\nx-note: \"MARKER\"\n");
    let report = project::read_project("evidence.yaml", text.as_bytes())
        .expect_err("members outside the closed shape are refused");
    let found: Vec<_> = report
        .diagnostics()
        .iter()
        .map(|diagnostic| {
            let source = diagnostic.source.as_ref().unwrap();
            (
                diagnostic.code.as_str(),
                diagnostic.path.as_str(),
                source.line,
                source.column,
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            ("config.unknown-key", "/stray", Some(line + 1), Some(1)),
            ("config.unknown-key", "/x-note", Some(line + 2), Some(1)),
        ]
    );
    assert!(!format!("{:?}", report.diagnostics()).contains("MARKER"));
}

#[test]
fn a_source_tagged_by_the_retired_transport_member_is_refused() {
    let text = PROJECT_TEXT.replacen(
        "  person-record:\n    pack:",
        "  person-record:\n    transport: http-json\n    pack:",
        1,
    );
    let report = project::read_project("evidence.yaml", text.as_bytes())
        .expect_err("the retired source tag is refused");
    assert!(report.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "config.unknown-key"
            && diagnostic.path == "/sources/person-record/transport"
    }));
}

#[test]
fn a_normalized_project_without_an_envelope_is_refused() {
    let body = PROJECT_TEXT.lines().skip(2).collect::<Vec<_>>().join("\n");
    let report = project::read_project("evidence.yaml", body.as_bytes())
        .expect_err("the envelope is required");
    assert!(codes(&report).contains(&"config.missing-envelope"));
}

#[test]
fn an_environment_expression_is_refused_in_an_authored_value_and_key() {
    let line = 4;
    let text = PROJECT_TEXT.replacen("project:\n", "project:\n  label: ${HOME}\n", 1);
    let report = project::read_project("evidence.yaml", text.as_bytes())
        .expect_err("authored files are not expanded");
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(diagnostic.code, SUBSTITUTION_NOT_ALLOWED);
    assert_eq!(diagnostic.path, "/project/label");
    assert!(!diagnostic.message.contains("HOME"));
    assert!(diagnostic.suggested_action.contains("not expanded"));
    let source = diagnostic.source.as_ref().expect("placed");
    assert_eq!((source.line, source.column), (Some(line), Some(10)));
}

#[test]
fn text_that_only_resembles_an_expression_is_left_alone() {
    assert!(!contains_environment_expression("costs ${ and more"));
    assert!(!contains_environment_expression("${1ABC}"));
    assert!(contains_environment_expression("prefix-${NAME:-fallback}"));
    assert!(contains_environment_expression("${_X}"));
}

#[test]
fn a_document_of_exactly_the_size_cap_is_read_and_one_byte_more_is_refused() {
    let cap = registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES;
    let mut text = envelope_lines(PROJECT_API_VERSION, PROJECT_KIND);
    while text.len() < cap {
        let room = cap - text.len();
        let line = if room > 81 { 80 } else { room - 1 };
        text.push('#');
        text.push_str(&" ".repeat(line.saturating_sub(1)));
        text.push('\n');
    }
    assert_eq!(text.len(), cap);
    read_authored("evidence.yaml", text.as_bytes(), &PROJECT)
        .expect("a file of exactly the cap is accepted");
    text.push('\n');
    let report = read_authored("evidence.yaml", text.as_bytes(), &PROJECT)
        .expect_err("one byte over the cap is refused");
    assert_eq!(codes(&report), ["yaml.too-large"]);
}

#[test]
fn finding_codes_name_their_area_once() {
    assert_eq!(
        finding_code("project", "project-question"),
        "evidence.project.question"
    );
    assert_eq!(
        finding_code("project", "output-concept"),
        "evidence.project.output-concept"
    );
    assert_eq!(
        finding_code("authority", "authority-definition"),
        "evidence.authority.definition"
    );
    assert_eq!(
        finding_code("derivation", "derivation-compile"),
        "evidence.derivation.compile"
    );
    assert_eq!(
        finding_code("schema", "evidence.output-schema.open-object"),
        "evidence.output-schema.open-object"
    );
}

#[test]
fn selector_structural_errors_use_shared_leaf_diagnostics() {
    for (original, replacement, code, suffix, line, column) in [
        (
            "minimumBytes: 1",
            "minimumBytes: 0",
            "config.out-of-range",
            "minimumBytes",
            12,
            23,
        ),
        (
            "maximumBytes: 64",
            "maximumBytes: 8193",
            "config.out-of-range",
            "maximumBytes",
            13,
            23,
        ),
        (
            "minimumBytes: 1",
            "minimumBytes: 'MARKER'",
            "config.expected-integer",
            "minimumBytes",
            12,
            23,
        ),
        (
            "type: string",
            "type: MARKER",
            "config.unknown-variant",
            "type",
            11,
            15,
        ),
        (
            "maximumBytes: 64",
            "maximumBytes: 64\n        conformanceUnknown: MARKER",
            "config.unknown-key",
            "conformanceUnknown",
            14,
            9,
        ),
    ] {
        let text = PROJECT_TEXT.replacen(original, replacement, 1);
        let report = project::read_project("evidence.yaml", text.as_bytes()).unwrap_err();
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|diagnostic| {
                diagnostic.path == format!("/lookups/record-by-id/fields/record-id/{suffix}")
            })
            .expect("the selector leaf is addressed");
        assert_eq!(diagnostic.code, code);
        let source = diagnostic
            .source
            .as_ref()
            .expect("the diagnostic has a source position");
        assert_eq!((source.line, source.column), (Some(line), Some(column)));
        assert!(!format!("{:?}", report.diagnostics()).contains("MARKER"));
    }
}

#[test]
fn every_selector_bound_outside_its_range_is_reported() {
    let text = PROJECT_TEXT
        .replacen("minimumBytes: 1", "minimumBytes: 0", 1)
        .replacen("maximumBytes: 64", "maximumBytes: 8193", 1);
    let report = project::read_project("evidence.yaml", text.as_bytes()).unwrap_err();
    assert_eq!(
        codes(&report),
        ["config.out-of-range", "config.out-of-range"]
    );
    assert_eq!(
        report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.path.as_str())
            .collect::<Vec<_>>(),
        [
            "/lookups/record-by-id/fields/record-id/minimumBytes",
            "/lookups/record-by-id/fields/record-id/maximumBytes"
        ]
    );
}

#[test]
fn target_refuses_retired_acquisition_capabilities_before_compilation() {
    registry_evidence_authoring::target::read_target("target.yaml", TARGET_TEXT.as_bytes())
        .expect("the maintained pack target is valid");
    for capabilities in ["[]", "[source-batch]", "[search-then-fetch-set]"] {
        let text = format!("{TARGET_TEXT}\nacquisitionCapabilities: {capabilities}\n");
        let Err(report) =
            registry_evidence_authoring::target::read_target("target.yaml", text.as_bytes())
        else {
            panic!("retired acquisition switches are refused before target compilation");
        };
        assert_eq!(codes(&report), ["config.unknown-key"]);
        assert_eq!(report.diagnostics()[0].path, "/acquisitionCapabilities");
    }
}

#[test]
fn an_unused_trust_profile_is_refused_at_its_key_with_the_fix_named() {
    let inventory = "outboundTls:\n  systemRoots: true\n  trustProfiles:\n    source-ca: {caBundleFile: /etc/evidence/source-ca.pem}\n    unused-ca: {caBundleFile: /etc/evidence/unused-ca.pem}\n";
    let referenced = TARGET_TEXT.replace(
        "        origin: http://127.0.0.1:8081\n",
        "        origin: http://127.0.0.1:8081\n        tlsTrustProfile: source-ca\n",
    );
    let text = format!("{referenced}{inventory}");
    let Err(report) =
        registry_evidence_authoring::target::read_target("target.yaml", text.as_bytes())
    else {
        panic!("a trust profile nothing names is refused");
    };
    let [unused] = report.diagnostics() else {
        panic!("only the unused profile is refused: {report:?}");
    };
    assert_eq!(unused.code, "evidence.target.trust-profile-unused");
    assert_eq!(unused.path, "/outboundTls/trustProfiles/unused-ca");
    assert!(
        unused.source.is_some(),
        "the refusal is located: {unused:?}"
    );
    assert!(unused.suggested_action.contains("tlsTrustProfile"));
    assert!(unused
        .suggested_action
        .contains("authentication.oidc.issuers.ISSUER_ID.tlsTrustProfile"));

    let used = text.replace(
        "        maximumTokenLifetimeSeconds: 300\n",
        "        maximumTokenLifetimeSeconds: 300\n        tlsTrustProfile: unused-ca\n",
    );
    registry_evidence_authoring::target::read_target("target.yaml", used.as_bytes())
        .expect("a profile the issuer names is used");
}

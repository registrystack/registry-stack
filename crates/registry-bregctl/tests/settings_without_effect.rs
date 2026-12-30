// SPDX-License-Identifier: Apache-2.0

//! `bregctl check` names a setting that can never work, or that nothing
//! reads, in the project `bregctl init` writes. Each case makes one change.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

const REGISTRY: &str = "registry.yaml";
const CATALOGUE: &str = "examples/scenarios.json";

/// One replacement: the file, the authored text and what replaces it, once.
type Edit = (&'static str, &'static str, &'static str);

fn check(edits: &[Edit]) -> (i32, Value) {
    let parent = tempfile::tempdir().expect("temporary folder creates");
    let project = parent.path().join("registry");
    bregctl(&["init"], &project);
    for (file, authored, changed) in edits {
        let path = project.join(file);
        let source = fs::read_to_string(&path).expect("project file reads");
        assert!(source.contains(authored), "{file} holds {authored:?}");
        fs::write(&path, source.replacen(authored, changed, 1)).expect("project file writes");
    }
    bregctl(&["check"], &project)
}

fn bregctl(command: &[&str], project: &Path) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json"])
        .args(command)
        .arg(project)
        .output()
        .expect("bregctl starts");
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    (output.status.code().expect("bregctl exits"), report)
}

/// The diagnostic `code` reports, after its exit code was checked.
fn reported(edits: &[Edit], exit: i32, code: &str) -> Value {
    let (actual, report) = check(edits);
    let diagnostic = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array")
        .iter()
        .find(|diagnostic| diagnostic["code"] == code)
        .unwrap_or_else(|| panic!("{code} is not in {report:#}"))
        .clone();
    assert_eq!(actual, exit, "{report:#}");
    diagnostic
}

fn assert_names(diagnostic: &Value, fragments: &[&str]) {
    let text = format!(
        "{} {}",
        diagnostic["message"], diagnostic["suggestedAction"]
    );
    for fragment in fragments {
        assert!(text.contains(fragment), "{fragment}: {diagnostic:#}");
    }
}

fn accepted(edits: &[Edit]) {
    let (exit, report) = check(edits);
    assert_eq!(exit, 0, "{report:#}");
    assert!(
        !report.to_string().contains("tombstone-grant-unusable"),
        "{report:#}"
    );
}

const ALLOW_TOMBSTONE: Edit = (
    REGISTRY,
    "    mutationMode: mutable\n",
    "    mutationMode: mutable\n    tombstone: true\n",
);
const TOMBSTONE_BY_PROPOSAL: Edit = (
    REGISTRY,
    "    mutationMode: mutable\n",
    "    mutationMode: mutable\n    mutationPolicy:\n      tombstone: proposal-required\n",
);
const GRANT_TOMBSTONE: Edit = (
    REGISTRY,
    "[create, get, list, patch]",
    "[create, get, list, patch, tombstone]",
);

#[test]
fn check_warns_of_a_tombstone_grant_that_the_mutation_policy_always_refuses() {
    let warning = reported(
        &[ALLOW_TOMBSTONE, TOMBSTONE_BY_PROPOSAL, GRANT_TOMBSTONE],
        0,
        "breg.access.tombstone-grant-unusable",
    );
    assert_names(&warning, &["mutationPolicy", "directory-editor"]);

    accepted(&[ALLOW_TOMBSTONE, TOMBSTONE_BY_PROPOSAL]);
    accepted(&[ALLOW_TOMBSTONE, GRANT_TOMBSTONE]);
}

#[test]
fn check_refuses_a_title_field_where_nothing_reads_it() {
    for (place, edit) in [
        (
            "/project/titleField",
            (
                REGISTRY,
                "  label: Local directory\n",
                "  label: Local directory\n  titleField: name\n",
            ),
        ),
        (
            "/datasets/directory/titleField",
            (
                REGISTRY,
                "    label: Directory\n",
                "    label: Directory\n    titleField: name\n",
            ),
        ),
        (
            "/recordTypes/contact/fields/0/titleField",
            (
                REGISTRY,
                "      - id: name\n",
                "      - id: name\n        titleField: name\n",
            ),
        ),
        (
            "/actions/update-contact-email/inputs/0/titleField",
            (
                REGISTRY,
                "        apiName: contactId\n",
                "        apiName: contactId\n        titleField: email\n",
            ),
        ),
    ] {
        let refusal = reported(&[edit], 1, "breg.title-field.unused");
        assert_eq!(refusal["path"], place, "{refusal:#}");
        assert_names(&refusal, &["titleField", "Record type"]);
    }
}

#[test]
fn check_compares_the_title_field_of_an_action_with_its_inputs() {
    let titled = |edit| (REGISTRY, "    label: Update contact email\n", edit);
    let refusal = reported(
        &[titled(
            "    label: Update contact email\n    titleField: does-not-exist\n",
        )],
        1,
        "breg.action.title-field-invalid",
    );
    assert_names(&refusal, &["titleField", "input"]);

    accepted(&[titled(
        "    label: Update contact email\n    titleField: contact\n",
    )]);
}

/// A `standing` field that takes its codes from the `standing` vocabulary.
fn coded(field: &'static str) -> [Edit; 3] {
    [
        (REGISTRY, "\nactions:\n", field),
        (
            REGISTRY,
            "readableFields: [name, email, jurisdiction]",
            "readableFields: [name, email, jurisdiction, standing]",
        ),
        (
            REGISTRY,
            "writableFields: [name, email, jurisdiction]",
            "writableFields: [name, email, jurisdiction, standing]",
        ),
    ]
}

macro_rules! coded_field {
    ($vocabulary:literal, $values:literal) => {
        concat!(
            "      - {id: standing, type: vocabulary-code, classification: internal, vocabulary: ",
            $vocabulary,
            ", values: ",
            $values,
            "}\n\nvocabularies:\n  standing:\n    values: [active, closed]\n\nactions:\n"
        )
    };
}

#[test]
fn check_compares_the_values_of_a_field_with_its_vocabulary() {
    let refusal = reported(
        &coded(coded_field!("standing", "[active, clsoed]")),
        1,
        "breg.field.vocabulary-value-unknown",
    );
    assert_names(&refusal, &["clsoed", "standing"]);
    reported(
        &coded(coded_field!("standign", "[active, closed]")),
        1,
        "breg.field.vocabulary-unknown",
    );

    // A code that is no identifier is not repeated in the message.
    let refusal = reported(
        &coded(coded_field!("standing", "[active, \"Any Text\"]")),
        1,
        "breg.field.vocabulary-value-unknown",
    );
    assert_names(&refusal, &["entry 2 of `values`"]);
    assert!(!refusal.to_string().contains("Any Text"), "{refusal:#}");

    // A field may take fewer codes than its vocabulary has.
    accepted(&coded(coded_field!("standing", "[active]")));
    accepted(&coded(coded_field!("standing", "[active, closed]")));
}

#[test]
fn check_compares_the_values_of_an_action_input_with_its_vocabulary() {
    let input = |vocabulary| {
        [
            (
                REGISTRY,
                "\nactions:\n",
                "\nvocabularies:\n  standing:\n    values: [active, closed]\n\nactions:\n",
            ),
            (REGISTRY, "    plan:\n      type: fixed\n", vocabulary),
        ]
    };
    let refusal = reported(
        &input("      - {id: standing, type: vocabulary-code, classification: internal, vocabulary: standing, values: [clsoed]}\n    plan:\n      type: fixed\n"),
        1,
        "breg.action.input-vocabulary-value-unknown",
    );
    assert_names(&refusal, &["clsoed", "standing"]);
    reported(
        &input("      - {id: standing, type: vocabulary-code, classification: internal, vocabulary: standign, values: [active]}\n    plan:\n      type: fixed\n"),
        1,
        "breg.action.input-vocabulary-unknown",
    );
}

#[test]
fn check_refuses_an_example_step_that_cannot_run() {
    for (code, edit) in [
        (
            "breg.examples.capture-unknown",
            (
                CATALOGUE,
                r#""record":"contact""#,
                r#""record":"no-such-capture""#,
            ),
        ),
        (
            "breg.examples.input-field-unknown",
            ("examples/inputs/contact.json", "\"email\"", "\"emial\""),
        ),
        (
            "breg.examples.input-field-unknown",
            (
                REGISTRY,
                "writableFields: [name, email, jurisdiction]",
                "writableFields: [name, jurisdiction]",
            ),
        ),
        (
            "breg.examples.input-capture",
            (
                "examples/inputs/contact.json",
                "\"Example contact\"",
                "{\"recordCapture\":\"contact\"}",
            ),
        ),
        (
            "breg.examples.input-capture",
            (
                "examples/inputs/email-update.json",
                "{\"recordCapture\":\"contact\"}",
                "{\"recordCapture\":\"no-such-capture\"}",
            ),
        ),
        (
            "breg.examples.input-payload",
            (
                "examples/inputs/contact.json",
                "{\"contact\":{",
                "{\"contact\":[],\"spare\":{",
            ),
        ),
        (
            "breg.examples.input-unreadable",
            (
                "examples/inputs/contact.json",
                "{\"contact\"",
                "[\"contact\"",
            ),
        ),
        // A run keeps the captures of Records and Proposals apart.
        (
            "breg.examples.capture-unknown",
            (
                CATALOGUE,
                r#""record":"contact""#,
                r#""record":"registration""#,
            ),
        ),
        (
            "breg.examples.capture-unknown",
            (
                CATALOGUE,
                r#""proposal":"registration""#,
                r#""proposal":"no-such-capture""#,
            ),
        ),
    ] {
        reported(&[edit], 1, code);
    }

    // The scenario still runs with `--input`.
    for (code, edit) in [
        (
            "breg.examples.input-unknown",
            (
                CATALOGUE,
                r#""input":"contact","capture""#,
                r#""input":"no-such-input","capture""#,
            ),
        ),
        (
            "breg.examples.input-unreadable",
            (CATALOGUE, "inputs/contact.json", "inputs/absent.json"),
        ),
        (
            "breg.examples.input-unused",
            (
                "examples/inputs/contact.json",
                "{\"contact\"",
                "{\"spare\":{},\"contact\"",
            ),
        ),
    ] {
        let warning = reported(&[edit], 0, code);
        assert_names(&warning, &["--input"]);
    }

    // A step may send a wrong member to show the refusal.
    accepted(&[
        (
            CATALOGUE,
            r#"{"id":"submit","operation":"submit""#,
            r#"{"id":"edit","operation":"edit","recordType":"contact","client":"editor","accessProfile":"directory-editor","action":"register-contact","proposal":"registration","input":"wrong","expect":{"status":400,"problemCode":"request.invalid"}},
      {"id":"submit","operation":"submit""#,
        ),
        (
            "examples/inputs/registration.json",
            "{\"registration\"",
            "{\"wrong\":{\"emial\":\"x\"},\"registration\"",
        ),
    ]);

    // `examples run --from-attempt` starts with all captures of another
    // scenario, and the run refuses a name that both capture.
    let read = (
        CATALOGUE,
        r#""record":"contact""#,
        r#""record":"updated-contact""#,
    );
    let create = (
        CATALOGUE,
        r#""capture":"contact""#,
        r#""capture":"own-contact""#,
    );
    accepted(&[read, create]);
    reported(&[read], 1, "breg.examples.capture-unknown");
}

#[test]
fn check_names_the_missing_test_of_an_evidence_guard() {
    let (exit, report) = check(&[(
        REGISTRY,
        "    plan:\n      type: fixed\n",
        "    commitGuards:\n      evidence:\n        - id: standing\n          provider: licences\n          requirement: urn:example:requirement:standing:v1\n          subjects: {}\n          maximumObservationAgeSeconds: 60\n    plan:\n      type: fixed\n",
    )]);
    assert_eq!(exit, 1, "{report:#}");
    let named = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array")
        .iter()
        .any(|diagnostic| {
            diagnostic["message"]
                .as_str()
                .is_some_and(|message| message.contains("`when`"))
        });
    assert!(named, "{report:#}");

    let schema: Value = serde_json::from_str(include_str!(
        "../../../products/breg/generated/authoring/registry-project.schema.json"
    ))
    .expect("the published schema is JSON");
    let guard = &schema["$defs"]["CommitEvidenceSource"];
    assert!(
        guard["required"]
            .as_array()
            .expect("the guard has required members")
            .contains(&Value::from("when")),
        "{guard:#}"
    );
}

#[test]
fn check_leads_from_the_sample_to_the_projects_own_record_types() {
    let parent = tempfile::tempdir().expect("temporary folder creates");
    let project = parent.path().join("registry");
    bregctl(&["init"], &project);
    let path = project.join(REGISTRY);
    let source = fs::read_to_string(&path).expect("project file reads");
    fs::write(
        &path,
        source
            .replace(
                "  contact:\n    route: contacts\n",
                "  vehicle:\n    route: vehicles\n",
            )
            .replace("target: contact\n", "target: vehicle\n")
            .replace("recordType: contact\n", "recordType: vehicle\n"),
    )
    .expect("project file writes");

    let (exit, report) = bregctl(&["check"], &project);

    assert_eq!(exit, 1, "{report:#}");
    let refusal = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array")
        .iter()
        .find(|diagnostic| diagnostic["code"] == "breg.journeys.record-type-unknown")
        .unwrap_or_else(|| panic!("{report:#}"));
    assert_names(
        refusal,
        &[
            "`vehicle`",
            "bregctl init",
            "tests/journeys.yaml",
            "examples/",
        ],
    );
}

#[test]
fn check_names_the_alternative_to_a_yaml_anchor_and_to_a_text_length() {
    let anchor = reported(
        &[(
            REGISTRY,
            "          rowBoundaries:\n",
            "          rowBoundaries: &own\n",
        )],
        1,
        "yaml.anchor",
    );
    assert_names(&anchor, &["rowBoundarySets"]);
    let elsewhere = reported(
        &[(REGISTRY, "    fields:\n", "    fields: &own\n")],
        1,
        "yaml.anchor",
    );
    assert!(
        !elsewhere.to_string().contains("rowBoundarySets"),
        "{elsewhere:#}"
    );

    let (exit, report) = check(&[(REGISTRY, "        type: string\n", "        type: text\n")]);
    assert_eq!(exit, 1, "{report:#}");
    let refusal = report["diagnostics"]
        .as_array()
        .expect("diagnostics is an array")
        .iter()
        .find(|diagnostic| diagnostic["message"].to_string().contains("minimumLength"))
        .unwrap_or_else(|| panic!("{report:#}"));
    assert_names(refusal, &["`string`"]);
}

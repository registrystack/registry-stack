//! The generated description of the authoring form, and the one direction of
//! agreement it owes the checks beside it.
//!
//! An editor reads a JSON Schema; `evidencectl` reads Rust. Both must describe
//! the same authored document, which is why the schema is derived from the
//! model rather than written next to it. These tests hold the derived documents
//! to the properties a committed artifact needs (a stable dialect, a stable
//! identifier, byte-identical regeneration) and to the one agreement that is
//! safe to assert: a document the schema turns away is a document the checks
//! turn away too.
//!
//! The reverse is deliberately not asserted, and one test pins that. The schema
//! describes shape; the checks describe meaning. A document can be perfectly
//! shaped and still name an identifier the form does not allow, and an editor
//! that reported nothing there would be telling the truth about the schema and
//! the wrong thing about the project.

#![cfg(feature = "schema")]
#![allow(
    clippy::disallowed_macros,
    reason = "this test target embeds the public canonical fixtures; the library performs no I/O"
)]

use jsonschema::{Draft, JSONSchema};
use registry_evidence_authoring::{
    project,
    schema::{documents, PROJECT_SCHEMA_FILE, TARGET_AUTHORITY_SCHEMA_FILE, TARGET_SCHEMA_FILE},
    target,
};
use registry_platform_yaml::{
    read_document, Expect, Reader, Severity, MAXIMUM_DIAGNOSTICS_PER_FILE,
};
use serde_json::Value;

/// The envelope every question below is read with. The corpus states only the
/// members after it, so each departure stays visible.
const QUESTION_ENVELOPE: &str =
    "apiVersion: id.registrystack.org/formats/evidence/question/v1alpha1\nkind: EvidenceQuestion\n";

const NORMALIZED_PROJECT: &str =
    include_str!("../../../products/evidence/examples/standalone/evidence.yaml");
const NORMALIZED_TARGET: &str =
    include_str!("../../../products/evidence/examples/standalone/local-target.yaml");
const NORMALIZED_AUTHORITY: &str =
    include_str!("../../../products/evidence/examples/standalone/dev-authority.yaml");

/// A question that satisfies both the schema and the checks, and the base every
/// rejected document below departs from in exactly one way.
const VALID_QUESTION: &str = r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
  collectionBounds: {}
answers:
  - concept: is_adult
    type: boolean
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#;

/// Authored questions the schema must turn away, each with the departure it
/// makes from [`VALID_QUESTION`].
const REJECTED_QUESTIONS: &[(&str, &str)] = &[
    (
        "an unknown top-level key",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
notes: this key is not part of the form
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
answers:
  - concept: is_adult
    type: boolean
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "a missing derivation",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
answers:
  - concept: is_adult
    type: boolean
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "answers written as a single mapping instead of a list",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
answers:
  concept: is_adult
  type: boolean
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "a fact combination the form does not offer",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: sometimes
answers:
  - concept: is_adult
    type: boolean
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "an answer type the form does not offer",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
answers:
  - concept: is_adult
    type: free-text
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "a disclosure that lists nothing to allow",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
answers:
  - concept: is_adult
    type: boolean
derivation: derivations/adult-status.rhai
disclosure: {}
"#,
    ),
    (
        "an unknown key inside a subject",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
  optional: true
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
answers:
  - concept: is_adult
    type: boolean
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "a question identifier written as a number",
        r#"id: 18
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
answers:
  - concept: is_adult
    type: boolean
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "a collection bound under an empty pointer",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one
  collectionBounds: {"": 2}
answers:
  - concept: is_adult
    type: boolean
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "a bounded-integer answer whose minimum is past the JSON safe integers",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one

answers:
  - concept: is_adult
    type: bounded-integer
    minimum: -9007199254740992
    maximum: 5
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
    (
        "a bounded-integer answer whose maximum is past the JSON safe integers",
        r#"id: adult-status
question: Is the person at least 18 years old?
purpose: age-check
subject:
  role: person
  selector: person_id
source:
  operation: getPerson
  facts:
    - name: date_of_birth
      path: /date_of_birth
      combine: exactly-one

answers:
  - concept: is_adult
    type: bounded-integer
    minimum: 0
    maximum: 9007199254740992
derivation: derivations/adult-status.rhai
disclosure:
  allow: [is_adult]
"#,
    ),
];

/// The marker documents the schema must turn away.
const REJECTED_MARKERS: &[(&str, &str)] = &[
    (
        "an unknown key",
        "apiVersion: id.registrystack.org/formats/evidence/authoring-project/v1alpha1\nkind: EvidenceAuthoringProject\nextra: true\n",
    ),
    (
        "a project kind the marker does not name",
        "apiVersion: id.registrystack.org/formats/evidence/authoring-project/v1alpha1\nkind: RelayAuthoringProject\n",
    ),
    (
        "a missing kind",
        "apiVersion: id.registrystack.org/formats/evidence/authoring-project/v1alpha1\n",
    ),
    (
        "the members the envelope replaced",
        "version: 1\nproject: evidence-authoring\n",
    ),
];

fn compile(document: &str) -> JSONSchema {
    let value: Value = serde_json::from_str(document).expect("a generated schema is JSON");
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(&value)
        .expect("a generated schema compiles as 2020-12")
}

fn yaml_as_json(document: &str) -> Value {
    Reader::new("corpus.yaml")
        .scan(document.as_bytes())
        .expect("the corpus is well-formed YAML")
        .expect("the corpus is not empty")
        .to_json_value()
}

fn schema(file: &str) -> JSONSchema {
    compile(&documents().expect("the schemas generate")[file])
}

fn project_with_boolean_outputs(count: usize) -> Value {
    let mut document = yaml_as_json(NORMALIZED_PROJECT);
    let outputs = document["assertionDefinitions"]["adult-status"]["outputs"]
        .as_object_mut()
        .expect("the normalized project declares outputs");
    outputs.clear();
    for index in 1..=count {
        outputs.insert(
            format!("output-{index}"),
            serde_json::json!({
                "concept": format!("urn:example:concept:output-{index}"),
                "type": "boolean"
            }),
        );
    }
    document
}

#[test]
fn the_generated_set_is_exactly_the_normalized_authored_documents() {
    let documents = documents().expect("the authoring schemas generate");
    assert_eq!(
        documents.keys().copied().collect::<Vec<_>>(),
        vec![
            PROJECT_SCHEMA_FILE,
            TARGET_AUTHORITY_SCHEMA_FILE,
            TARGET_SCHEMA_FILE
        ],
    );
}

#[test]
fn every_generated_document_declares_the_shared_dialect_and_its_own_identifier() {
    let documents = documents().expect("the authoring schemas generate");
    let mut identifiers = Vec::new();
    for (name, document) in &documents {
        let value: Value = serde_json::from_str(document).expect("a generated schema is JSON");
        assert_eq!(
            value.get("$schema").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema"),
            "{name} does not declare the 2020-12 dialect",
        );
        let identifier = value
            .get("$id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{name} does not declare an identifier"))
            .to_owned();
        assert!(
            value.get("title").and_then(Value::as_str).is_some(),
            "{name} does not declare a title an editor can show",
        );
        identifiers.push(identifier);
    }
    identifiers.sort();
    identifiers.dedup();
    assert_eq!(
        identifiers.len(),
        documents.len(),
        "two generated schemas share one identifier",
    );
}

#[test]
fn generation_repeats_byte_for_byte() {
    assert_eq!(
        documents().expect("the authoring schemas generate"),
        documents().expect("the authoring schemas generate again"),
    );
}

#[test]
fn every_generated_document_is_canonical_pretty_json_with_a_trailing_newline() {
    for (name, document) in documents().expect("the authoring schemas generate") {
        assert!(
            document.ends_with('\n') && !document.ends_with("\n\n"),
            "{name} does not end with exactly one newline",
        );
        let value: Value = serde_json::from_str(&document).expect("a generated schema is JSON");
        let mut rendered =
            serde_json::to_string_pretty(&value).expect("a parsed schema renders again");
        rendered.push('\n');
        assert_eq!(
            document, rendered,
            "{name} is not the canonical rendering of its own value, so it cannot be reproduced",
        );
    }
}

#[test]
fn the_project_schema_closes_its_shape_and_requires_the_normalized_keys() {
    let documents = documents().expect("the authoring schemas generate");
    let value: Value =
        serde_json::from_str(&documents[PROJECT_SCHEMA_FILE]).expect("the project schema is JSON");
    assert_eq!(value.get("additionalProperties"), Some(&Value::Bool(false)));
    let required = value
        .get("required")
        .and_then(Value::as_array)
        .expect("the project schema names its required keys")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    for key in [
        "apiVersion",
        "kind",
        "project",
        "lookups",
        "derivations",
        "sources",
        "assertionDefinitions",
    ] {
        assert!(
            required.contains(&key),
            "the project schema does not require {key}"
        );
    }
    for key in ["label", "description"] {
        assert!(
            !required.contains(&key),
            "the project schema requires {key}, which is presentation only",
        );
    }
}

#[test]
fn the_project_schema_exposes_pack_bindings_and_derivation_contracts() {
    let documents = documents().expect("the authoring schemas generate");
    let document = &documents[PROJECT_SCHEMA_FILE];
    let value: Value = serde_json::from_str(document).expect("the project schema is JSON");
    assert!(value["properties"].get("functions").is_none());
    let call = &value["$defs"]["DerivationCall"];
    assert_eq!(call["required"], serde_json::json!(["derivation"]));
    assert!(call["properties"].get("function").is_none());
    assert!(value["$defs"]["Derivation"].is_object());
    for member in [
        "assertionDefinitions",
        "lookups",
        "label",
        "description",
        "assertion-derive/v1",
        "pack",
        "route",
        "connection",
        "inputs",
        "acquisitionPosture",
    ] {
        assert!(document.contains(member), "schema omits {member}");
    }
}

#[test]
fn source_input_map_keys_use_the_shared_external_identifier_contract() {
    let documents = documents().expect("the authoring schemas generate");
    let value: Value =
        serde_json::from_str(&documents[PROJECT_SCHEMA_FILE]).expect("the project schema is JSON");
    assert_eq!(
        value["$defs"]["Source"]["properties"]["inputs"]["propertyNames"]["$ref"],
        "#/$defs/ExternalId"
    );
}

#[test]
fn localized_text_keys_are_external_identifiers_with_language_tag_bounds() {
    use serde_json::json;

    let documents = documents().expect("the authoring schemas generate");
    let bundle = yaml_as_json(include_str!(
        "../../../products/evidence/contracts/bundle.schema.yaml"
    ));
    for (name, document) in [
        (
            PROJECT_SCHEMA_FILE,
            serde_json::from_str(&documents[PROJECT_SCHEMA_FILE]).unwrap(),
        ),
        (
            TARGET_SCHEMA_FILE,
            serde_json::from_str(&documents[TARGET_SCHEMA_FILE]).unwrap(),
        ),
        ("bundle.schema.yaml", bundle),
    ] {
        let definitions = &document["$defs"];
        let keys = &definitions["LocalizedText"]["oneOf"][1]["propertyNames"];
        assert_eq!(keys["$ref"], "#/$defs/ExternalId", "{name}");
        let validator = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(&json!({"$defs": definitions, "$ref": "#/$defs/LocalizedText"}))
            .expect("the localized text schema compiles");
        assert!(
            validator.is_valid(&json!({"pt-BR": "Olá", "th": "ก".repeat(256)})),
            "{name}"
        );
        assert!(
            validator.is_valid(&json!({"abcdefgh-abcdefgh-abcdefgh-abcdefgh": "A"})),
            "{name}"
        );
        for invalid in [
            json!({"pt_BR": "A"}),
            json!({"abcdefgh-abcdefgh-abcdefgh-abcdefg-h": "A"}),
            json!({"th": "ก".repeat(257)}),
        ] {
            assert!(!validator.is_valid(&invalid), "{name} accepted {invalid}");
        }
    }
}

#[test]
fn canonical_project_target_and_authority_satisfy_schema_and_reader() {
    assert!(schema(PROJECT_SCHEMA_FILE).is_valid(&yaml_as_json(NORMALIZED_PROJECT)));
    let project = project::read_project("evidence.yaml", NORMALIZED_PROJECT.as_bytes())
        .expect("the canonical project reads")
        .value;
    assert!(schema(TARGET_SCHEMA_FILE).is_valid(&yaml_as_json(NORMALIZED_TARGET)));
    target::read_target("local-target.yaml", NORMALIZED_TARGET.as_bytes())
        .expect("the target reads");
    assert!(schema(TARGET_AUTHORITY_SCHEMA_FILE).is_valid(&yaml_as_json(NORMALIZED_AUTHORITY)));
    target::read_authority(
        "dev-authority.yaml",
        NORMALIZED_AUTHORITY.as_bytes(),
        &project,
    )
    .expect("the authority reads");
}

#[test]
fn target_collision_report_counts_the_file_and_points_to_both_authored_keys() {
    let document = NORMALIZED_TARGET.replacen(
        "secretProviders:",
        "  synthetic_register:\n    endpoints:\n      register:\n        origin: http://127.0.0.1:8081\n        authentication:\n          type: bearer\n          tokenRef: secret:file/synthetic-source-token\nsecretProviders:",
        1,
    );
    let report = target::read_target("local-target.yaml", document.as_bytes())
        .expect_err("separator-lookalike connection IDs must be refused");

    assert_eq!(report.files_checked(), Some(1));
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "evidence.target.connection-id-collision")
        .expect("the connection collision is reported");
    assert_eq!(diagnostic.path, "/connections/synthetic_register");
    let source = diagnostic.source.as_ref().expect("primary source position");
    assert_eq!((source.line, source.column), (Some(44), Some(3)));
    assert_eq!(diagnostic.related.len(), 1);
    assert_eq!(
        diagnostic.related[0].path,
        "/connections/synthetic-register"
    );
    assert_eq!(
        (diagnostic.related[0].line, diagnostic.related[0].column),
        (Some(37), Some(3))
    );
}

#[test]
fn authority_report_sorts_and_bounds_semantic_and_collision_errors_once() {
    let project = project::read_project("evidence.yaml", NORMALIZED_PROJECT.as_bytes())
        .expect("the canonical project reads")
        .value;
    let (prefix, profile_body) = NORMALIZED_AUTHORITY
        .split_once("  standalone-service:\n")
        .expect("the canonical authority has one profile");
    let prefix = prefix.replace("project: standalone-evidence", "project: other-project");
    let mut document = prefix.clone();
    for index in 0..=MAXIMUM_DIAGNOSTICS_PER_FILE {
        document.push_str(&format!("  profile-{index:03}:\n{profile_body}"));
        document.push_str(&format!("  profile_{index:03}:\n{profile_body}"));
    }

    let report = target::read_authority("dev-authority.yaml", document.as_bytes(), &project)
        .expect_err("semantic and separator-collision errors must refuse together");
    assert_eq!(report.files_checked(), Some(1));
    assert_eq!(report.diagnostics().len(), MAXIMUM_DIAGNOSTICS_PER_FILE + 1);
    assert_eq!(report.diagnostics()[0].code, "evidence.authority.project");
    assert_eq!(report.diagnostics()[0].path, "/project");
    let semantic_source = report.diagnostics()[0]
        .source
        .as_ref()
        .expect("semantic source position");
    assert_eq!(
        (semantic_source.line, semantic_source.column),
        (Some(4), Some(10))
    );

    let first_collision = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "evidence.authority.access-profile-id-collision")
        .expect("a positioned collision remains visible");
    assert_eq!(first_collision.path, "/accessProfiles/profile_000");
    assert_eq!(
        first_collision.related[0].path,
        "/accessProfiles/profile-000"
    );
    let first_profile_line = prefix.lines().count() + 1;
    let second_profile_line = first_profile_line + profile_body.lines().count() + 1;
    let collision_source = first_collision
        .source
        .as_ref()
        .expect("collision source position");
    assert_eq!(
        (collision_source.line, collision_source.column),
        (Some(second_profile_line), Some(3))
    );
    assert_eq!(
        (
            first_collision.related[0].line,
            first_collision.related[0].column
        ),
        (Some(first_profile_line), Some(3))
    );

    let overflow = report
        .diagnostics()
        .last()
        .expect("the report has its overflow marker");
    assert_eq!(overflow.code, "config.too-many-problems");
    assert_eq!(
        overflow.message,
        "2 more problems in this file are not shown"
    );
    assert_eq!(overflow.severity, Severity::Error);
}

#[test]
fn target_service_requires_the_runtime_public_origin() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["service"]
        .as_object_mut()
        .expect("the normalized target declares a service")
        .remove("publicOrigin");
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&document));

    let report = target::read_target(
        "local-target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect_err("a target without the runtime's public origin is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.message.contains("`publicOrigin`"))
        .expect("the missing public origin is diagnosed");
    assert_eq!(diagnostic.code, "config.missing-key");
    assert_eq!(diagnostic.path, "/service");
}

fn assert_issuer_display_refusal(document: &Value, suffix: &str, code: &str, message: &str) {
    let path = format!("/service/issuerDisplay{suffix}");
    let bytes = serde_json::to_vec_pretty(document).unwrap();
    let Err(report) = target::read_target("target.json", &bytes) else {
        panic!("expected {code} at {path}");
    };
    let [diagnostic] = report.diagnostics() else {
        panic!("expected one diagnostic at {path}");
    };
    assert_eq!(diagnostic.severity, Severity::Error);
    assert_eq!(diagnostic.code, code, "{path}");
    assert_eq!(diagnostic.path, path);
    assert!(
        diagnostic.message == message,
        "unexpected message at {path}"
    );

    let document = read_document("target.json", &bytes, &Expect::one(&target::TARGET)).unwrap();
    let at = match code {
        "config.missing-key"
        | "config.unknown-key"
        | "evidence.target.display-label"
        | "evidence.target.display-locale" => document.key_span_of(&path),
        _ => document.span_of(&path),
    }
    .unwrap()
    .start;
    let source = diagnostic.source.as_ref().unwrap();
    assert_eq!(
        (source.line, source.column),
        (Some(at.line), Some(at.column)),
        "{path}"
    );
}

#[test]
fn the_target_issuer_display_requires_a_label() {
    let schema = schema(TARGET_SCHEMA_FILE);
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    for display in [
        serde_json::json!({}),
        serde_json::json!({"logo": {"uri": "https://registry.example.org/logo.png"}}),
    ] {
        document["service"]["issuerDisplay"] = display;
        assert!(!schema.is_valid(&document));
        assert_issuer_display_refusal(
            &document,
            "",
            "config.missing-key",
            "the required member `label` is missing",
        );
    }
}

#[test]
fn target_issuer_display_and_logo_are_closed_in_schema_and_reader() {
    let schema = schema(TARGET_SCHEMA_FILE);
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    let uri = "https://registry.example.org/logo.png";
    for (display, path, code, message) in [
        (
            serde_json::json!({"label": "Registry", "order": []}),
            "/order",
            "config.unknown-key",
            "`order` is not a member of this mapping",
        ),
        (
            serde_json::json!({"label": "Registry", "logo": {"uri": uri, "url": uri}}),
            "/logo/url",
            "config.unknown-key",
            "`url` is not a member of this mapping",
        ),
        (
            serde_json::json!({"label": "Registry", "logo": {"altText": "Seal"}}),
            "/logo",
            "config.missing-key",
            "the required member `uri` is missing",
        ),
    ] {
        document["service"]["issuerDisplay"] = display;
        assert!(!schema.is_valid(&document));
        assert_issuer_display_refusal(&document, path, code, message);
    }
}

#[test]
fn target_issuer_display_preserves_plain_and_translated_names_and_optional_branding() {
    let schema = schema(TARGET_SCHEMA_FILE);
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    let uri = "https://registry.example.org/logo.png?v=3";
    let names = serde_json::json!({"en": "Registry", "fr": "Registre"});
    let check = |document: &Value| {
        assert!(schema.is_valid(document));
        let bytes = serde_json::to_vec_pretty(document).unwrap();
        let Ok(decoded) = target::read_target("target.json", &bytes) else {
            panic!("expected a valid issuer display");
        };
        let (governed_service, issuer) = decoded.value.service.governed_values().unwrap();
        let mut service = serde_json::to_value(decoded.value.service).unwrap();
        assert!(service.get("issuerDisplay") == document["service"].get("issuerDisplay"));
        let fields = service.as_object_mut().unwrap();
        let mut expected_issuer = serde_json::json!({"uri": fields.remove("issuer").unwrap()});
        if let Some(display) = fields.remove("issuerDisplay") {
            expected_issuer["display"] = display;
        }
        assert!(issuer == expected_issuer);
        assert!(governed_service == service);
    };
    document["service"]
        .as_object_mut()
        .unwrap()
        .remove("issuerDisplay");
    check(&document);
    for display in [
        serde_json::json!({"label": "Registry"}),
        serde_json::json!({"label": {"fr": "é".repeat(129), "th": "ก".repeat(256)}}),
        serde_json::json!({"label": "Registry", "logo": {"uri": uri}}),
        serde_json::json!({"label": names, "logo": {"uri": uri, "altText": "Seal"}}),
        serde_json::json!({"label": names, "logo": {"uri": uri, "altText": {"fr": "Sceau"}}}),
    ] {
        document["service"]["issuerDisplay"] = display;
        check(&document);
    }
}

#[test]
fn target_issuer_display_checks_the_label_and_each_translation() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    let languages = (1..=33)
        .map(|index| (format!("en-{index}"), serde_json::json!("Registry")))
        .collect();
    for label in [
        serde_json::json!(""),
        serde_json::json!({}),
        serde_json::json!({"th": "ก".repeat(257)}),
        Value::Object(languages),
    ] {
        document["service"]["issuerDisplay"] = serde_json::json!({"label": label});
        assert_issuer_display_refusal(
            &document,
            "/label",
            "evidence.target.display-label",
            "write a label of 1 to 256 characters, in at most 32 languages",
        );
    }
    for tag in ["pt_BR", "pt-br"] {
        document["service"]["issuerDisplay"] =
            serde_json::json!({"label": {"pt-BR": "Registro", (tag): "Registro"}});
        assert_issuer_display_refusal(
            &document,
            &format!("/label/{tag}"),
            "evidence.target.display-locale",
            "write each language as a language tag such as en or pt-BR, once",
        );
    }
    document["service"]["issuerDisplay"] = serde_json::json!({"label": {"fr": "Registre\u{202e}"}});
    assert_issuer_display_refusal(
        &document,
        "/label/fr",
        "evidence.target.display-text",
        "display text contains a character that cannot be shown safely",
    );
}

#[test]
fn target_issuer_display_requires_a_public_https_logo() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    let prefix = "https://registry.example.org/logo.png?v=";
    for uri in [
        "http://registry.example.org/logo.png",
        "https://user@registry.example.org/logo.png",
        "https://:pass@registry.example.org/logo.png",
        "https://",
        &format!("{prefix}{}", "a".repeat(2049 - prefix.len())),
    ] {
        document["service"]["issuerDisplay"] =
            serde_json::json!({"label": "Registry", "logo": {"uri": uri}});
        assert_issuer_display_refusal(
            &document,
            "/logo/uri",
            "evidence.target.display-logo",
            "write the logo as an https URL without a user name or password",
        );
    }
}

#[test]
fn target_issuer_display_checks_alt_text_against_the_issuer_languages() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    let uri = "https://registry.example.org/logo.png";
    for label in [
        serde_json::json!("Registry"),
        serde_json::json!({"en": "Registry"}),
    ] {
        document["service"]["issuerDisplay"] = serde_json::json!({
            "label": label,
            "logo": {"uri": uri, "altText": {"en": "Seal", "fr": "Sceau"}}
        });
        assert_issuer_display_refusal(
            &document,
            "/logo/altText",
            "evidence.target.display-translation",
            "translate altText only into the languages of the label beside it",
        );
    }
    for (alt, path, code, message) in [
        (
            serde_json::json!({"en_US": "Seal"}),
            "/logo/altText/en_US",
            "evidence.target.display-locale",
            "write each language as a language tag such as en or pt-BR, once",
        ),
        (
            serde_json::json!({"en": ""}),
            "/logo/altText",
            "evidence.target.display-label",
            "write a label of 1 to 256 characters, in at most 32 languages",
        ),
    ] {
        document["service"]["issuerDisplay"] = serde_json::json!({
            "label": {"en": "Registry"},
            "logo": {"uri": uri, "altText": alt}
        });
        assert_issuer_display_refusal(&document, path, code, message);
    }
}

#[test]
fn target_assurance_profile_is_the_runtime_closed_vocabulary() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["assuranceProfile"] = serde_json::json!("high-assurance");
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&document));

    let report = target::read_target(
        "local-target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect_err("an unknown runtime assurance profile is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/assuranceProfile")
        .expect("the unknown assurance profile has an exact path");
    assert_eq!(diagnostic.code, "config.unknown-variant");
}

#[test]
fn the_target_schema_and_reader_close_nested_deployment_blocks() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["listener"]["legacyPort"] = serde_json::json!(8080);
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&document));

    let report = target::read_target(
        "local-target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect_err("an unknown nested deployment member is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/listener/legacyPort")
        .expect("the nested unknown member has an exact path");
    assert_eq!(diagnostic.code, "config.unknown-key");
}

/// A 0.44 flat connection keeps its endpoint configuration directly under the
/// connection. Reading it must say where each member moved, not tell the
/// operator to delete the origin, credential and trust profile it carries.
#[test]
fn a_retired_flat_target_connection_names_where_each_member_moved() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["connections"]["synthetic-register"] = serde_json::json!({
        "origin": "http://127.0.0.1:8081",
        "authentication": {
            "type": "static-authorization",
            "tokenRef": "secret:file/synthetic-source-token"
        },
        "tlsTrustProfile": "registry-ca",
        "maximumConcurrency": 4,
        "admissionTimeoutMilliseconds": 1000,
        "tokenTimeoutMilliseconds": 1000
    });

    let report = target::read_target(
        "local-target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect_err("a retired flat connection is refused");
    let diagnostics = report.diagnostics();
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code != "config.unknown-key"),
        "a retired member was reported as unknown: {diagnostics:#?}"
    );
    for member in ["origin", "authentication", "tlsTrustProfile"] {
        let path = format!("/connections/synthetic-register/{member}");
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.path == path)
            .unwrap_or_else(|| panic!("{path} is not diagnosed: {diagnostics:#?}"));
        assert_eq!(diagnostic.code, "config.removed-key");
        assert!(
            diagnostic.suggested_action.contains(&format!(
                "connections.<id>.endpoints.<pack endpoint id>.{member}"
            )),
            "{path} does not say where it moved: {}",
            diagnostic.suggested_action
        );
        assert!(
            diagnostic
                .suggested_action
                .contains("authoring-form/#migrate-a-retired-source-project"),
            "{path} does not link the migration: {}",
            diagnostic.suggested_action
        );
    }
    for member in [
        "maximumConcurrency",
        "admissionTimeoutMilliseconds",
        "tokenTimeoutMilliseconds",
    ] {
        let path = format!("/connections/synthetic-register/{member}");
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.path == path)
            .unwrap_or_else(|| panic!("{path} is not diagnosed: {diagnostics:#?}"));
        assert_eq!(diagnostic.code, "config.removed-key");
        assert!(
            diagnostic
                .suggested_action
                .contains("attemptTimeoutMilliseconds")
                && diagnostic.suggested_action.contains("sourceAcquisition"),
            "{path} does not name the budgets that replace it: {}",
            diagnostic.suggested_action
        );
    }
    // Concurrency left the authored target but not the deployment: the
    // operator still sets it in the runtime file, so the refusal names that
    // member instead of only saying to delete it.
    let concurrency = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.path == "/connections/synthetic-register/maximumConcurrency")
        .expect("maximumConcurrency is diagnosed");
    assert!(
        concurrency
            .suggested_action
            .contains("sourceConnections.<id>.endpoints.<id>.maximumConcurrency"),
        "maximumConcurrency does not name its runtime member: {}",
        concurrency.suggested_action
    );
    for member in ["admissionTimeoutMilliseconds", "tokenTimeoutMilliseconds"] {
        let path = format!("/connections/synthetic-register/{member}");
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.path == path)
            .expect("retired timeout is diagnosed");
        assert!(
            !diagnostic.suggested_action.contains("maximumConcurrency"),
            "{path} points at the concurrency member: {}",
            diagnostic.suggested_action
        );
    }
}

/// Task-grant claim names are the fixed `registry_*` names Casework and the
/// exchange issuer write, so a target that renames them is refused by the
/// schema and by the reader, which names the edit to make.
#[test]
fn a_target_task_grant_claim_name_mapping_is_refused_as_removed() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["authentication"]["oidc"]["claims"] =
        serde_json::json!({"grantId": "registry_grant_id"});
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&document));
    let report = target::read_target(
        "local-target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect_err("the removed member is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/authentication/oidc/claims")
        .unwrap_or_else(|| panic!("the removed member is named: {}", report.render_human()));
    assert_eq!(diagnostic.code, "config.removed-key");
    assert!(
        diagnostic.suggested_action.contains("registry_grant_id"),
        "{}",
        diagnostic.suggested_action
    );
}

#[test]
fn the_target_model_retains_complete_production_deployment_options() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["assuranceProfile"] = serde_json::json!("production");
    document["package"]["expectedDigest"] = serde_json::json!(format!("sha256:{}", "0".repeat(64)));
    document["listener"] = serde_json::json!({
        "bind":"0.0.0.0:8080", "networkExposure":"container-private",
        "tlsTermination":"operator-controlled-upstream", "trustProxyIdentityHeaders":false,
        "maximumRequestBytes":65536, "maximumConcurrentRequests":64,
        "requestTimeoutMilliseconds":10000, "shutdownGraceMilliseconds":30000
    });
    document["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"] =
        serde_json::json!(["service-client"]);
    document["authentication"]["oidc"]["issuers"]["primary"]["assertionIssuers"] =
        serde_json::json!({"service-client":["urn:example:issuer:grants"]});
    document["authentication"]["oidc"]["actorClaim"] = serde_json::json!("actor");
    document["authentication"]["oidc"]["issuers"]["primary"]["tlsTrustProfile"] =
        serde_json::json!("private-ca");
    document["authentication"]["oidc"]["issuers"]["primary"]["revokedKeyIds"] =
        serde_json::json!([]);
    document["connections"] = serde_json::json!({
        "none":{"endpoints":{"source":{"origin":"http://127.0.0.1:8081","authentication":{"type":"none"}}}},
        "basic":{"endpoints":{"source":{"origin":"https://basic.invalid","authentication":{"type":"basic","usernameRef":"secret:file/user","passwordRef":"secret:file/password"}}}},
        "bearer":{"endpoints":{"source":{"origin":"https://bearer.invalid","authentication":{"type":"bearer","tokenRef":"secret:file/token","scheme":"Bearer"}}}},
        "authorization":{"endpoints":{"source":{"origin":"https://authorization.invalid","authentication":{"type":"static-authorization","tokenRef":"secret:file/token"}}}},
        "api-key":{"endpoints":{"source":{"origin":"https://api.invalid","authentication":{"type":"static-api-key","headerName":"X-Api-Key","valueRef":"secret:file/api-key"}}}},
        "oauth-secret":{"endpoints":{"source":{"origin":"https://oauth.invalid","authentication":{"type":"oauth2-client-credentials","tokenEndpoint":"https://issuer.invalid/token","clientIdRef":"secret:file/client-id","clientSecretRef":"secret:file/client-secret","scope":"evidence.read","audience":"evidence","resource":"urn:example:resource","credentialPlacement":"basic-header","maximumCacheSeconds":300,"assumedLifetimeSeconds":300},"tlsTrustProfile":"private-ca","attemptTimeoutMilliseconds":2000}}},
        "oauth-jwt":{"endpoints":{"source":{"origin":"https://jwt.invalid","authentication":{"type":"oauth2-private-key-jwt","tokenEndpoint":"https://issuer.invalid/token","clientIdRef":"secret:file/client-id","clientAssertionKeyRef":"secret:file/client-key","clientAssertionAudience":"urn:example:issuer","scope":"evidence.read","audience":"evidence","resource":"urn:example:resource","maximumCacheSeconds":300,"assumedLifetimeSeconds":300}}}}
    });
    document["secretProviders"]["environment"] = serde_json::json!({});
    document["signer"] = serde_json::json!({
        "type":"transit", "algorithm":"ES256", "publicJwkFile":"public-keys/active.jwk.json",
        "unixSocketPath":"/run/evidence/transit.sock", "mount":"transit",
        "keyName":"evidence-signing", "keyVersion":7, "attemptTimeoutMilliseconds":2000
    });
    document["audit"] = serde_json::json!({
        "hashKeyRef":"secret:file/audit-hmac-key", "hashKeyVersion":1,
        "destination":"file", "path":"/var/lib/evidence/audit.jsonl",
        "rotateBytes":104857600, "retentionDays":90
    });
    document["publication"] = serde_json::json!({
        "serviceId":"urn:example:service:evidence", "title":"Evidence",
        "description":"Governed Evidence service", "endpointUrl":"https://evidence.invalid",
        "jurisdictions":["urn:example:jurisdiction"],
        "publisherId":"urn:example:publisher", "operatorId":"urn:example:operator"
    });
    document["responseFormats"] = serde_json::json!([
        "signed-jws",
        "unsigned-json",
        "sd-jwt-vc",
        "sd-jwt-vc-batch"
    ]);
    document["outboundTls"] = serde_json::json!({
        "systemRoots":true,
        "trustProfiles":{"private-ca":{"caBundleFile":"/etc/evidence/private-ca.pem"}}
    });
    document["extracts"] =
        serde_json::json!({"registry-snapshot":{"path":"/var/lib/evidence/registry.sqlite"}});

    assert!(schema(TARGET_SCHEMA_FILE).is_valid(&document));
    target::read_target(
        "target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect("the complete retained target surface reads");
}

#[test]
fn target_admission_gates_are_exact_in_schema_and_reader() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["authentication"]["oidc"]["requiredScopes"] = serde_json::json!("everything");
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&document));
    let report = target::read_target(
        "target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect_err("an unknown admission keyword is refused");
    assert_eq!(
        report.diagnostics()[0].path,
        "/authentication/oidc/requiredScopes"
    );
}

fn assert_target_value_refused(document: &Value, pointer: &str) {
    assert!(
        !schema(TARGET_SCHEMA_FILE).is_valid(document),
        "target schema accepted an invalid value at {pointer}",
    );
    let report = target::read_target(
        "target.yaml",
        &serde_json::to_vec(document).expect("target renders"),
    )
    .expect_err("the target reader refuses the invalid scalar or collection");
    assert!(
        report
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.path == pointer),
        "the refusal did not retain {pointer}: {}",
        report.render_human(),
    );
    assert!(!report.render_human().contains("TARGET-PRIVATE-CANARY"));
}

#[test]
fn target_secret_references_use_one_shared_syntax_at_every_retained_position() {
    let base = yaml_as_json(NORMALIZED_TARGET);
    let variants = [
        (
            serde_json::json!({"type":"basic","usernameRef":"secret:env/SOURCE_USER","passwordRef":"secret:file/password"}),
            vec!["usernameRef", "passwordRef"],
        ),
        (
            serde_json::json!({"type":"bearer","tokenRef":"secret:file/token"}),
            vec!["tokenRef"],
        ),
        (
            serde_json::json!({"type":"static-authorization","tokenRef":"secret:file/token"}),
            vec!["tokenRef"],
        ),
        (
            serde_json::json!({"type":"static-api-key","headerName":"X-Api-Key","valueRef":"secret:file/api-key"}),
            vec!["valueRef"],
        ),
        (
            serde_json::json!({"type":"oauth2-client-credentials","tokenEndpoint":"https://issuer.invalid/token","clientIdRef":"secret:env/CLIENT_ID","clientSecretRef":"secret:file/client-secret","credentialPlacement":"basic-header","maximumCacheSeconds":300}),
            vec!["clientIdRef", "clientSecretRef"],
        ),
        (
            serde_json::json!({"type":"oauth2-private-key-jwt","tokenEndpoint":"https://issuer.invalid/token","clientIdRef":"secret:env/CLIENT_ID","clientAssertionKeyRef":"secret:file/client-key","clientAssertionAudience":"https://issuer.invalid","maximumCacheSeconds":300}),
            vec!["clientIdRef", "clientAssertionKeyRef"],
        ),
    ];
    for (authentication, members) in variants {
        let mut valid = base.clone();
        valid["connections"]["probe"] = serde_json::json!({
            "endpoints":{"source":{"origin":"https://source.invalid", "authentication":authentication}}
        });
        assert!(schema(TARGET_SCHEMA_FILE).is_valid(&valid));
        target::read_target("target.yaml", &serde_json::to_vec(&valid).unwrap())
            .expect("valid shared references read");
        for member in members {
            let mut invalid = valid.clone();
            invalid["connections"]["probe"]["endpoints"]["source"]["authentication"][member] =
                serde_json::json!("TARGET-PRIVATE-CANARY");
            assert_target_value_refused(
                &invalid,
                &format!("/connections/probe/endpoints/source/authentication/{member}"),
            );
        }
    }
    for pointer in [
        "/signer/privateKeyRef",
        "/audit/hashKeyRef",
        "/subjectBinding/secretRef",
    ] {
        for invalid in [
            "TARGET-PRIVATE-CANARY",
            "secret:file/../escape",
            "secret:env/lowercase",
            "secret:file/nested/key",
        ] {
            let mut document = base.clone();
            *document
                .pointer_mut(pointer)
                .expect("canonical reference exists") = serde_json::json!(invalid);
            assert_target_value_refused(&document, pointer);
        }
    }
}

#[test]
fn target_digest_syntax_is_checked_before_runtime_delegation() {
    for invalid in [
        "TARGET-PRIVATE-CANARY".to_owned(),
        format!("sha512:{}", "a".repeat(64)),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "a".repeat(63)),
        format!("sha256:{}", "a".repeat(65)),
    ] {
        let mut document = yaml_as_json(NORMALIZED_TARGET);
        document["package"]["expectedDigest"] = serde_json::json!(invalid);
        assert_target_value_refused(&document, "/package/expectedDigest");
    }
}

#[test]
fn target_identifiers_and_protocol_constants_keep_their_meaning() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["service"]["issuer"] = serde_json::json!("urn:Example:Issuer:é");
    document["authentication"]["oidc"]["issuers"]["primary"]["assertionIssuers"] =
        serde_json::json!({"urn:Example.Client:1":["urn:Example:Issuer:1"]});
    document["authentication"]["oidc"]["issuers"]["primary"]["algorithms"] =
        serde_json::json!(["ES256", "EdDSA", "RS256"]);
    document["authentication"]["oidc"]["issuers"]["primary"]["accessTokenType"] =
        serde_json::json!("JWT");
    assert!(schema(TARGET_SCHEMA_FILE).is_valid(&document));
    let target = target::read_target("target.yaml", &serde_json::to_vec(&document).unwrap())
        .expect("external identifiers and exact protocol values read")
        .value;
    let (_, issuer) = target.service.governed_values().unwrap();
    assert_eq!(issuer["uri"], "urn:Example:Issuer:é");
    let governed = target.authentication.governed_value().unwrap();
    assert_eq!(
        governed["oidc"]["issuers"]["primary"]["assertionIssuers"]["urn:Example.Client:1"][0],
        "urn:Example:Issuer:1"
    );
    assert_eq!(
        governed["oidc"]["issuers"]["primary"]["algorithms"],
        document["authentication"]["oidc"]["issuers"]["primary"]["algorithms"]
    );
    assert_eq!(
        governed["oidc"]["issuers"]["primary"]["accessTokenType"],
        document["authentication"]["oidc"]["issuers"]["primary"]["accessTokenType"]
    );

    for invalid in [
        "relative-identifier".to_owned(),
        "urn:example:with space".to_owned(),
        "urn:example:with\u{2000}space".to_owned(),
        format!("urn:{}", "a".repeat(509)),
    ] {
        let mut document = document.clone();
        document["service"]["issuer"] = serde_json::json!(invalid);
        assert_target_value_refused(&document, "/service/issuer");
    }
    let mut invalid = document;
    invalid["authentication"]["oidc"]["issuers"]["primary"]["algorithms"] =
        serde_json::json!(["es256"]);
    assert_target_value_refused(
        &invalid,
        "/authentication/oidc/issuers/primary/algorithms/0",
    );
}

/// A target issuer states which clients it admits. An omitted member is
/// refused, never read as admission of every client (CFG-EMPTY-3).
#[test]
fn a_target_issuer_states_its_allowed_clients() {
    let schema = schema(TARGET_SCHEMA_FILE);
    let issuer = "/authentication/oidc/issuers/primary";
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    let mut omitted = document.pointer(issuer).unwrap().clone();
    omitted.as_object_mut().unwrap().remove("allowedClients");
    let refusal = |entry: Value| {
        let mut document = document.clone();
        *document.pointer_mut(issuer).unwrap() = entry;
        assert!(!schema.is_valid(&document));
        let report = target::read_target("target.yaml", &serde_json::to_vec(&document).unwrap())
            .expect_err("a target without a client decision is refused");
        let [diagnostic] = report.diagnostics() else {
            panic!("expected one refusal: {report:?}");
        };
        assert!(diagnostic.source.is_some(), "{diagnostic:?}");
        diagnostic.clone()
    };

    let missing = refusal(omitted.clone());
    assert_eq!(missing.code, "config.missing-key");
    // The shared reader places a missing member at the mapping that lacks it.
    assert_eq!(missing.path, issuer);
    assert_eq!(
        missing.message,
        "the required member `allowedClients` is missing"
    );
    assert_eq!(
        missing.suggested_action,
        "Add `allowedClients`: list the OAuth clients whose access tokens are admitted, or write unrestricted to admit every client the issuer signs for."
    );

    let mut empty = omitted.clone();
    empty["allowedClients"] = serde_json::json!([]);
    let empty = refusal(empty);
    assert_eq!(empty.code, "config.invalid-value");
    assert_eq!(empty.path, format!("{issuer}/allowedClients"));
    assert_eq!(
        empty.message,
        "expected unrestricted or a non-empty list of admitted values"
    );

    let mut unrestricted = omitted.clone();
    unrestricted["allowedClients"] = serde_json::json!("unrestricted");
    *document.pointer_mut(issuer).unwrap() = unrestricted.clone();
    assert!(schema.is_valid(&document));
    let target = target::read_target("target.yaml", &serde_json::to_vec(&document).unwrap())
        .expect("the explicit keyword reads")
        .value;
    let mut governed = omitted;
    governed["allowedClients"] = serde_json::json!("unrestricted");
    governed["revokedKeyIds"] = serde_json::json!([]);
    let mut expected = document["authentication"].clone();
    expected["oidc"]["issuers"]["primary"] = governed;
    assert_eq!(target.authentication.governed_value().unwrap(), expected);
}

#[test]
fn target_assertion_issuer_admission_is_bounded_and_empty_connections_grant_none() {
    let mut valid = yaml_as_json(NORMALIZED_TARGET);
    valid["connections"] = serde_json::json!({});
    valid["authentication"]["oidc"]["issuers"]["primary"]["assertionIssuers"] = Value::Object(
        (0..32)
            .map(|client| {
                (
                    format!("urn:Client:{client}"),
                    serde_json::json!((0..8)
                        .map(|issuer| format!("issuer-{issuer}"))
                        .collect::<Vec<_>>()),
                )
            })
            .collect(),
    );
    assert!(schema(TARGET_SCHEMA_FILE).is_valid(&valid));
    let decoded = target::read_target("target.yaml", &serde_json::to_vec(&valid).unwrap())
        .expect("explicit empty HTTP binding map and exact admission bounds read");
    assert!(decoded.value.connections.is_empty());
    for invalid in [
        serde_json::json!({}),
        serde_json::json!({"client":[]}),
        serde_json::json!({"client":[""]}),
        serde_json::json!({"client":["issuer","issuer"]}),
        serde_json::json!({"client":["a".repeat(513)]}),
        serde_json::json!({"a".repeat(129):["issuer"]}),
        Value::Object(
            (0..33)
                .map(|client| (format!("client-{client}"), serde_json::json!(["issuer"])))
                .collect(),
        ),
        serde_json::json!({"client":(0..9).map(|issuer| format!("issuer-{issuer}")).collect::<Vec<_>>()}),
    ] {
        let mut document = valid.clone();
        document["authentication"]["oidc"]["issuers"]["primary"]["assertionIssuers"] = invalid;
        assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&document));
        assert!(
            target::read_target("target.yaml", &serde_json::to_vec(&document).unwrap()).is_err()
        );
    }
    let mut omitted = valid;
    omitted.as_object_mut().unwrap().remove("connections");
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&omitted));
    let refusal = target::read_target("target.yaml", &serde_json::to_vec(&omitted).unwrap())
        .expect_err("connection choice must remain explicit");
    assert_eq!(refusal.diagnostics()[0].code, "config.missing-key");
}

#[test]
fn every_retired_question_corpus_case_is_refused_as_a_normalized_project() {
    let schema = schema(PROJECT_SCHEMA_FILE);
    for (departure, document) in
        std::iter::once(&("the former valid base", VALID_QUESTION)).chain(REJECTED_QUESTIONS.iter())
    {
        let document = format!("{QUESTION_ENVELOPE}{document}");
        assert!(
            !schema.is_valid(&yaml_as_json(&document)),
            "the normalized schema accepts {departure}",
        );
        assert!(
            project::read_project("evidence.yaml", document.as_bytes()).is_err(),
            "the normalized reader accepts {departure}",
        );
    }
}

#[test]
fn retired_parallel_authoring_documents_are_refused_as_normalized_projects() {
    let schema = schema(PROJECT_SCHEMA_FILE);
    for (departure, document) in REJECTED_MARKERS {
        assert!(
            !schema.is_valid(&yaml_as_json(document)),
            "the normalized schema accepts {departure}",
        );
        assert!(
            project::read_project("evidence.yaml", document.as_bytes()).is_err(),
            "the normalized reader accepts {departure}",
        );
    }
    for document in [
        "apiVersion: id.registrystack.org/formats/evidence/source/v1alpha1\nkind: EvidenceSource\ntype: http-json\n",
        "apiVersion: id.registrystack.org/formats/evidence/selector/v1alpha1\nkind: EvidenceSelector\nfields: {}\n",
        "apiVersion: id.registrystack.org/formats/evidence/access-policy/v1alpha1\nkind: EvidenceAccessPolicy\nid: old\nquestions: [old]\n",
    ] {
        assert!(!schema.is_valid(&yaml_as_json(document)));
        assert!(project::read_project("evidence.yaml", document.as_bytes()).is_err());
    }
}

#[test]
fn a_missing_source_passes_shape_validation_and_is_diagnosed_at_its_reference() {
    let document =
        NORMALIZED_PROJECT.replacen("source: person-record", "source: missing-source", 1);
    assert!(
        schema(PROJECT_SCHEMA_FILE).is_valid(&yaml_as_json(&document)),
        "cross-member references are semantic",
    );
    let report = project::read_project("evidence.yaml", document.as_bytes()).unwrap_err();
    assert_eq!(report.files_checked(), Some(1));
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "evidence.project.acquisition-source")
        .expect("the missing source is diagnosed");
    assert_eq!(
        diagnostic.path,
        "/assertionDefinitions/adult-status/acquisition/source"
    );
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
}

#[test]
fn a_label_accepts_text_or_a_language_map() {
    let schema = schema(PROJECT_SCHEMA_FILE);
    let mut document = yaml_as_json(NORMALIZED_PROJECT);
    for label in [
        serde_json::json!("Adult status"),
        serde_json::json!({"pt-BR": "Maioridade", "ar": "بالغ\u{200f}", "en": "Adult"}),
    ] {
        let definition = &mut document["assertionDefinitions"]["adult-status"];
        definition["label"] = label.clone();
        definition["outputs"]["adult"]["label"] = label.clone();
        assert!(schema.is_valid(&document));
        let bytes = serde_json::to_vec(&document).unwrap();
        let decoded = project::read_project("evidence.json", &bytes)
            .unwrap_or_else(|report| panic!("{}", report.render_human()));
        let project = serde_json::to_value(decoded.value).unwrap();
        let definition = &project["assertionDefinitions"]["adult-status"];
        assert_eq!(definition["label"], label);
        assert_eq!(definition["outputs"]["adult"]["label"], label);
    }
}

#[test]
fn project_display_is_optional_and_closed_in_schema_and_reader() {
    let schema = schema(PROJECT_SCHEMA_FILE);
    let mut document = project_with_boolean_outputs(3);
    let definition = &mut document["assertionDefinitions"]["adult-status"];
    definition["label"] = serde_json::json!({"en": "Adult status", "fr": "Majorité"});
    let check_display = |document: &Value| {
        assert!(schema.is_valid(document));
        let bytes = serde_json::to_vec_pretty(document).unwrap();
        let Ok(decoded) = project::read_project("evidence.json", &bytes) else {
            panic!("expected a valid project display");
        };
        let round_trip = serde_json::to_value(decoded.value).unwrap();
        let path = "/assertionDefinitions/adult-status/display";
        assert!(round_trip.pointer(path) == document.pointer(path));
    };
    check_display(&document);
    for display in [
        serde_json::json!({"order": ["output-3", "output-1"]}),
        serde_json::json!({"logo": {
            "uri": "https://registry.example.org/logo.png?v=3",
            "altText": "Seal"
        }}),
        serde_json::json!({
            "logo": {"uri": "https://registry.example.org/logo.png", "altText": {"fr": "Sceau"}},
            "backgroundColor": "#12107c",
            "textColor": "#FFFFFF"
        }),
    ] {
        document["assertionDefinitions"]["adult-status"]["display"] = display;
        check_display(&document);
    }

    document["assertionDefinitions"]["adult-status"]["display"]["backgroundImage"] =
        serde_json::json!("https://registry.example.org/image.png");
    assert!(!schema.is_valid(&document));
    let bytes = serde_json::to_vec_pretty(&document).unwrap();
    let Err(report) = project::read_project("evidence.json", &bytes) else {
        panic!("expected an unknown display key to be refused");
    };
    let [diagnostic] = report.diagnostics() else {
        panic!("expected one unknown display key diagnostic");
    };
    assert_eq!(diagnostic.severity, Severity::Error);
    assert_eq!(diagnostic.code, "config.unknown-key");
    assert_eq!(
        diagnostic.path,
        "/assertionDefinitions/adult-status/display/backgroundImage"
    );
    let document = read_document("evidence.json", &bytes, &Expect::one(&project::PROJECT)).unwrap();
    let at = document.key_span_of(&diagnostic.path).unwrap().start;
    let source = diagnostic.source.as_ref().unwrap();
    assert_eq!(
        (source.line, source.column),
        (Some(at.line), Some(at.column))
    );
}

#[test]
fn duplicate_label_warnings_compare_within_one_language() {
    use serde_json::json;

    for (first, second, collision) in [
        (json!("Café"), json!("CAFE\u{301}"), Some(("", ""))),
        (json!({"fr": "Café"}), json!({"en": "Café"}), None),
        (json!("Café"), json!({"fr": "Café"}), None),
        (
            json!({"en": "Coffee", "fr": "Café"}),
            json!({"en": "Drink", "FR": "CAFE\u{301}\u{200f}"}),
            Some(("/fr", "/FR")),
        ),
    ] {
        let mut document = project_with_boolean_outputs(2);
        let definitions = &mut document["assertionDefinitions"];
        definitions["adult-status"]["label"] = first.clone();
        definitions["residence-region"]["label"] = second.clone();
        let outputs = &mut definitions["adult-status"]["outputs"];
        outputs["output-1"]["label"] = first;
        outputs["output-2"]["label"] = second;
        let bytes = serde_json::to_vec_pretty(&document).unwrap();
        let decoded = project::read_project("evidence.json", &bytes)
            .unwrap_or_else(|report| panic!("{}", report.render_human()));
        let warnings = decoded.document.warnings();
        let Some((left, right)) = collision else {
            assert!(warnings.diagnostics().is_empty(), "{warnings:#?}");
            continue;
        };
        assert_eq!(warnings.diagnostics().len(), 2, "{warnings:#?}");
        for (code, message, original, duplicate) in [
            (
                "evidence.project.duplicate-assertion-label",
                "assertion definitions `adult-status` and `residence-region` have display text that compares the same",
                "/assertionDefinitions/adult-status/label",
                "/assertionDefinitions/residence-region/label",
            ),
            (
                "evidence.project.duplicate-output-label",
                "assertion outputs `output-1` and `output-2` have display text that compares the same",
                "/assertionDefinitions/adult-status/outputs/output-1/label",
                "/assertionDefinitions/adult-status/outputs/output-2/label",
            ),
        ] {
            let warning = warnings.diagnostics().iter().find(|d| d.code == code).expect(code);
            assert_eq!(warning.severity, Severity::Warning);
            assert_eq!(warning.message, message);
            assert_eq!(warning.path, format!("{duplicate}{right}"));
            assert_eq!(warning.related.len(), 1);
            assert_eq!(warning.related[0].path, format!("{original}{left}"));
            let source = warning.source.as_ref().unwrap();
            let at = decoded.document.span_of(&warning.path).unwrap().start;
            assert_eq!((source.line, source.column), (Some(at.line), Some(at.column)));
            let related = &warning.related[0];
            let at = decoded.document.span_of(&related.path).unwrap().start;
            assert_eq!((related.line, related.column), (Some(at.line), Some(at.column)));
        }
    }
}

#[test]
fn project_check_keeps_a_positioned_duplicate_source_label_warning() {
    let mut document = yaml_as_json(NORMALIZED_PROJECT);
    document["sources"]["person-record"]["label"] = serde_json::json!("Registry source");
    document["sources"]["licence-record"]["label"] = serde_json::json!("registry source");
    let bytes = serde_json::to_vec(&document).expect("the project renders");
    let decoded = project::read_project("evidence.json", &bytes)
        .unwrap_or_else(|report| panic!("{}", report.render_human()));
    let warnings = decoded.document.warnings();
    let finding = warnings
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "evidence.project.duplicate-source-label")
        .expect("the duplicate label warning survives project decoding");
    assert_eq!(finding.path, "/sources/person-record/label");
    assert_eq!(finding.related[0].path, "/sources/licence-record/label");
    assert!(finding.message.contains("`person-record`"));
    assert!(finding.message.contains("`licence-record`"));
    assert!(!finding.message.contains("Registry source"));
}

#[test]
fn project_check_keeps_duplicate_label_warnings_beside_semantic_errors() {
    let missing = NORMALIZED_PROJECT.replacen("source: person-record", "source: missing-source", 1);
    let mut document = yaml_as_json(&missing);
    document["sources"]["person-record"]["label"] = serde_json::json!("Registry source");
    document["sources"]["licence-record"]["label"] = serde_json::json!("registry source");
    let bytes = serde_json::to_vec(&document).expect("the project renders");
    let report = project::read_project("evidence.json", &bytes)
        .expect_err("the missing source refuses the project");
    assert_eq!(report.files_checked(), Some(1));
    for code in [
        "evidence.project.duplicate-source-label",
        "evidence.project.acquisition-source",
    ] {
        assert!(
            report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "missing {code}: {report:#?}"
        );
    }
}

#[test]
fn project_check_refuses_separator_lookalikes_in_the_selector_profile_namespace() {
    let mut document = yaml_as_json(NORMALIZED_PROJECT);
    document["lookups"]["record_by_id"] = document["lookups"]["record-by-id"].clone();
    let bytes = serde_json::to_vec(&document).expect("the project renders");
    let report = project::read_project("evidence.json", &bytes)
        .expect_err("separator-lookalike definitions must be refused");
    assert_eq!(report.files_checked(), Some(1));
    let finding = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "evidence.project.selector-profile-id-collision")
        .expect("the selector profile collision has its own finding");
    assert_eq!(finding.path, "/lookups/record_by_id");
    assert_eq!(finding.related[0].path, "/lookups/record-by-id");
    assert!(finding.message.contains("`record-by-id`"));
    assert!(finding.message.contains("`record_by_id`"));
}

#[test]
fn project_check_bounds_mixed_semantic_errors_and_duplicate_label_warnings_once() {
    let mut document = yaml_as_json(NORMALIZED_PROJECT);
    document["lookups"]["record-by-id"]["maximumAggregateBytes"] = serde_json::json!(32);
    let template = document["derivations"]["derive-adult-status"].clone();
    let functions = document["derivations"]
        .as_object_mut()
        .expect("the canonical derivations are a map");
    for index in 0..=MAXIMUM_DIAGNOSTICS_PER_FILE {
        let mut function = template.clone();
        function["label"] = serde_json::json!("Repeated function label");
        functions.insert(format!("extra-function-{index}"), function);
    }

    let bytes = serde_json::to_vec(&document).expect("the project renders");
    let report = project::read_project("evidence.json", &bytes)
        .expect_err("the invalid bounds refuse the project beside capped warnings");
    assert_eq!(report.files_checked(), Some(1));
    assert_eq!(report.diagnostics().len(), MAXIMUM_DIAGNOSTICS_PER_FILE + 1);
    assert_eq!(report.warning_count(), MAXIMUM_DIAGNOSTICS_PER_FILE);
    let semantic_error_is_visible = report.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "evidence.project.selector-field-bounds"
            && diagnostic.severity == Severity::Error
    });
    assert!(report.has_errors());
    assert!(report
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "evidence.project.duplicate-derivation-label"));
    let marker = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "config.too-many-problems")
        .expect("the per-file overflow is reported");
    assert_eq!(marker.message, "1 more problem in this file is not shown");
    if !semantic_error_is_visible {
        assert_eq!(marker.severity, Severity::Error);
    }
}

#[test]
fn a_bad_typed_value_is_rejected_by_schema_and_reader_at_the_authored_field() {
    let document = NORMALIZED_PROJECT.replacen(
        "maximumAggregateBytes: 64",
        "maximumAggregateBytes: \"64\"",
        1,
    );
    assert!(!schema(PROJECT_SCHEMA_FILE).is_valid(&yaml_as_json(&document)));
    let report = project::read_project("evidence.yaml", document.as_bytes()).unwrap_err();
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(
        diagnostic.path,
        "/lookups/record-by-id/maximumAggregateBytes"
    );
    assert_eq!(diagnostic.source.as_ref().unwrap().file, "evidence.yaml");
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
}

#[test]
fn source_function_refs_are_closed_while_derivation_calls_expose_bindings() {
    let mut retired = yaml_as_json(NORMALIZED_PROJECT);
    retired["sources"]["person-record"]["extract"] =
        serde_json::json!({"function":"extract-person","parameters":{}});
    assert!(!schema(PROJECT_SCHEMA_FILE).is_valid(&retired));
    assert!(project::read_project(
        "evidence.yaml",
        &serde_json::to_vec(&retired).expect("project renders")
    )
    .is_err());

    let document = NORMALIZED_PROJECT.replacen(
        "derive:\n      derivation: derive-adult-status",
        "derive:\n      derivation: derive-adult-status\n      parameters:\n        threshold: 18\n      selectorInputs: []",
        1,
    );
    assert!(schema(PROJECT_SCHEMA_FILE).is_valid(&yaml_as_json(&document)));
}

#[test]
fn a_definition_cannot_declare_an_empty_output_set() {
    let mut document = yaml_as_json(NORMALIZED_PROJECT);
    document["assertionDefinitions"]["adult-status"]["outputs"] = serde_json::json!({});
    assert!(!schema(PROJECT_SCHEMA_FILE).is_valid(&document));
    let bytes = serde_json::to_vec(&document).expect("the project renders");
    assert!(project::read_project("evidence.yaml", &bytes).is_err());
}

#[test]
fn project_output_ceiling_matches_the_runtime_requirement_ceiling() {
    let maximum = project_with_boolean_outputs(project::MAX_OUTPUTS_PER_ASSERTION);
    assert!(schema(PROJECT_SCHEMA_FILE).is_valid(&maximum));
    let bytes = serde_json::to_vec(&maximum).expect("the project renders");
    project::read_project("evidence.yaml", &bytes)
        .expect("the runtime requirement ceiling is accepted by authoring");

    let over_limit = project_with_boolean_outputs(project::MAX_OUTPUTS_PER_ASSERTION + 1);
    assert!(!schema(PROJECT_SCHEMA_FILE).is_valid(&over_limit));
    let bytes = serde_json::to_vec(&over_limit).expect("the project renders");
    let report = project::read_project("evidence.yaml", &bytes)
        .expect_err("one output beyond the runtime requirement ceiling is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "evidence.project.output-count")
        .expect("the output ceiling is diagnosed");
    assert_eq!(
        diagnostic.path,
        "/assertionDefinitions/adult-status/outputs"
    );
    assert_eq!(
        diagnostic.message,
        "declare between one and 16 public Outputs"
    );
}

#[test]
fn authority_references_are_checked_without_unioning_grants() {
    let project = project::read_project("evidence.yaml", NORMALIZED_PROJECT.as_bytes())
        .unwrap()
        .value;
    let document = NORMALIZED_AUTHORITY.replacen(
        "definition: adult-status",
        "definition: missing-definition",
        1,
    );
    assert!(schema(TARGET_AUTHORITY_SCHEMA_FILE).is_valid(&yaml_as_json(&document)));
    let report =
        target::read_authority("dev-authority.yaml", document.as_bytes(), &project).unwrap_err();
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "evidence.authority.definition")
        .expect("the missing definition is diagnosed");
    assert_eq!(
        diagnostic.path,
        "/accessProfiles/standalone-service/grants/0/definition"
    );
}

#[test]
fn retired_target_documents_are_refused() {
    for document in [
        "apiVersion: id.registrystack.org/formats/evidence/target-governance/v1alpha1\nkind: EvidenceTargetGovernance\nassuranceProfile: local\n",
        "apiVersion: id.registrystack.org/formats/evidence/target-settings/v1alpha1\nkind: EvidenceTargetSettings\ngovernance: {}\nruntime: {}\n",
    ] {
        assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&yaml_as_json(document)));
        assert!(target::read_target("local-target.yaml", document.as_bytes()).is_err());
    }
}

#[test]
fn target_signing_maximum_is_optional_and_retained_when_stated() {
    let absent = yaml_as_json(NORMALIZED_TARGET);
    assert!(absent.get("signing").is_none());
    let decoded = target::read_target(
        "target.yaml",
        &serde_json::to_vec(&absent).expect("target renders"),
    )
    .expect("a target without a signing block reads");
    assert!(decoded.value.signing.is_none());

    for seconds in [1_u64, 604_800, 31_536_000, 315_360_000] {
        let mut document = yaml_as_json(NORMALIZED_TARGET);
        document["signing"] = serde_json::json!({"maximumAssertionValiditySeconds": seconds});
        assert!(
            schema(TARGET_SCHEMA_FILE).is_valid(&document),
            "the target schema refused a signing maximum of {seconds}",
        );
        let decoded = target::read_target(
            "target.yaml",
            &serde_json::to_vec(&document).expect("target renders"),
        )
        .expect("a stated signing maximum reads");
        let signing = decoded.value.signing.expect("the signing block is kept");
        assert_eq!(signing.maximum_assertion_validity_seconds.get(), seconds);
    }
}

#[test]
fn target_signing_maximum_is_bounded_like_the_runtime() {
    for seconds in [0_u64, 315_360_001] {
        let mut document = yaml_as_json(NORMALIZED_TARGET);
        document["signing"] = serde_json::json!({"maximumAssertionValiditySeconds": seconds});
        assert_target_value_refused(&document, "/signing/maximumAssertionValiditySeconds");
    }
}

#[test]
fn target_signing_block_is_closed_and_complete() {
    let mut document = yaml_as_json(NORMALIZED_TARGET);
    document["signing"] = serde_json::json!({
        "maximumAssertionValiditySeconds": 900,
        "algorithm": "ES256",
    });
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&document));
    let report = target::read_target(
        "target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect_err("an unknown member under signing is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/signing/algorithm")
        .expect("the unknown member has an exact path");
    assert_eq!(diagnostic.code, "config.unknown-key");

    document["signing"] = serde_json::json!({});
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&document));
    target::read_target(
        "target.yaml",
        &serde_json::to_vec(&document).expect("target renders"),
    )
    .expect_err("an empty signing block states nothing and is refused");
}

fn with_adult_status_acquisition(acquisition: Value) -> Vec<u8> {
    let mut document = yaml_as_json(NORMALIZED_PROJECT);
    document["assertionDefinitions"]["adult-status"]["acquisition"] = acquisition;
    serde_json::to_vec(&document).expect("the project renders")
}

fn holder_presented_codes(
    acquisition: Value,
    extra_representation: Option<&str>,
) -> Vec<(String, String)> {
    holder_presented_findings(acquisition, extra_representation)
        .into_iter()
        .map(|(code, path, _)| (code, path))
        .collect()
}

fn holder_presented_findings(
    acquisition: Value,
    extra_representation: Option<&str>,
) -> Vec<(String, String, String)> {
    let mut document: Value =
        serde_json::from_slice(&with_adult_status_acquisition(acquisition)).unwrap();
    if let Some(representation) = extra_representation {
        document["assertionDefinitions"]["adult-status"]["representations"] =
            serde_json::json!(["signed-jws", representation]);
    }
    let bytes = serde_json::to_vec(&document).unwrap();
    match project::read_project("evidence.json", &bytes) {
        Ok(_) => Vec::new(),
        Err(report) => report
            .diagnostics()
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.code.to_string(),
                    diagnostic.path.to_string(),
                    diagnostic.message.to_string(),
                )
            })
            .collect(),
    }
}

#[test]
fn a_wallet_only_acquisition_is_accepted() {
    let acquisition = serde_json::json!({"holderPresented": {
        "source": "person-record", "lookups": ["record-by-id"]}});
    let bytes = with_adult_status_acquisition(acquisition);
    assert!(schema(PROJECT_SCHEMA_FILE).is_valid(&serde_json::from_slice(&bytes).unwrap()));
    project::read_project("evidence.json", &bytes)
        .unwrap_or_else(|report| panic!("{}", report.render_human()));
}

#[test]
fn a_null_comparison_member_is_refused_by_schema_and_reader() {
    for member in ["comparedClaim", "comparedSelector", "normalisationProfile"] {
        let mut block = serde_json::json!({
            "source": "person-record", "lookups": ["record-by-id"]});
        block[member] = Value::Null;
        let bytes = with_adult_status_acquisition(serde_json::json!({"holderPresented": block}));
        assert!(
            !schema(PROJECT_SCHEMA_FILE).is_valid(&serde_json::from_slice(&bytes).unwrap()),
            "the project schema must refuse {member}: null"
        );
        let report = project::read_project("evidence.json", &bytes)
            .expect_err("the reader must refuse a null member");
        let path =
            format!("/assertionDefinitions/adult-status/acquisition/holderPresented/{member}");
        assert!(
            report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "config.null-value" && diagnostic.path == path),
            "{member}: {}",
            report.render_human()
        );
    }
}

#[test]
fn holder_presented_acquisition_reports_the_startup_refusals_at_their_members() {
    let base = "/assertionDefinitions/adult-status";
    let block = |source: &str, profiles: Value| serde_json::json!({"holderPresented": {"source": source, "lookups": profiles}});
    let cases = [
        (
            serde_json::json!({}),
            None,
            "evidence.project.acquisition-source",
            format!("{base}/acquisition"),
        ),
        (
            block("missing-source", serde_json::json!(["record-by-id"])),
            None,
            "evidence.project.acquisition-source",
            format!("{base}/acquisition/holderPresented/source"),
        ),
        (
            block("person-record", serde_json::json!(["no-such-profile"])),
            None,
            "evidence.project.acquisition-channel-profile",
            format!("{base}/acquisition/holderPresented/lookups/0"),
        ),
        (
            block("person-record", serde_json::json!(["record-by-id"])),
            Some("sd-jwt-vc"),
            "evidence.project.acquisition-channel-representation",
            format!("{base}/representations"),
        ),
        (
            block("person-record", serde_json::json!(["record-by-id"])),
            Some("unsigned-json"),
            "evidence.project.acquisition-channel-representation",
            format!("{base}/representations"),
        ),
    ];
    for (acquisition, extra_representation, code, path) in cases {
        let found = holder_presented_codes(acquisition, extra_representation);
        assert!(
            found.contains(&(code.to_owned(), path.clone())),
            "expected {code} at {path}, found {found:?}"
        );
    }
    let mut both = block("person-record", serde_json::json!(["record-by-id"]));
    both["source"] = serde_json::json!("person-record");
    let found = holder_presented_codes(both, None);
    assert!(
        found.contains(&(
            "evidence.project.acquisition-channel-source".to_owned(),
            format!("{base}/acquisition/holderPresented/source")
        )),
        "{found:?}"
    );
}

#[test]
fn a_holder_presented_definition_refuses_unsigned_json_with_the_signed_only_message() {
    let acquisition = serde_json::json!({"holderPresented": {
        "source": "person-record", "lookups": ["record-by-id"]}});
    for representation in ["unsigned-json", "sd-jwt-vc", "sd-jwt-vc-batch"] {
        let findings = holder_presented_findings(acquisition.clone(), Some(representation));
        assert!(
            findings.iter().any(|(code, path, message)| code
                == "evidence.project.acquisition-channel-representation"
                && path == "/assertionDefinitions/adult-status/representations"
                && message
                    == "a definition with holder-presented acquisition must offer only the signed JWS representation (signed-jws)"),
            "{representation}: {findings:?}"
        );
    }
}

/// The standalone project with a second selector profile, `session-ref`, a
/// second Source reading `wallet_profile`, and the adult-status definition
/// allowing both profiles. `person-record` reads `record-by-id`.
fn two_channel_project(wallet_profile: &str, acquisition: Value) -> Vec<u8> {
    let mut document = yaml_as_json(NORMALIZED_PROJECT);
    document["lookups"]["session-ref"] = serde_json::json!({
        "maximumAggregateBytes": 64,
        "fields": {"session-id": {"type": "string", "minimumBytes": 1, "maximumBytes": 64}}
    });
    let field = if wallet_profile == "session-ref" {
        "session-id"
    } else {
        "record-id"
    };
    document["sources"]["wallet-person"] = serde_json::json!({
        "pack": {"id": "synthetic-register", "version": "1"},
        "route": "wallet",
        "connection": "synthetic-register",
        "acquisitionPosture": "record-transformed",
        "inputs": {"recordId": {"selector": {
            "role": "subject", "profile": wallet_profile, "field": field}}},
    });
    let definition = &mut document["assertionDefinitions"]["adult-status"];
    definition["subjects"][0]["selectors"] = serde_json::json!(["record-by-id", "session-ref"]);
    definition["acquisition"] = acquisition;
    serde_json::to_vec(&document).expect("the project renders")
}

fn project_findings(bytes: &[u8]) -> Vec<(String, String)> {
    match project::read_project("evidence.json", bytes) {
        Ok(_) => Vec::new(),
        Err(report) => report
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.to_string(), diagnostic.path.to_string()))
            .collect(),
    }
}

#[test]
fn a_source_reading_the_profiles_of_its_own_channel_is_accepted() {
    let acquisition = serde_json::json!({
        "source": "person-record",
        "holderPresented": {"source": "wallet-person", "lookups": ["session-ref"]}
    });
    let found = project_findings(&two_channel_project("session-ref", acquisition));
    assert_eq!(found, Vec::<(String, String)>::new());
}

#[test]
fn a_source_reading_a_profile_of_the_other_channel_is_refused_like_the_runtime() {
    let base = "/assertionDefinitions/adult-status/acquisition";
    let code = "evidence.project.acquisition-channel-profile";
    // The holder-presented Source reads a profile the block does not list, so
    // that profile selects the source channel.
    let wallet_reads_a_source_profile = serde_json::json!({
        "source": "person-record",
        "holderPresented": {"source": "wallet-person", "lookups": ["session-ref"]}
    });
    let found = project_findings(&two_channel_project(
        "record-by-id",
        wallet_reads_a_source_profile,
    ));
    assert!(
        found.contains(&(code.to_owned(), base.to_owned())),
        "{found:?}"
    );

    // The source-channel Source reads a profile the block claims.
    let source_reads_a_claimed_profile = serde_json::json!({
        "source": "person-record",
        "holderPresented": {
            "source": "wallet-person",
            "lookups": ["record-by-id", "session-ref"]
        }
    });
    let found = project_findings(&two_channel_project(
        "session-ref",
        source_reads_a_claimed_profile,
    ));
    assert!(
        found.contains(&(code.to_owned(), base.to_owned())),
        "{found:?}"
    );

    // A wallet-only definition whose Source reads a profile its block lists is
    // accepted; one whose Source reads an unlisted profile is refused.
    let wallet_only = |listed: Value| {
        serde_json::json!({"holderPresented": {
            "source": "wallet-person", "lookups": listed}})
    };
    let found = project_findings(&two_channel_project(
        "session-ref",
        wallet_only(serde_json::json!(["record-by-id", "session-ref"])),
    ));
    assert_eq!(found, Vec::<(String, String)>::new());
    let found = project_findings(&two_channel_project(
        "record-by-id",
        wallet_only(serde_json::json!(["session-ref"])),
    ));
    assert!(
        found.contains(&(code.to_owned(), base.to_owned())),
        "{found:?}"
    );
}

#[test]
fn a_target_schema_requires_at_least_one_issuer_entry() {
    let mut target = Reader::new("target.yaml")
        .read(
            NORMALIZED_TARGET.as_bytes(),
            &registry_platform_yaml::Expect::one(&target::TARGET),
        )
        .unwrap()
        .to_json_value();
    target["authentication"]["oidc"]["issuers"] = serde_json::json!({});
    assert!(!schema(TARGET_SCHEMA_FILE).is_valid(&target));
}

// SPDX-License-Identifier: Apache-2.0
use super::*;

const LINKML: &str = "id: https://example.org/people/
name: people
imports: [linkml:types]
prefixes:
  people: https://example.org/people/
default_prefix: people
classes:
  Person:
    slots: [person_id, given_name, active]
slots:
  person_id: {identifier: true, range: string}
  given_name: {range: string, required: true, title: Given name}
  active: {range: boolean}
";

const JSON_SCHEMA: &str = r#"{
  "title": "Person", "type": "object",
  "properties": {
    "given_name": {"type": "string", "title": "Given name"},
    "active": {"type": "boolean"}
  },
  "required": ["given_name"]
}"#;

#[test]
fn local_models_derive_checked_restricted_projects_with_source_digests() {
    let project = TestProject::asset_fixture();
    for (name, source) in [("people.yaml", LINKML), ("person.json", JSON_SCHEMA)] {
        let file = project.path().join(name);
        fs::write(&file, source).unwrap();
        let destination = project.path().join(format!("derived-{name}"));
        let output = bregctl(&[
            "--format",
            "json",
            "init",
            path(&destination),
            "--from",
            path(&file),
        ]);
        assert!(output.status.success(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(report["nextSteps"]
            .to_string()
            .contains("person.given-name"));
        let readme = fs::read_to_string(destination.join("README.md")).unwrap();
        assert!(readme.contains(&hex(&Sha256::digest(source))));
        assert!(!readme.contains("PublicSchema"));
        assert!(readme.contains("dev-journeys.yaml"));
        assert!(readme.contains("Given name"));
        assert!(!readme.contains("the ones named above"));
        assert!(!readme.contains(path(&file)));
        assert!(!destination.join("model/selection.yaml").exists());
        let registry = fs::read_to_string(destination.join("registry.yaml")).unwrap();
        let value: Value = serde_norway::from_str(&registry).unwrap();
        let fields = value["recordTypes"]["person"]["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 3);
        assert!(fields.iter().all(|f| f["classification"] == "restricted"));
        assert!(fields
            .iter()
            .any(|f| f["id"] == "given-name" && f["required"] == true));
        assert!(fields
            .iter()
            .any(|f| f["id"] == "active" && f["type"] == "boolean"));
        if name == "people.yaml" {
            assert_eq!(fields[0]["id"], "person-id");
        }
        let checked = bregctl(&["check", path(&destination), "--deny-warnings"]);
        assert!(checked.status.success(), "{checked:?}");
    }
}

#[test]
fn local_models_refuse_selection_flags_and_invalid_identifiers() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("derived");
    let file = project.path().join("people.yml");
    for (source, options, code) in [
        (
            LINKML.to_owned(),
            vec!["--selection-preset", "household"],
            "init.model.selection",
        ),
        (
            LINKML.to_owned(),
            vec!["--selection", "unused.yaml"],
            "init.model.selection",
        ),
        (
            LINKML.replace(
                "identifier: true, range: string",
                "identifier: true, range: integer",
            ),
            vec![],
            "init.model.invalid",
        ),
        (
            LINKML.replace(
                "active: {range: boolean}",
                "active: {identifier: true, range: string}",
            ),
            vec![],
            "init.model.invalid",
        ),
    ] {
        fs::write(&file, source).unwrap();
        let mut arguments = vec![
            "--format",
            "json",
            "init",
            path(&destination),
            "--from",
            path(&file),
        ];
        arguments.extend(options);
        let output = bregctl(&arguments);
        assert!(!output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["diagnostics"][0]["code"], code);
        assert!(!destination.exists());
    }
}

#[test]
fn local_linkml_keeps_references_and_json_schema_keeps_closed_choices() {
    let project = TestProject::asset_fixture();
    let directory = "name: directory
classes:
  Office: {slots: [label]}
  Staff: {slots: [office]}
slots:
  label: {range: string}
  office: {range: Office, required: true}
";
    let staff = r#"{
      "$id": "https://example.org/staff", "title": "Staff", "type": "object",
      "properties": {
        "office": {"type": "string", "enum": ["north", "south"]},
        "tags": {"type": "array", "items": {"type": "integer"}}
      },
      "required": ["office"]
    }"#;
    for (name, model) in [("directory.linkml", directory), ("staff.json", staff)] {
        let file = project.path().join(name);
        fs::write(&file, model).unwrap();
        let destination = project.path().join(format!("derived-{name}"));
        let result = bregctl(&["init", path(&destination), "--from", path(&file)]);
        assert!(result.status.success(), "{result:?}");
        let value: Value =
            serde_norway::from_slice(&fs::read(destination.join("registry.yaml")).unwrap())
                .unwrap();
        let fields = value["recordTypes"]["staff"]["fields"].as_array().unwrap();
        let office = fields.iter().find(|f| f["id"] == "office").unwrap();
        assert_eq!(office["required"], true);
        if name.ends_with("linkml") {
            assert_eq!(office["type"], "reference");
            assert_eq!(office["target"], "office");
        } else {
            assert_eq!(office["type"], "vocabulary-code");
            assert_eq!(
                value["vocabularies"][office["vocabulary"].as_str().unwrap()]["values"],
                json!(["north", "south"])
            );
            assert!(fields
                .iter()
                .any(|f| f["id"] == "tags" && f["type"] == "structured"));
        }
    }
}

#[test]
fn local_models_refuse_unsupported_shapes_before_writing() {
    let project = TestProject::asset_fixture();
    let destination = project.path().join("derived");
    let abstract_target = "name: locations
classes:
  Region: {abstract: true, slots: [label]}
  Site: {slots: [region]}
slots:
  label: {range: string}
  region: {range: Region}
";
    for (name, source) in [
        ("remote.yaml", LINKML.replace("linkml:types", "other")),
        ("abstract.yml", abstract_target.to_owned()),
        (
            "union.json",
            JSON_SCHEMA.replace(r#""type": "boolean""#, r#""anyOf": []"#),
        ),
    ] {
        let file = project.path().join(name);
        fs::write(&file, source).unwrap();
        let output = bregctl(&[
            "--format",
            "json",
            "init",
            path(&destination),
            "--from",
            path(&file),
        ]);
        assert!(!output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["diagnostics"][0]["code"], "init.model.invalid");
        assert_eq!(
            report["diagnostics"][0]["suggestedAction"],
            "correct-authoring-source"
        );
        assert!(!destination.exists());
    }
}

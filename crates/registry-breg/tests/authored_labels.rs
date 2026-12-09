// SPDX-License-Identifier: Apache-2.0

use registry_breg::artifacts::inspect_registry;
use registry_breg::contract::{read_module_yaml, read_project_yaml};
use registry_breg::{compile_project, parse_project_json, CompileProfile, CompiledRegistry};
use serde_json::{json, Value};

fn authoring() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {"id":"entry-register","version":"1","defaultLanguage":"en",
          "canonicalBaseIri":"https://entry-register.example.test","label":"Entry register",
          "description":"The register's presentation description.","titleField":"code"},
        "datasets": {"register":{"label":"Registered entries","description":"Entry dataset."}},
        "recordTypes": {"entry":{"primaryDataset":"register","route":"entries",
          "mutationMode":"mutable","classification":"internal","label":"Register entry",
          "description":"One registered entry.","titleField":"code",
          "presentation":{"purpose":"domain","group":"Entries"},
          "fields":[{"id":"code","type":"string","maximumLength":64,"required":true,
            "classification":"internal","label":"Entry code","description":"The entry reference."}],
          "hooks":[{"id":"entry-registered","label":"Entry registered","phase":"after","trigger":"created",
            "projection":["code"],"handler":{"type":"url","destinationId":"entry-events"}}]}},
        "actions": {"register":{"label":"Register entry","description":"Create an entry.",
          "presentation":{"purpose":"processing","group":"Entries"},
          "execution":{"mode":"immediate"},
          "inputs":[{"id":"code","type":"string","maximumLength":64,"required":true,
            "classification":"internal","label":"Entry code","description":"The reference to register."}],
          "plan":{"type":"fixed","effects":[{"id":"created","target":{"recordType":"entry"},
            "operation":"create","set":{"code":{"fromInput":"code"}}}]}}},
        "accessProfiles": {"editor":{"label":"Registry editor","description":"Registers entries.",
          "default":true,"principalClaim":"sub","requiredScopes":["registry.write"],
          "permissions":{"records":[{"recordType":"entry","operations":["get","list"],
            "readableFields":["code"],"rowBoundaries":"unrestricted"}],
            "actions":[{"action":"register","operations":["invoke"],
                "targets":[{"recordType":"entry","rowBoundaries":"unrestricted"}],"results":["created"]}]}}}
    })
}

fn compile(source: &Value) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap())
        .expect("the flat authored project parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("the flat authored project compiles")
}

#[test]
fn flat_text_and_grouping_reach_inspection_on_their_owning_elements() {
    let registry = compile(&authoring());
    let model = inspect_registry(&registry);
    assert_eq!(model["label"], "Entry register");
    assert_eq!(model["titleField"], "code");
    assert_eq!(model["recordTypes"][0]["label"], "Register entry");
    assert_eq!(model["recordTypes"][0]["titleField"], "code");
    assert_eq!(
        model["recordTypes"][0]["presentation"],
        json!({"purpose":"domain","group":"Entries"})
    );
    assert_eq!(model["recordTypes"][0]["fields"][0]["label"], "Entry code");
    assert_eq!(
        model["recordTypes"][0]["hooks"]["entry-registered"]["label"],
        "Entry registered"
    );
    assert_eq!(model["actions"][0]["label"], "Register entry");
    assert_eq!(
        model["actions"][0]["presentation"],
        json!({"purpose":"processing","group":"Entries"})
    );
    assert_eq!(model["actions"][0]["inputs"][0]["label"], "Entry code");

    let metadata: Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get(registry_breg::artifacts::REGISTRY_METADATA_ARTIFACT_PATH)
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert_eq!(metadata["actions"][0]["display"]["label"], "Register entry");
    assert_eq!(
        metadata["actions"][0]["inputs"][0]["display"]["label"],
        "Entry code"
    );
    let governed: Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get("compiled/effective-model.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert_eq!(
        governed["datasets"][0]["display"]["label"],
        "Registered entries"
    );
    let compiled_record = &governed["recordTypes"]["entry"];
    assert_eq!(
        compiled_record["hooks"]["entry-registered"]["display"]["label"],
        "Entry registered"
    );
    let decoded: registry_breg::model::CompiledEntity =
        serde_json::from_value(compiled_record.clone()).expect("the released hook shape decodes");
    assert_eq!(decoded, registry.entities()["entry"]);
}

#[test]
fn old_authored_display_names_the_new_location_and_converter() {
    let mut source = authoring();
    let project = source["project"].as_object_mut().unwrap();
    let label = project.remove("label").unwrap();
    let description = project.remove("description").unwrap();
    project.insert(
        "display".into(),
        json!({"label":label,"description":description}),
    );
    let failure = parse_project_json(&serde_json::to_vec(&source).unwrap())
        .expect_err("authored display is refused");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|d| d.code == "config.removed-key"
                && d.path == "project.project.display"
                && d.message.contains("project.label")
                && d.message
                    .contains("products/breg/scripts/convert-display.py")
                && d.message.contains("--write")),
        "{failure:?}"
    );

    let project_yaml = concat!(
        "apiVersion: id.registrystack.org/formats/breg/project/v1\n",
        "kind: BRegProject\n",
        "project:\n",
        "  id: entry-register\n",
        "  version: '1'\n",
        "  defaultLanguage: en\n",
        "  canonicalBaseIri: https://entry-register.example.test\n",
        "  display:\n",
        "    label: Entry register\n",
    );
    let report = read_project_yaml("registry.yaml", project_yaml.as_bytes())
        .expect_err("YAML project display is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|d| d.code == "config.removed-key" && d.path == "/project/display")
        .expect("project display diagnostic");
    assert!(
        diagnostic.suggested_action.contains("project.label")
            && diagnostic
                .suggested_action
                .contains("products/breg/scripts/convert-display.py")
            && diagnostic.suggested_action.contains("--write"),
        "{diagnostic:?}"
    );
    let source_pos = diagnostic.source.as_ref().expect("source position");
    assert_eq!((source_pos.line, source_pos.column), (Some(8), Some(3)));

    let module_yaml = concat!(
        "apiVersion: id.registrystack.org/formats/breg/module/v1\n",
        "kind: BRegModule\n",
        "id: entry-ext\n",
        "version: '1'\n",
        "extendRecordTypes:\n",
        "  entry:\n",
        "    fields:\n",
        "      - id: note\n",
        "        type: string\n",
        "        classification: internal\n",
        "        display:\n",
        "          label: Entry note\n",
    );
    let report = read_module_yaml("module.yaml", module_yaml.as_bytes())
        .expect_err("YAML module display is refused");
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|d| {
            d.code == "config.removed-key" && d.path == "/extendRecordTypes/entry/fields/0/display"
        })
        .expect("module field display diagnostic");
    assert!(
        diagnostic
            .suggested_action
            .contains("products/breg/scripts/convert-display.py")
            && diagnostic.suggested_action.contains("--write"),
        "{diagnostic:?}"
    );
    let source_pos = diagnostic.source.as_ref().expect("source position");
    assert_eq!((source_pos.line, source_pos.column), (Some(11), Some(9)));
}

#[test]
fn relabeling_a_project_leaves_record_and_action_revisions_and_authority_unchanged() {
    let mut source = authoring();
    let initial = compile(&source);
    for (index, path) in [
        "/project",
        "/datasets/register",
        "/recordTypes/entry",
        "/recordTypes/entry/fields/0",
        "/recordTypes/entry/hooks/0",
        "/actions/register",
        "/actions/register/inputs/0",
        "/accessProfiles/editor",
    ]
    .into_iter()
    .enumerate()
    {
        let element = source.pointer_mut(path).unwrap();
        element["label"] = json!(format!("Renamed {index}"));
        element["description"] = json!(format!("Rewritten description {index}."));
    }
    let relabeled = compile(&source);
    assert_eq!(
        initial.entities()["entry"].definition_revision,
        relabeled.entities()["entry"].definition_revision
    );
    let first = &initial.actions().actions[0];
    let last = &relabeled.actions().actions[0];
    assert_eq!(first.definition_revision, last.definition_revision);
    assert_eq!(
        registry_breg::immediate_actions::migration_review_revision(first),
        registry_breg::immediate_actions::migration_review_revision(last)
    );
    assert_eq!(initial.routes(), relabeled.routes());
    assert_eq!(initial.access(), relabeled.access());
    assert_eq!(initial.queries(), relabeled.queries());
    #[cfg(feature = "runtime")]
    assert!(
        registry_breg::package::compiled_registry_change_set(&initial, &relabeled, "previous")
            .changes
            .is_empty()
    );
}

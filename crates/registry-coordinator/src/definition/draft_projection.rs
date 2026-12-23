// SPDX-License-Identifier: Apache-2.0
//! Check the generated bindings with the runtime's field evaluator. This is
//! a projection test. No process is admitted and no service is contacted.
use super::{build_fields, compile_schema, Fields};
use crate::{authoring::planner, contracts::contract, protocol::Operation};
use registry_platform_hooks::{EnvelopeLimits, HookEnvelope};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path};

fn project(
    mapping: &Value,
    input: &Value,
    outputs: &BTreeMap<String, Value>,
) -> crate::Result<Value> {
    let fields: Fields = serde_json::from_value(mapping.clone()).unwrap();
    build_fields(&fields.fields, input, outputs, "input")
}

fn yaml(bytes: &[u8]) -> Value {
    registry_platform_yaml::Reader::new("source.yaml")
        .scan(bytes)
        .unwrap()
        .unwrap()
        .to_json_value()
}

#[test]
fn a_draft_projects_only_the_chosen_visit_through_the_native_get_contract() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/journey-office");
    let empty = tempfile::tempdir().unwrap();
    let root = empty.path();
    fs::create_dir_all(root.join("packs/district")).unwrap();
    for name in [
        "dependencies.yaml",
        "packs/district/pack.yaml",
        "packs/district/service.yaml",
    ] {
        fs::copy(source.join(name), root.join(name)).unwrap();
    }
    let service = yaml(&fs::read(root.join("packs/district/service.yaml")).unwrap());
    let start = &service["starts"]["submitted"];
    let event = json!({
        "id":"00000000-0000-4000-8000-000000000027",
        "type":start["eventType"],"dataschema":start["dataSchema"],"source":"urn:example:district:test",
        "time":"2026-10-14T00:00:00Z",
        "subject":{"recordReference":"application-27","recordRevision":3},
        "data":{},
        "causation":{"root":"00000000-0000-4000-8000-000000000027","hop":0}
    });
    let bytes = registry_platform_canonical_json::canonicalize_json(&event).unwrap();
    let envelope = HookEnvelope::from_canonical_bytes(&bytes, &EnvelopeLimits::default()).unwrap();
    let received = serde_json::to_value(envelope).unwrap();
    let schema = compile_schema(&start["event"]).unwrap();
    assert!(schema.is_valid(&received));
    let mut extra = received.clone();
    extra["data"] = json!({"note":"not-a-selector"});
    assert!(!schema.is_valid(&extra));
    let input = project(&start["input"], &received, &BTreeMap::new()).unwrap();
    assert_eq!(input, json!({"application":"application-27"}));

    let first = json!({"route":"R9","stop":"S2","planRevision":"7"});
    let second = json!({"route":"R4","stop":"S6","planRevision":"9"});
    let outputs = BTreeMap::from([
        (
            "work-1".into(),
            json!({"status":200,"body":{"state":"selected","application":"application-27","journey":first}}),
        ),
        (
            "work-2".into(),
            json!({"status":200,"body":{"state":"selected","application":"application-27","journey":second}}),
        ),
    ]);
    let response =
        compile_schema(&service["operations"]["read-selection"]["responseSchema"]).unwrap();
    assert!(outputs.values().all(|reply| response.is_valid(reply)));
    let get = contract(Operation::ExternalGet);
    for (source, expected) in [("work-1", first), ("work-2", second)] {
        let edit = json!({"start":"district.submitted","placements":[
            {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
            {"id":"work-2","offer":"district.selection","from":"work-1","exit":"selected"},
            {"id":"work-3","offer":"district.assessment","from":"work-2","exit":"selected",
                "sources":[{"role":"journey-selection","from":source}]}
        ]});
        fs::write(root.join("choices.json"), edit.to_string()).unwrap();
        let plan = planner::describe(
            root,
            None,
            &[],
            false,
            planner::Mode::Plan,
            planner::Identifiers::Beside,
        )
        .unwrap();
        let file = yaml(plan["files"]["workflow.yaml"].as_str().unwrap().as_bytes());
        let calls = &file["workflow"]["bindings"];
        let district = project(&calls["work-1"]["input"], &input, &BTreeMap::new()).unwrap();
        get.check_input(&district).unwrap();
        assert_eq!(
            district,
            json!({"path":"applications/selection","query":input})
        );
        let request = &calls["work-3"]["input"];
        let authority = project(request, &input, &outputs).unwrap();
        get.check_input(&authority).unwrap();
        assert_eq!(
            authority,
            json!({"path":"stops/assessment","query":expected})
        );
        let mut other_visit = outputs.clone();
        other_visit.remove(source);
        let failure = project(request, &input, &other_visit).unwrap_err();
        assert_eq!(failure.code, "mapping.missing-output");
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Native project → typed local calculation → replay, with no owner calls.
use registry_flow_core::{load_sources, Basis, Index, Plan, Stimulus};
use serde_json::{json, Value};

const PROVIDER: &str = "contracts/providers/desk.facilities.json";
const XML: &str = "processes/inspect.bpmn";

fn fixture() -> Index<Vec<u8>> {
    ["flow.yaml", PROVIDER, XML]
        .into_iter()
        .map(|path| {
            let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/nested_prepare")
                .join(path);
            (path.to_owned(), std::fs::read(file).unwrap())
        })
        .collect()
}
fn replace(files: &mut Index<Vec<u8>>, path: &str, old: &str, new: &str) {
    let source = std::str::from_utf8(&files[path]).unwrap();
    assert!(source.contains(old), "{old}");
    files.insert(path.into(), source.replace(old, new).into_bytes());
}
fn input() -> Value {
    json!({"buildings":[
        {"building":"B", "exits":[{"exit":"2","accessible":false},{"exit":"1","accessible":true}]},
        {"building":"A", "exits":[{"exit":"1","accessible":true}]},
        {"building":"C", "exits":[]}
    ]})
}
fn plan() -> Plan {
    load_sources(fixture()).unwrap().plan
}

#[test]
fn one_row_per_child_in_owner_order_and_one_summary_per_parent() {
    let plan = plan();
    let first = plan.advance("inspect", &input(), &Index::new()).unwrap();
    let flat = json!([
        {"buildingRef":"B","exitRef":"2","accessible":false},
        {"buildingRef":"B","exitRef":"1","accessible":true},
        {"buildingRef":"A","exitRef":"1","accessible":true}
    ]);
    let groups = json!([
        {"building":"B","total":2,"accessible":1,"open":[{"accessible":true}]},
        {"building":"A","total":1,"accessible":1,"open":[{"accessible":true}]},
        {"building":"C","total":0,"accessible":0,"open":[]}
    ]);
    assert_eq!(first.values["prep.exitRows"], flat);
    assert_eq!(first.values["groups.byBuilding"], groups);
    assert_eq!(
        first.values["selected.open"],
        json!([{"accessible":true},{"accessible":true}])
    );
    assert_eq!(first.output, json!({}));
    assert!(first.calls.is_empty());
    let start = plan.begin("walk", "inspect", &input(), 0).unwrap();
    let decide = || plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let change = decide();
    assert!(change.intents.is_empty() && !change.more);
    assert_eq!(change.state.progress.end.as_deref(), Some("done"));
    assert_eq!(change.state.progress.values["prep.exitRows"], flat);
    assert_eq!(change.state.progress.values["groups.byBuilding"], groups);
    assert_eq!(json!(change.state), json!(decide().state));
    let empty = plan
        .advance("inspect", &json!({"buildings":[]}), &Index::new())
        .unwrap();
    for output in ["prep.exitRows", "groups.byBuilding", "selected.open"] {
        assert_eq!(empty.values[output], json!([]));
    }
}

#[test]
fn counts_worst_case_work_preserves_resource_and_proposed_ancestry() {
    let p = plan();
    let process = &p.processes["inspect"];
    let work = process.work.unwrap();
    assert_eq!(work.predicates, 96 * 3);
    assert!(work.rows >= 99 * 3 + 96);
    assert!(work.bytes >= (16384 + 3 * 4096) * 3 + 98304 * 2 + 32768);
    let output = &process.steps["prep"].local_outputs["exitRows"];
    let row = output.items.as_ref().unwrap();
    assert_eq!(output.maximum_items.unwrap().get(), 96);
    assert_eq!(output.basis, Basis::Derived);
    assert!(!output.publish && output.identity.is_none());
    assert_eq!(row["exitRef"].resource.as_ref().unwrap().name, "exit");
    assert_eq!(
        row["buildingRef"].resource.as_ref().unwrap().name,
        "building"
    );
    let mut files = fixture();
    replace(
        &mut files,
        PROVIDER,
        r#""type": "collection", "basis": "confirmed""#,
        r#""type": "collection", "basis": "proposed""#,
    );
    let p = load_sources(files).unwrap().plan;
    for (id, field) in [
        ("prep", "exitRows"),
        ("groups", "byBuilding"),
        ("selected", "open"),
    ] {
        let collection = &p.processes["inspect"].steps[id].local_outputs[field];
        assert_eq!(collection.basis, Basis::Proposed);
        assert!(collection
            .items
            .as_ref()
            .unwrap()
            .values()
            .all(|member| member.basis == Basis::Proposed));
    }
}

#[test]
fn missing_null_unknown_duplicate_and_excess_rows_are_never_empty_groups() {
    let p = plan();
    for bad in [
        json!({}),
        json!({"buildings":null}),
        json!({"buildings":[{"building":"A"}]}),
        json!({"buildings":[{"building":"A","exits":null}]}),
        json!({"buildings":[{"building":"A","exits":[]},{"building":"A","exits":[]}]}),
        json!({"buildings":[{"building":"A","exits":[{"exit":"1","accessible":true},{"exit":"1","accessible":false}]}]}),
        json!({"buildings":[{"building":"A","exits":[{"exit":"1","accessible":true,"other":5}]}]}),
        json!({"buildings":[{"building":"A","exits":(0..33).map(|i|json!({"exit":i.to_string(),"accessible":true})).collect::<Vec<_>>()}]}),
    ] {
        assert!(p.advance("inspect", &bad, &Index::new()).is_err());
    }
}

#[test]
fn flatten_requires_closed_scalar_projections_one_edge_and_exact_bounds() {
    for (old, new) in [
        ("child.exit\"", "child.missing\""),
        ("child.exit\"", "parent.exits\""),
        ("child.exit\"", "other.exit\""),
        ("child.exit\"", "child.exit.more\""),
        ("child=\"exits\"", "child=\"building\""),
        ("name=\"exitRef\"", "name=\"buildingRef\""),
        ("maximumItems=\"96\"", "maximumItems=\"95\""),
        ("maximumItems=\"96\"", ""),
        ("maximumBytes=\"98304\"", ""),
        ("maximumBytes=\"98304\"", "maximumBytes=\"1\""),
        ("maximumItems=\"96\"", "maximumItems=\"096\""),
        ("name=\"total\"", "name=\"building\""),
        ("name=\"total\" items=\"exits\"", "name=\"total\" items=\"siteRef\""),
        ("from=\"site.exits\"", "from=\"outer.exits\""),
        ("<flow:input name=\"buildings\"", "<flow:input name=\"more\" from=\"start.buildings\"/><flow:input name=\"buildings\""),
        ("<endEvent id=\"done\"/>", "<endEvent id=\"done\"><extensionElements><flow:output name=\"rows\" from=\"prep.exitRows\"/></extensionElements></endEvent>"),
    ] {
        let mut files = fixture();
        replace(&mut files, XML, old, new);
        assert!(load_sources(files).is_err(), "{old} -> {new}");
    }
}

#[test]
fn byte_limit_counts_repeated_parent_values_and_rejection_is_atomic() {
    let p = plan();
    let result = p.advance("inspect", &input(), &Index::new()).unwrap();
    let bytes = serde_json::to_vec(&result.values["prep.exitRows"])
        .unwrap()
        .len();
    for bound in [bytes, bytes - 1] {
        let mut files = fixture();
        replace(&mut files, XML, "98304", &bound.to_string());
        let plan = load_sources(files).unwrap().plan;
        let before = plan.begin("walk", "inspect", &input(), 0).unwrap();
        let change = plan.decide(&before, 0, Stimulus::Wake);
        assert_eq!(change.is_ok(), bound == bytes);
        if let Err(d) = change {
            assert!(d.message.contains("flattened canonical bytes"));
            assert!(before.progress.values.is_empty() && before.pending.is_empty());
        }
    }
}

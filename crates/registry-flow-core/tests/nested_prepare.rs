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
fn a_marked_count_or_test_of_rows_can_be_returned() {
    let marked = |mark: &str| {
        let mut files = fixture();
        replace(
            &mut files,
            XML,
            r#"<flow:input name="rows" from="prep.exitRows"/>"#,
            &format!(
                r#"<flow:input name="rows" from="prep.exitRows"/>
          <flow:count name="reachable" items="rows"{mark}/>
          <flow:any name="blocked" items="rows" field="accessible" value="false"{mark}/>"#
            ),
        );
        replace(
            &mut files,
            XML,
            r#"<endEvent id="done"/>"#,
            r#"<endEvent id="done"><extensionElements>
          <flow:output name="reachable" from="selected.reachable"/>
          <flow:output name="blocked" from="selected.blocked"/>
        </extensionElements></endEvent>"#,
        );
        files
    };
    let found = load_sources(marked("")).unwrap_err();
    assert_eq!(found[0].code, "flow.mapping.invalid");
    let mut files = marked(r#" publish="true""#);
    let project = load_sources(files.clone()).unwrap();
    let end = |plan: &Plan| plan.processes["inspect"].steps["done"].proposed.clone();
    assert!(end(&project.plan).is_empty());
    let result = project
        .plan
        .advance("inspect", &input(), &Index::new())
        .unwrap();
    assert_eq!(result.output, json!({"reachable":3,"blocked":true}));
    let review = registry_flow_core::owner_review::proposal(&project, None)
        .unwrap()
        .text();
    assert!(
        review.contains("blocked rests on start.buildings."),
        "{review}"
    );
    replace(
        &mut files,
        PROVIDER,
        r#""type": "collection", "basis": "confirmed""#,
        r#""type": "collection", "basis": "proposed""#,
    );
    assert_eq!(
        end(&load_sources(files).unwrap().plan),
        ["blocked", "reachable"]
    );
    // A field of a row, and a list, cannot be returned.
    for (old, new) in [
        (
            r#"name="total" items="exits""#,
            r#"name="total" items="exits" publish="true""#,
        ),
        (
            r#"name="open" items="rows""#,
            r#"name="open" publish="true" items="rows""#,
        ),
    ] {
        let mut files = fixture();
        replace(&mut files, XML, old, new);
        assert_eq!(
            load_sources(files).unwrap_err()[0].code,
            "flow.xml.unsupported"
        );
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

fn items_project() -> Index<Vec<u8>> {
    let mut files = fixture();
    replace(
        &mut files,
        "flow.yaml",
        "connections:",
        r#"  visitor:
    file: processes/visitor.bpmn
    callable:
      inputs:
        accessible: {type: boolean, basis: confirmed}
      returns:
        visited:
          fields:
            passed: {type: boolean, from: start.accessible}
connections:"#,
    );
    files.insert("processes/visitor.bpmn".into(),br#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="urn:example:visitor">
  <process id="visitor" isExecutable="true">
    <startEvent id="begin"/>
    <intermediateCatchEvent id="wait"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>
    <endEvent id="visited"/>
    <sequenceFlow id="arrive" sourceRef="begin" targetRef="wait"/>
    <sequenceFlow id="depart" sourceRef="wait" targetRef="visited"/>
  </process>
</definitions>"#.to_vec());
    // Omit both identity columns. The remaining rows are indistinguishable as data.
    replace(
        &mut files,
        XML,
        r#"<flow:input name="buildingRef" from="parent.building"/>"#,
        "",
    );
    replace(
        &mut files,
        XML,
        r#"<flow:input name="exitRef" from="child.exit"/>"#,
        "",
    );
    let xml = std::str::from_utf8(&files[XML]).unwrap();
    let mut source = xml[..xml.find("<task id=\"groups\"").unwrap()].to_owned();
    source
        .push_str(&xml[xml.find("<task id=\"selected\"").unwrap()..xml.find("<endEvent").unwrap()]);
    source.push_str(r#"<task id="forward"><extensionElements><flow:prepare>
        <flow:input name="kept" from="selected.open"/>
        <flow:project name="rows" from="kept"/>
      </flow:prepare></extensionElements></task>
      <parallelGateway id="fork"/>
      <intermediateCatchEvent id="alarm"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>
      <parallelGateway id="join"/>
      <callActivity id="visit" calledElement="visitor">
        <extensionElements>
          <flow:items from="forward.rows" item="row" output="results" concurrency="2"/>
          <flow:input name="accessible" from="row.accessible"/>
        </extensionElements>
        <multiInstanceLoopCharacteristics/>
      </callActivity>
      <endEvent id="done"/>
      <sequenceFlow id="entered" sourceRef="start" targetRef="fork"/>
      <sequenceFlow id="first" sourceRef="fork" targetRef="prep"/>
      <sequenceFlow id="flat" sourceRef="prep" targetRef="selected"/>
      <sequenceFlow id="filtered" sourceRef="selected" targetRef="forward"/>
      <sequenceFlow id="copied" sourceRef="forward" targetRef="join"/>
      <sequenceFlow id="second" sourceRef="fork" targetRef="alarm"/>
      <sequenceFlow id="elapsed" sourceRef="alarm" targetRef="join"/>
      <sequenceFlow id="joined" sourceRef="join" targetRef="visit"/>
      <sequenceFlow id="finished" sourceRef="visit" targetRef="done"/>
    </process></definitions>"#);
    files.insert(XML.into(), source.into_bytes());
    files
}

fn wake(
    plan: &Plan,
    state: &registry_flow_core::Execution,
    now: i64,
) -> registry_flow_core::Execution {
    let checkpoint = serde_json::to_vec(state).unwrap();
    let change = plan
        .decide(
            &serde_json::from_slice(&checkpoint).unwrap(),
            now,
            Stimulus::Wake,
        )
        .unwrap();
    assert!(change.intents.is_empty() && !change.more);
    change.state
}

#[test]
fn same_exit_name_below_different_parents_retains_private_identity_after_join_and_restart() {
    use registry_flow_core::Frame;
    use registry_platform_canonical_json::canonicalize_json;
    use registry_platform_config::sha256_uri;
    let plan = load_sources(items_project()).unwrap().plan;
    assert!(plan.processes["inspect"].steps["visit"]
        .item_identity()
        .is_none());
    let keys = |value: Value| {
        let start = plan.begin("visit-run", "inspect", &value, 0).unwrap();
        let branch = wake(&plan, &start, 0);
        let waiting = wake(&plan, &branch, 1000);
        assert_eq!(json!(waiting), json!(wake(&plan, &waiting, 1000)));
        let keys = waiting
            .completed
            .iter()
            .filter(|(_, r)| r.occurrence.step == "begin")
            .map(|(key, c)| {
                let [Frame::Item { key: item, .. }, Frame::Call { .. }] = &c.occurrence.scope[..]
                else {
                    panic!("missing scoped key")
                };
                assert_eq!(key, &c.occurrence.key().unwrap());
                (item.clone(), key.clone())
            })
            .collect::<Index<_>>();
        let finished = wake(&plan, &waiting, 2000);
        assert_eq!(finished.progress.end.as_deref(), Some("done"));
        assert_eq!(
            finished
                .completed
                .values()
                .find(|c| c.occurrence.step == "visit")
                .unwrap()
                .output["count"],
            keys.len()
        );
        assert!(!json!(finished.progress)
            .to_string()
            .contains("private-parent"));
        keys
    };
    let mut value = json!({"buildings":[
        {"building":"private-parent-A","exits":[{"exit":"2","accessible":false},{"exit":"1","accessible":true}]},
        {"building":"private-parent-B","exits":[{"exit":"1","accessible":true}]}
    ]});
    let direct = keys(value.clone());
    assert_eq!(direct.len(), 2);
    for parent in ["private-parent-A", "private-parent-B"] {
        let digest = sha256_uri(
            &canonicalize_json(&json!(["flow.item/2", [["", parent], ["exits", "1"]]])).unwrap(),
        );
        assert!(direct.contains_key(&digest));
    }
    value["buildings"].as_array_mut().unwrap().reverse();
    value["buildings"][1]["exits"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(keys(value), direct);
    assert!(keys(json!({"buildings":[]})).is_empty());
}

fn keyed_project() -> Index<Vec<u8>> {
    let mut files = items_project();
    replace(
        &mut files,
        "flow.yaml",
        "connections:",
        r#"  site:
    file: processes/site.bpmn
    callable:
      inputs:
        exits:
          type: collection
          basis: confirmed
          identity: exit
          maximumItems: 32
          maximumBytes: 4096
          items:
            exit: {type: reference, resource: {source: desk.facilities, kind: record, name: exit}, basis: confirmed}
            accessible: {type: boolean, basis: confirmed}
      returns: {finished: {}}
connections:"#,
    );
    let list = |id: &str, start: &str, source: &str, target: &str, field: &str, end: &str| {
        format!(r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:site">
    <process id="{id}" isExecutable="true">
      <startEvent id="begin">{start}</startEvent>
      <callActivity id="visit" calledElement="{target}">
        <extensionElements>
          <flow:items from="{source}" item="row" output="results" concurrency="2"/>
          <flow:input name="{field}" from="row.{field}"/>
        </extensionElements>
        <multiInstanceLoopCharacteristics/>
      </callActivity>
      <endEvent id="{end}"/>
      <sequenceFlow id="arrive" sourceRef="begin" targetRef="visit"/>
      <sequenceFlow id="depart" sourceRef="visit" targetRef="{end}"/>
    </process></definitions>"#).into_bytes()
    };
    files.insert(
        XML.into(),
        list(
            "inspect",
            r#"<extensionElements><flow:request ref="office.inspect"/></extensionElements>"#,
            "begin.buildings",
            "site",
            "exits",
            "done",
        ),
    );
    files.insert(
        "processes/site.bpmn".into(),
        list(
            "site",
            "",
            "start.exits",
            "visitor",
            "accessible",
            "finished",
        ),
    );
    files
}

#[test]
fn keyed_child_lists_keep_scalar_keys_and_distinct_parent_scopes() {
    use registry_flow_core::Frame;
    let p = load_sources(keyed_project()).unwrap().plan;
    assert_eq!(
        p.processes["inspect"].steps["visit"].item_identity(),
        Some("building")
    );
    assert_eq!(
        p.processes["site"].steps["visit"].item_identity(),
        Some("exit")
    );
    let start = p.begin("nested-run", "inspect", &input(), 0).unwrap();
    let waiting = wake(&p, &start, 0);
    let mut seen = Index::new();
    for (key, completion) in &waiting.completed {
        let [Frame::Item { key: site, .. }, Frame::Call { .. }, Frame::Item { key: exit, .. }, Frame::Call { .. }] =
            &completion.occurrence.scope[..]
        else {
            continue;
        };
        assert_eq!(key, &completion.occurrence.key().unwrap());
        assert!(seen.insert(format!("{site}/{exit}"), key.clone()).is_none());
    }
    assert_eq!(seen.len(), 3);
    assert_ne!(seen["A/1"], seen["B/1"]);
    assert!(seen.contains_key("B/2"));
    let checkpoint = json!(waiting);
    let sites = checkpoint["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["process"] == "site")
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 2);
    for site in sites {
        let building = &site["path"][0]["key"];
        let paths = site["paths"]["start.exits"].as_array().unwrap();
        assert_eq!(
            paths.len(),
            site["values"]["start.exits"].as_array().unwrap().len()
        );
        for (i, path) in paths.iter().enumerate() {
            assert_eq!(
                path,
                &json!([
                    ["", building],
                    ["exits", site["values"]["start.exits"][i]["exit"]]
                ])
            );
        }
    }
    // Both buildings have an exit named "1". A checkpoint carrying the
    // sibling's path for that exit cannot release the pending child.
    let mut swapped = checkpoint;
    let site = swapped["scopes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["process"] == "site" && s["path"][0]["key"] == "A")
        .unwrap();
    site["paths"]["start.exits"][0][0][1] = json!("B");
    let wrong = serde_json::from_value(swapped).unwrap();
    assert!(p.decide(&wrong, 1000, Stimulus::Wake).is_err());
    let done = wake(&p, &waiting, 1000);
    assert_eq!(done.progress.end.as_deref(), Some("done"));
}

#[test]
fn an_unkeyed_caller_input_cannot_acquire_membership_from_its_columns() {
    let mut files = keyed_project();
    replace(&mut files, "flow.yaml", "identity: exit", "");
    let errors = load_sources(files).unwrap_err();
    assert!(
        errors.iter().any(|d| d.code == "flow.call.bounds"),
        "{errors:#?}"
    );
}

#[test]
fn no_fallback_when_paths_are_missing_duplicated_or_substituted_on_restart() {
    let plan = load_sources(items_project()).unwrap().plan;
    let start = plan.begin("frozen", "inspect", &input(), 0).unwrap();
    let joined = wake(&plan, &start, 0);
    let waiting = wake(&plan, &joined, 1000);
    let refuse = |mut checkpoint: Value, now, fault: &str| {
        let paths = checkpoint["scopes"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["paths"]["forward.rows"].is_array())
            .unwrap()
            .get_mut("paths")
            .unwrap()
            .as_object_mut()
            .unwrap();
        match fault {
            "missing" => {
                paths.remove("forward.rows");
            }
            "duplicate" => {
                paths["forward.rows"][1] = paths["forward.rows"][0].clone();
            }
            "orphan" => {
                paths["forward.rows"][1].as_array_mut().unwrap().remove(0);
            }
            "swap" => {
                paths["forward.rows"].as_array_mut().unwrap().reverse();
            }
            _ => unreachable!(),
        }
        let state = serde_json::from_value(checkpoint).unwrap();
        assert!(plan.decide(&state, now, Stimulus::Wake).is_err(), "{fault}");
    };
    for fault in ["missing", "duplicate", "orphan"] {
        refuse(json!(joined), 1000, fault);
    }
    refuse(json!(waiting), 2000, "swap");
}

#[test]
fn flatten_inside_a_keyed_parent_call_keeps_the_entire_prefix() {
    let mut files = keyed_project();
    let mut provider: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    let row =
        &mut provider["requests"]["inspect"]["fields"]["buildings"]["items"]["exits"]["items"];
    row["doors"] = json!({
        "type":"collection","basis":"confirmed","identity":"door",
        "maximumItems":2, "maximumBytes":256,
        "items":{"door":{"type":"reference","basis":"confirmed"},
                 "accessible":{"type":"boolean","basis":"confirmed"}}
    });
    let child = serde_json::to_string(&row["doors"]).unwrap();
    files.insert(PROVIDER.into(), serde_json::to_vec(&provider).unwrap());
    replace(
        &mut files,
        "flow.yaml",
        "      returns: {finished: {}}",
        &format!("            doors: {child}\n      returns: {{finished: {{}}}}"),
    );
    let site = "processes/site.bpmn";
    replace(
        &mut files,
        site,
        r#"from="start.exits""#,
        r#"from="prep.doors""#,
    );
    replace(
        &mut files,
        site,
        r#"<endEvent id="finished"/>"#,
        r#"<task id="prep"><extensionElements><flow:prepare>
        <flow:input name="exits" from="start.exits"/>
        <flow:flatten items="exits" child="doors" output="doors" maximumItems="64" maximumBytes="32768">
          <flow:input name="accessible" from="child.accessible"/>
        </flow:flatten>
      </flow:prepare></extensionElements></task>
      <endEvent id="finished"/>"#,
    );
    replace(
        &mut files,
        site,
        r#"sourceRef="begin" targetRef="visit"/>"#,
        r#"sourceRef="begin" targetRef="prep"/>
      <sequenceFlow id="flat" sourceRef="prep" targetRef="visit"/>"#,
    );
    let p = load_sources(files).unwrap().plan;
    let buildings = ["A", "B"].map(|building| {
        json!({"building":building,"exits":[
            {"exit":"1", "accessible":true,"doors":[{"door":"1","accessible":true}]}
        ]})
    });
    let input = json!({"buildings":buildings});
    let start = p.begin("nested-flatten", "inspect", &input, 0).unwrap();
    let waiting = wake(&p, &start, 0);
    let checkpoint = json!(waiting);
    let sites = checkpoint["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["process"] == "site")
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 2);
    for site in sites {
        let building = &site["path"][0]["key"];
        assert_eq!(
            site["paths"]["prep.doors"],
            json!([[["", building], ["exits", "1"], ["doors", "1"]]])
        );
    }
    assert_eq!(
        wake(&p, &waiting, 1000).progress.end.as_deref(),
        Some("done")
    );
}

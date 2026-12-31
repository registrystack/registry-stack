// SPDX-License-Identifier: Apache-2.0
//! A group is mapped once. Recipient keys, including nested keys, need independent selection.
#[path = "support/serial.rs"]
mod serial;
use registry_flow_core::{load_sources, Index, Stimulus};
use serde_json::{json, Value};

fn files() -> Index<Vec<u8>> {
    let source = "contracts/providers/desk.facilities.json";
    let mut provider: Value = serde_json::from_slice(include_bytes!(
        "nested_prepare/contracts/providers/desk.facilities.json"
    ))
    .unwrap();
    let mut subset = provider["requests"]["inspect"]["fields"]["buildings"].clone();
    subset.as_object_mut().unwrap().remove("identity");
    subset["items"].as_object_mut().unwrap().remove("building");
    let exits = &mut subset["items"]["exits"];
    exits.as_object_mut().unwrap().remove("identity");
    exits["items"].as_object_mut().unwrap().remove("exit");
    provider["operations"] = json!({"summary":[{
        "activity":"read-record","recipient":"inspection","purpose":"accessibility",
        "settings":{"projection":"summary"},"inputs":{"sites":subset},"origins":{},
        "outputs":{"status":{"type":"code","basis":"confirmed","codes":["current"]}},
        "recovery":{"method":"read","protection":"none","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":3600}
    }]});
    let xml = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
        xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:facilities">
      <process id="inspect" isExecutable="true">
        <startEvent id="start"><extensionElements><flow:request ref="office.inspect"/></extensionElements></startEvent>
        <serviceTask id="summary"><extensionElements>
          <flow:call ref="office.summary" projection="summary"><flow:input name="sites" from="start.buildings"/></flow:call>
        </extensionElements></serviceTask>
        <endEvent id="done"/>
        <sequenceFlow id="entry" sourceRef="start" targetRef="summary"/>
        <sequenceFlow id="finish" sourceRef="summary" targetRef="done"/>
      </process>
    </definitions>"#;
    Index::from([
        (
            "flow.yaml".into(),
            include_str!("nested_prepare/flow.yaml")
                .replace(
                    "    file:",
                    "    asService: {role: inspector, products: [office]}\n    file:",
                )
                .into_bytes(),
        ),
        (source.into(), serde_json::to_vec_pretty(&provider).unwrap()),
        ("processes/inspect.bpmn".into(), xml.as_bytes().to_vec()),
    ])
}

#[test]
fn one_call_reveals_only_approved_recursive_fields_and_preserves_known_empty_groups() {
    let plan = load_sources(files()).unwrap().plan;
    let input = json!({"buildings":[
        {"building":"A","exits":[{"exit":"1","accessible":true},{"exit":"2","accessible":false}]},
        {"building":"B","exits":[{"exit":"1","accessible":false}]},
        {"building":"C","exits":[]}
    ]});
    let expected = json!({"sites":[{"exits":[{"accessible":true},{"accessible":false}]},
        {"exits":[{"accessible":false}]},{"exits":[]}]});
    let start = plan.begin("site-review", "inspect", &input, 0).unwrap();
    let change = plan.decide(&start, 0, Stimulus::Wake).unwrap();
    assert_eq!(change.intents.len(), 1);
    assert_eq!(change.intents[0].call.values, expected);
    let next = serial::run(&plan, "inspect", &input, &Index::new())
        .unwrap()
        .next
        .unwrap();
    assert_eq!(next.values, expected);
    assert_eq!(
        plan.invocation("inspect", &next).unwrap()["values"],
        expected
    );
}

#[test]
fn an_unknown_leaf_is_rejected_even_when_no_rows_are_observed() {
    let mut source = files();
    let bytes = source
        .get_mut("contracts/providers/desk.facilities.json")
        .unwrap();
    let mut provider: Value = serde_json::from_slice(bytes).unwrap();
    provider["operations"]["summary"][0]["inputs"]["sites"]["items"]["exits"]["items"]["secret"] =
        json!({"type":"boolean","basis":"confirmed"});
    *bytes = serde_json::to_vec(&provider).unwrap();
    assert!(load_sources(source).is_err());
}

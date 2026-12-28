// SPDX-License-Identifier: Apache-2.0
//! Static review of command authority in checked BPMN. No installed owner is assumed.
use registry_flow_core::{load_sources, Index};
use serde_json::{json, Value};

fn process(id: &str, body: &str) -> Vec<u8> {
    format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:flow="urn:registry:flow:1"
        expressionLanguage="urn:registry:flow:condition:1" targetNamespace="urn:example:shelves">
        <process id="{id}" isExecutable="true">{body}</process></definitions>"#
    )
    .into_bytes()
}

fn command(id: &str, projection: &str) -> String {
    format!(
        r#"<serviceTask id="{id}"><extensionElements>
      <flow:call ref="book.action" action="open" projection="{projection}">
        <flow:input name="key" from="start.{projection}"/>
      </flow:call></extensionElements></serviceTask>"#
    )
}

fn project(body: &str, child: Option<(&str, &str)>, per_item: bool) -> Index<Vec<u8>> {
    let mut files = Index::new();
    let serial = json!({"type":"reference","basis":"confirmed"});
    let mut manifest = json!({
        "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
        "kind":"FlowProject","project":{"id":"shelves","version":"1"},
        "processes":{"put":{"file":"processes/put.bpmn","callers":{"machine":{"roles":["keeper"]}},
            "asService":{"role":"record","products":["book"]}}},
        "connections":{"book":"breg.stock"}
    });
    if let Some((field, task)) = child {
        manifest["processes"]["write"] = json!({"file":"processes/write.bpmn",
            "callable":{"inputs":{(field):serial},"returns":{"stored":{}}}});
        files.insert(
            "processes/write.bpmn".into(),
            process(
                "write",
                &format!(
                    r#"
          <startEvent id="begin"/>{task}<endEvent id="stored"/>
          <sequenceFlow id="entry" sourceRef="begin" targetRef="open"/>
          <sequenceFlow id="finish" sourceRef="open" targetRef="stored"/>"#
                ),
            ),
        );
    }
    let action = |field: &str| {
        let origin = if matches!(field, "serial" | "other") {
            json!({"provider":"breg.stock","operation":"read","group":"rows","field":field})
        } else {
            json!({"start":true,"group":"order","field":field})
        };
        let mut op = json!({
            "activity":"run-registry-action","recipient":"store","purpose":"open",
            "settings":{"action":"open","projection":field},
            "exclusiveKey":"key","inputs":{"key":serial},"origins":{"key":origin},
            "outputs":{"status":{"type":"code","codes":["committed"],"basis":"confirmed"}},
            "native":{"project":"stock","revision":format!("sha256:{}","1".repeat(64)),
                "actionRevision":format!("sha256:{}","2".repeat(64)),
                "inputs":{"key":"serial"},"outputs":{},"effects":["entry"]},
            "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
                "maximumAttempts":1,"retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":3600}
        });
        if per_item && matches!(field, "serial" | "other") {
            op["perItem"] = json!(true);
        }
        op
    };
    let provider = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"breg.stock","version":"1","requests":{"order":{"version":"1","fields":{
            "first":serial,"second":serial,"which":{"type":"code","basis":"confirmed","codes":["a","b"]}}}},
        "operations":{"action":[action("first"),action("second"),action("serial"),action("other")],
            "read":[{"activity":"read-record","recipient":"store","purpose":"count",
                "inputs":{},"origins":{},"outputs":{
                    "status":{"type":"code","codes":["found"],"basis":"confirmed"},
                    "slots":{"type":"collection","identity":"serial","maximumItems":3,
                        "maximumBytes":8192,"basis":"confirmed","items":{"serial":serial,"other":serial}}},
                "recovery":{"method":"read","protection":"none","maximumAttempts":1,
                    "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":3600}}]}
    });
    files.insert(
        "contracts/providers/breg.stock.json".into(),
        serde_json::to_vec_pretty(&provider).unwrap(),
    );
    files.insert(
        "flow.yaml".into(),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    );
    files.insert("processes/put.bpmn".into(),process("put", &format!(r#"
      <startEvent id="start"><extensionElements><flow:request ref="book.order"/></extensionElements></startEvent>
      {body}<endEvent id="done"/>"#)));
    files
}

fn fork(left: &str, right: &str) -> String {
    format!(
        r#"<parallelGateway id="fork"/>{left}{right}<parallelGateway id="join"/>
      <sequenceFlow id="entry" sourceRef="start" targetRef="fork"/>
      <sequenceFlow id="one" sourceRef="fork" targetRef="left"/>
      <sequenceFlow id="two" sourceRef="fork" targetRef="right"/>
      <sequenceFlow id="leave_one" sourceRef="left" targetRef="join"/>
      <sequenceFlow id="leave_two" sourceRef="right" targetRef="join"/>
      <sequenceFlow id="finish" sourceRef="join" targetRef="done"/>"#
    )
}

fn refused(files: Index<Vec<u8>>) {
    let errors = load_sources(files).expect_err("unsafe authorizations must fail at check time");
    assert!(
        errors.iter().any(|e| e.code == "flow.exclusive.conflict"),
        "{errors:?}"
    );
}

#[test]
fn shared_source_conflicts_only_on_simultaneous_paths() {
    let left = command("left", "first");
    let both = fork(&left, &command("right", "first"));
    refused(project(&both, None, false));
    let either = both.replace("parallelGateway", "exclusiveGateway")
        .replace("id=\"fork\"/>", "id=\"fork\" default=\"two\"/>")
        .replace("targetRef=\"left\"/>",r#"targetRef="left">
          <conditionExpression xsi:type="tFormalExpression">start.which = "a"</conditionExpression></sequenceFlow>"#);
    load_sources(project(&either, None, false)).unwrap();
    load_sources(project(
        &fork(&left, &command("right", "second")),
        None,
        false,
    ))
    .unwrap();
}

#[test]
fn a_child_cannot_hide_a_shared_key() {
    let right = r#"<callActivity id="right" calledElement="write"><extensionElements>
      <flow:input name="first" from="start.first"/></extensionElements></callActivity>"#;
    let task = command("open", "first");
    let shared = Some(("first", task.as_str()));
    refused(project(
        &fork(&command("left", "first"), right),
        shared,
        false,
    ));
    load_sources(project(
        &fork(&command("left", "second"), right),
        shared,
        false,
    ))
    .unwrap();
}

#[test]
fn one_approval_cannot_authorize_sibling_actions() {
    let source = registry_flow_core::load("../../products/flow/examples/renewal-sites").unwrap();
    let mut files = source.sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let provider = files
        .get_mut("contracts/providers/breg.licensing.json")
        .unwrap();
    let mut book: Value = serde_json::from_slice(provider).unwrap();
    let mut second = book["operations"]["action"][0].clone();
    second["settings"]["action"] = json!("extend_other");
    book["operations"]["action"]
        .as_array_mut()
        .unwrap()
        .push(second);
    *provider = serde_json::to_vec_pretty(&book).unwrap();
    let xml = files.get_mut("processes/service.bpmn").unwrap();
    let text = std::str::from_utf8(xml).unwrap();
    let start = text.find("<serviceTask id=\"renew\"").unwrap();
    let end = text[start..].find("</serviceTask>").unwrap() + start + "</serviceTask>".len();
    let task = &text[start..end];
    let both = fork(
        &task.replace("id=\"renew\"", "id=\"left\""),
        &task
            .replace("id=\"renew\"", "id=\"right\"")
            .replace("renew_licence", "extend_other"),
    );
    *xml = text
        .replace(
            task,
            &both.replace(
                r#"<sequenceFlow id="entry" sourceRef="start" targetRef="fork"/>"#,
                "",
            ),
        )
        .replace("targetRef=\"renew\"", "targetRef=\"fork\"")
        .replace(
            r#"<sequenceFlow id="path8" sourceRef="renew" targetRef="done"/>"#,
            "",
        )
        .into_bytes();
    refused(files.clone());

    // A non-disclosed approval prerequisite is also a one-time authority.
    for op in book["operations"]["action"].as_array_mut().unwrap() {
        op["inputs"].as_object_mut().unwrap().remove("approval");
        let proof = op["origins"]
            .as_object_mut()
            .unwrap()
            .remove("approval")
            .unwrap();
        op["requires"].as_array_mut().unwrap().push(proof);
    }
    files.insert(
        "contracts/providers/breg.licensing.json".into(),
        serde_json::to_vec_pretty(&book).unwrap(),
    );
    let xml = files.get_mut("processes/service.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(r#"<flow:input name="approval" from="decide.receipt"/>"#, "")
        .into_bytes();
    refused(files);
}

fn items(field: &str, source: &str, granted: bool) -> Index<Vec<u8>> {
    let call = format!(
        r#"<serviceTask id="read"><extensionElements>
      <flow:call ref="book.read"/></extensionElements></serviceTask>
      <callActivity id="each" calledElement="write"><extensionElements>
        <flow:items from="read.slots" item="row" output="result" concurrency="2"/>
        <flow:input name="{field}" from="{source}"/>
      </extensionElements><multiInstanceLoopCharacteristics/></callActivity>
      <sequenceFlow id="entry" sourceRef="start" targetRef="read"/>
      <sequenceFlow id="list" sourceRef="read" targetRef="each"/>
      <sequenceFlow id="finish" sourceRef="each" targetRef="done"/>"#
    );
    project(&call, Some((field, &command("open", field))), granted)
}

#[test]
fn item_authority_requires_both_the_original_member_identity_and_the_reviewed_grant() {
    refused(items("first", "start.first", false));
    refused(items("serial", "row.serial", false));
    refused(items("other", "row.other", true));
    load_sources(items("serial", "row.serial", true)).unwrap();
}

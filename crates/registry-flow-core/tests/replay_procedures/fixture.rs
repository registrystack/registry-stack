// SPDX-License-Identifier: Apache-2.0
//! One invented print run. A sheet has its own colour and serial number.
//! Every wrapper uses the same local IDs. Nothing here reads a checked plan.
use registry_flow_core::Index;
use serde_json::{json, Value};

pub const START: i64 = 1_735_689_600_000; // 2025-01-01 00:00:00 UTC
pub const EXAMPLE: &str = "examples/run.json";

#[derive(Clone, Copy, Debug)]
pub enum Timer {
    Relative,
    Date,
    Past,
    Now,
}

#[derive(Debug)]
pub struct Case {
    pub colours: Vec<&'static str>,
    pub layers: usize,
    pub stamps: usize,
    pub timer: Timer,
    pub late: bool,
    pub stop: Option<usize>,
}

pub fn cases() -> Vec<Case> {
    use Timer::*;
    let mut cases = vec![];
    for count in 1..=3 {
        for layers in 0..=2 {
            let colours = (0..count)
                .map(|i| {
                    if (i + layers) % 2 == 0 {
                        "chalk"
                    } else {
                        "ink"
                    }
                })
                .collect();
            cases.push(Case {
                colours,
                layers,
                stamps: 1,
                timer: Relative,
                late: layers == 2,
                stop: None,
            });
        }
    }
    // Each absolute date consumes the full static duration bound, so each
    // date case uses a single call. Relative waits cover successive dates.
    for (timer, late) in [(Date, false), (Date, true), (Now, false), (Past, false)] {
        cases.push(Case {
            colours: vec!["ink"],
            layers: 2,
            stamps: 1,
            timer,
            late,
            stop: None,
        });
    }
    for stop in [0, 1] {
        cases.push(Case {
            colours: vec!["ink", "chalk", "ink"],
            layers: 2,
            stamps: 1,
            timer: Relative,
            late: false,
            stop: Some(stop),
        });
    }
    cases.push(Case {
        colours: vec!["ink"],
        layers: 1,
        stamps: 11,
        timer: Relative,
        late: false,
        stop: None,
    });
    cases
}

fn document(id: &str, body: &str) -> Vec<u8> {
    format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    targetNamespace="urn:example:press" expressionLanguage="urn:registry:flow:condition:1">
    <process id="{id}" isExecutable="true">{body}</process></definitions>"#
    )
    .into_bytes()
}

fn edge(id: &str, from: &str, to: &str) -> String {
    format!(r#"<sequenceFlow id="{id}" sourceRef="{from}" targetRef="{to}"/>"#)
}

fn choice(field: &str, short: &str, long: &str) -> String {
    format!(
        r#"<exclusiveGateway id="sort" default="dark"/>
    <sequenceFlow id="light" sourceRef="sort" targetRef="{short}">
      <conditionExpression xsi:type="tFormalExpression">{field} = "chalk"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="dark" sourceRef="sort" targetRef="{long}"/>"#
    )
}

fn interface(prefix: &str) -> Value {
    json!({"fields":{
        "shade":{"from":format!("{prefix}.shade"),"type":"code","codes":["chalk","ink"]},
        "lot":{"from":format!("{prefix}.lot"),"type":"integer","minimum":1,"maximum":3}
    }})
}

fn procedure(name: &str, returns: Value) -> Value {
    json!({"file":format!("processes/{name}.bpmn"),"callable":{
        "inputs":{
            "shade":{"type":"code","codes":["chalk","ink"],"basis":"proposed"},
            "lot":{"type":"integer","minimum":1,"maximum":3,"constant":true,"basis":"proposed"}
        },
        "returns":returns
    }})
}

impl Case {
    pub fn input(&self) -> Value {
        let mut input = json!({});
        for (i, colour) in self.colours.iter().enumerate() {
            input[format!("shade{i}")] = json!(colour);
        }
        input
    }

    pub fn end(&self) -> &'static str {
        if self.colours.last() == Some(&"chalk") {
            "stacked"
        } else {
            "wrapped"
        }
    }

    pub fn sources(&self) -> Index<Vec<u8>> {
        let mut files = Index::new();
        let mut manifest = json!({
            "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
            "kind":"FlowProject","project":{"id":"printshop","version":"1"},
            "processes":{
                "press":{"file":"processes/press.bpmn","runDeadlineDays":1,
                         "callers":{"machine":{"roles":["printer"]}}},
                "dry":procedure("dry",json!({"pale":interface("start"),"darkened":interface("start")})),
                "stamp":{"file":"processes/stamp.bpmn","callable":{"inputs":{},"returns":{"ready":{}}}}
            }
        });
        files.insert(
            "processes/stamp.bpmn".into(),
            document(
                "stamp",
                r#"
        <startEvent id="enter"/><endEvent id="ready"/>
        <sequenceFlow id="seal" sourceRef="enter" targetRef="ready"/>"#,
            ),
        );

        let timer = match self.timer {
            Timer::Relative => "<timeDuration>PT2S</timeDuration>",
            Timer::Date => "<timeDate>2025-01-01T01:00:02.000001+01:00</timeDate>",
            Timer::Past => "<timeDate>2024-12-31T23:59:59.999Z</timeDate>",
            Timer::Now => "<timeDate>2025-01-01T00:00:00Z</timeDate>",
        };
        let mut dry = format!(
            r#"<startEvent id="enter"/>
        <intermediateCatchEvent id="rest"><timerEventDefinition>{timer}</timerEventDefinition></intermediateCatchEvent>
        <endEvent id="pale"/><endEvent id="darkened"/>"#
        );
        dry += &edge("pause", "enter", "rest");
        dry += &edge("check", "rest", "sort");
        dry += &choice("start.shade", "pale", "mark0");
        for i in 0..self.stamps {
            let next = if i + 1 == self.stamps {
                "darkened".into()
            } else {
                format!("mark{}", i + 1)
            };
            dry += &format!(r#"<callActivity id="mark{i}" calledElement="stamp"/>"#);
            dry += &edge(&format!("after{i}"), &format!("mark{i}"), &next);
        }
        files.insert("processes/dry.bpmn".into(), document("dry", &dry));

        let mut target = String::from("dry");
        for layer in (0..self.layers).rev() {
            let id = format!("tray{layer}");
            manifest["processes"][&id] = procedure(&id, json!({"ready":interface("turn")}));
            let body = format!(
                r#"<startEvent id="enter"/>
            <callActivity id="turn" calledElement="{target}"><extensionElements>
              <flow:input name="shade" from="start.shade"/><flow:input name="lot" from="start.lot"/>
            </extensionElements></callActivity>
            <endEvent id="ready"/>
            <sequenceFlow id="send" sourceRef="enter" targetRef="turn"/>
            <sequenceFlow id="take" sourceRef="turn" targetRef="ready"/>"#
            );
            files.insert(format!("processes/{id}.bpmn"), document(&id, &body));
            target = id;
        }

        let mut schema = json!({"$schema":"https://json-schema.org/draft/2020-12/schema",
            "type":"object","additionalProperties":false,"properties":{},
            "required":self.input().as_object().unwrap().keys().collect::<Vec<_>>()});
        let mut root = String::from(
            r#"<startEvent id="enter"><extensionElements>
            <flow:request ref="local.order"/></extensionElements></startEvent>
            <endEvent id="stacked"/><endEvent id="wrapped"/>"#,
        );
        let mut prior = "enter".to_owned();
        for i in 0..self.colours.len() {
            schema["properties"][format!("shade{i}")] =
                json!({"type":"string","enum":["chalk","ink"]});
            root += &format!(
                r#"<callActivity id="sheet{i}" calledElement="{target}"><extensionElements>
              <flow:input name="shade" from="enter.shade{i}"/><flow:input name="lot" value="{}"/>
            </extensionElements></callActivity>"#,
                i + 1
            );
            let site = format!("sheet{i}");
            root += &edge(&format!("load{i}"), &prior, &site);
            prior = site;
        }
        root += &edge("finish", &prior, "sort");
        root += &choice(&format!("{prior}.shade"), "stacked", "wrapped");
        files.insert("processes/press.bpmn".into(), document("press", &root));

        let events = match self.timer {
            Timer::Relative => vec![json!({"advanceSeconds":2}); self.colours.len()],
            Timer::Date => vec![json!({"advanceSeconds":3})],
            Timer::Past | Timer::Now => vec![],
        };
        let example = json!({
            "apiVersion":"id.registrystack.org/formats/flow/example/v1alpha2",
            "kind":"FlowExample","process":"press","input":self.input(),
            "startAt":"2025-01-01T00:00:00Z","events":events,
            "expect":{"calls":[],"disclosures":{},"end":self.end(),"output":{}}
        });
        for (name, value) in [
            ("flow.yaml", manifest),
            ("contracts/requests/order.schema.json", schema),
            (EXAMPLE, example),
        ] {
            files.insert(name.into(), serde_json::to_vec_pretty(&value).unwrap());
        }
        files
    }
}

// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{decision, Decision};
use serde_json::json;

const FEE: &str = include_str!("../../../../products/flow/examples/quote/decisions/fee_band.dmn");
const QUOTE: &str = include_str!("../../../../products/flow/examples/quote/processes/quote.bpmn");

fn declaration() -> ProcessFile {
    serde_json::from_value(json!({"file":"processes/quote.bpmn"})).unwrap()
}

fn parse_process(text: &str, callable: bool) -> Checked<Process> {
    process_v2(text, &declaration(), callable)
}

fn table(text: &str) -> Checked<Decision> {
    decision::read_v2("decisions/fee_band.dmn", text)
}

fn step(body: &str) -> String {
    let before = QUOTE.find("<businessRuleTask").unwrap();
    let after = QUOTE.find("<endEvent").unwrap();
    format!("{}{}\n    {}", &QUOTE[..before], body, &QUOTE[after..])
}

fn wait(timer: &str) -> String {
    step(&format!(
        r#"<intermediateCatchEvent id="fee"><timerEventDefinition>{timer}</timerEventDefinition></intermediateCatchEvent>"#
    ))
}

#[test]
fn editor_default_hit_policy_is_unique_only_in_the_new_profile() {
    let saved = FEE.replace(r#" hitPolicy="UNIQUE""#, "");
    let err = decision::read("decisions/fee_band.dmn", &saved).unwrap_err();
    assert_eq!(err.code, "flow.xml.unsupported");
    assert_eq!(err.object_id, "bands");
    let explicit = table(FEE).unwrap();
    let implicit = table(&saved).unwrap();
    assert_eq!(json!(implicit), json!(explicit));
    for level in [json!(null), json!(1), json!(2), json!(3), json!(6)] {
        let input = if level.is_null() {
            Index::new()
        } else {
            Index::from([("level".into(), level)])
        };
        assert_eq!(
            implicit.evaluate(&input).unwrap().id,
            explicit.evaluate(&input).unwrap().id
        );
    }
    for policy in ["FIRST", "ANY", "RULE ORDER"] {
        let changed = FEE.replace("UNIQUE", policy);
        assert!(table(&changed).is_ok());
        assert!(decision::read("decisions/fee_band.dmn", &changed).is_err());
    }
    for policy in ["", "COLLECT", "unique"] {
        assert!(table(&FEE.replace("UNIQUE", policy)).is_err());
    }
}

#[test]
fn a_none_start_needs_a_callable_declaration() {
    let text = QUOTE.replace(
        r#"<extensionElements><flow:request ref="local.quote"/></extensionElements>"#,
        "",
    );
    assert!(process(&text, &declaration()).is_err());
    assert!(parse_process(&text, false).is_err());
    assert_eq!(
        json!(parse_process(&text, true).unwrap().steps["start"].kind),
        "callable"
    );
    assert!(parse_process(QUOTE, true).is_err());
}

#[test]
fn call_activity_is_a_local_reference_with_direct_mappings() {
    let text = step(
        r#"<callActivity id="fee" calledElement="classify"><extensionElements>
        <flow:input name="level" from="start.level"/>
        <flow:input name="currency" value="coin"/>
        </extensionElements></callActivity>"#,
    );
    assert!(process(&text, &declaration()).is_err());
    let p = parse_process(&text, false).unwrap();
    let call = &p.steps["fee"];
    assert_eq!(json!(call.kind), "call");
    assert_eq!(call.reference, "classify");
    assert_eq!(call.inputs["level"].source(), Some("start.level"));
    assert!(matches!(&call.inputs["currency"], Mapping::Value(v) if v == "coin"));
    for target in [
        "",
        "v:classify",
        "classify.latest",
        "classify@2",
        "Classify",
        "${target}",
    ] {
        assert!(parse_process(&text.replace("classify", target), false).is_err());
    }
    for (from, to) in [
        ("currency", "level"),
        ("flow:input", "flow:output"),
        ("flow:input", "flow:call"),
        ("urn:registry:flow:1", "urn:unknown"),
        (r#"from="start.level""#, r#"from="start.level" value="0""#),
    ] {
        assert!(parse_process(&text.replace(from, to), false).is_err());
    }
    parse_process(
        &step(r#"<callActivity id="fee" calledElement="classify"/>"#),
        false,
    )
    .unwrap();
}

#[test]
fn wait_keeps_elapsed_time_and_absolute_instants_distinct_from_deadlines() {
    for (xml, expected) in [
        (
            "<timeDuration>PT1S</timeDuration>",
            json!({"waitForSeconds":1}),
        ),
        (
            "<timeDuration>P1DT2H30M</timeDuration>",
            json!({"waitForSeconds":95400}),
        ),
        (
            "<timeDuration>P365D</timeDuration>",
            json!({"waitForSeconds":31536000}),
        ),
        (
            "<timeDate>2026-10-14T20:01:00+02:00</timeDate>",
            json!({"instant":"2026-10-14T20:01:00+02:00"}),
        ),
        (
            "<timeDate>2026-10-14T18:01:00Z</timeDate>",
            json!({"instant":"2026-10-14T18:01:00Z"}),
        ),
        (
            "<timeDate>start.readyAt</timeDate>",
            json!({"field":"start.readyAt"}),
        ),
    ] {
        let text = wait(xml);
        assert!(process(&text, &declaration()).is_err());
        let p = parse_process(&text, false).unwrap();
        assert_eq!(json!(p.steps["fee"].kind), "wait");
        assert_eq!(json!(p.steps["fee"])["wait"], expected);
        assert!(p.timers.is_empty());
    }
    for xml in [
        "",
        "<timeCycle>R3/P1D</timeCycle>",
        "<timeDuration>PT0S</timeDuration>",
        "<timeDuration>P366D</timeDuration>",
        "<timeDuration>P18446744073709551616D</timeDuration>",
        "<timeDuration>P1M</timeDuration>",
        "<timeDuration>PT0.5S</timeDuration>",
        "<timeDuration>PT1S</timeDuration><timeDate>start.readyAt</timeDate>",
        "<timeDate>start.a</timeDate><timeDate>start.b</timeDate>",
        "<timeDate>2026-10-14T18:01:00</timeDate>",
        "<timeDate>2026-10-14?18:01:00Z</timeDate>",
        "<timeDate>2026-02-29T18:01:00Z</timeDate>",
        "<timeDate>now()</timeDate>",
        "<timeDate>start.readyAt + 1</timeDate>",
        "<timeDate>start.*</timeDate>",
        "<timeDate>start.readyAt.extra</timeDate>",
    ] {
        assert!(parse_process(&wait(xml), false).is_err(), "{xml}");
    }
}

#[test]
fn a_private_source_qualifies_one_role_without_overwriting_the_producer() {
    let text = step(
        r#"<serviceTask id="fee">
        <extensionElements><flow:call ref="office.check">
          <flow:source role="file" step="read" source="finding"/>
        </flow:call></extensionElements>
    </serviceTask>"#,
    );
    assert!(process(&text, &declaration()).is_err());
    let p = parse_process(&text, false).unwrap();
    assert_eq!(p.steps["fee"].sources["file"], "read");
    assert_eq!(json!(p.steps["fee"])["sourceNames"]["file"], "finding");
    for name in ["", "file.finding", "a/b"] {
        assert!(parse_process(&text.replace("finding", name), false).is_err());
    }
    let dup = text.replace(
        "</flow:call>",
        r#"<flow:source role="file" step="other"/></flow:call>"#,
    );
    assert!(parse_process(&dup, false).is_err());
}

#[test]
fn gateway_direction_comes_from_sequence_flow_endpoints() {
    let permit = include_str!("../../../../products/flow/examples/permit/processes/issue.bpmn");
    let saved = permit
        .replace(r#" gatewayDirection="Diverging""#, "")
        .replace(r#" gatewayDirection="Converging""#, "");
    let explicit = process(permit, &declaration()).unwrap();
    assert!(process(&saved, &declaration()).is_err());
    assert_eq!(
        json!(parse_process(&saved, false).unwrap()),
        json!(explicit)
    );
    for (before, after) in [
        ("Diverging", "Converging"),
        ("Converging", "Diverging"),
        ("Converging", "Mixed"),
        (r#"gatewayDirection="Converging""#, r#"default="s7""#),
    ] {
        assert!(parse_process(&permit.replacen(before, after, 1), false).is_err());
    }
}

#[test]
fn lanes_documentation_and_annotations_are_inert_and_checked() {
    let saved = QUOTE
        .replace(
            "<startEvent",
            r#"<documentation>Staff instructions</documentation>
        <laneSet id="staff"><lane id="clerk" name="Clerk">
          <flowNodeRef>start</flowNodeRef><flowNodeRef>fee</flowNodeRef>
        </lane></laneSet>
        <textAnnotation id="note"><text>Displays only</text></textAnnotation>
        <association id="link" sourceRef="fee" targetRef="note"/>
        <startEvent"#,
        )
        .replace(
            "</businessRuleTask>",
            "<documentation>Check</documentation></businessRuleTask>",
        );
    assert!(process(&saved, &declaration()).is_err());
    let original = process(QUOTE, &declaration()).unwrap();
    assert_eq!(
        json!(parse_process(&saved, false).unwrap()),
        json!(original)
    );
    for (before, after) in [
        ("<lane ", r#"<lane role="manager" "#),
        ("<flowNodeRef>fee", "<flowNodeRef>unknown"),
        ("<text>", "<text><flow:call/>"),
        ("<documentation>", "<documentation><flow:call/>"),
        (r#"targetRef="note""#, r#"targetRef="start""#),
        ("<association ", "<association xmlns=\"urn:unknown\" "),
    ] {
        assert!(parse_process(&saved.replacen(before, after, 1), false).is_err());
    }
}

#[test]
fn timer_expressions_require_the_bpmn_type_and_a_single_timer() {
    let date = r#"<timeDate xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="tFormalExpression">start.readyAt</timeDate>"#;
    let valid = wait(date);
    let p = parse_process(&valid, false).unwrap();
    assert_eq!(
        p.steps["fee"].sources().collect::<Vec<_>>(),
        ["start.readyAt"]
    );
    for bad in [
        valid.replace("tFormalExpression", "script"),
        valid.replace("tFormalExpression", "flow:tFormalExpression"),
        valid.replace("<timeDate ", r#"<timeDate language="javascript" "#),
        valid.replace("</timerEventDefinition>", "</timerEventDefinition><timerEventDefinition><timeDuration>PT1H</timeDuration></timerEventDefinition>"),
        valid.replace("</intermediateCatchEvent>", "<messageEventDefinition/></intermediateCatchEvent>"),
        valid.replace("<timeDate ", r#"<timeDate xmlns="urn:unknown" "#),
    ] {
        assert!(parse_process(&bad, false).is_err());
    }
}

#[test]
fn unsupported_new_controls_point_at_the_element_and_keep_values_private() {
    for (xml, code) in [
        (
            step(r#"<callActivity id="fee" calledElement="not/private-canary"/>"#),
            "flow.call.target",
        ),
        (
            wait("<timeDate>not/private-canary</timeDate>"),
            "flow.wait.instant",
        ),
        (
            wait("<timeDuration>not/private-canary</timeDuration>"),
            "flow.timer.duration",
        ),
        (wait(""), "flow.wait.definition"),
    ] {
        let d = parse_process(&xml, false).unwrap_err();
        assert_eq!(d.code, code);
        assert_eq!(d.object_id, "fee");
        let source = d.source.as_ref().unwrap();
        assert_eq!(source.line, Some(7));
        assert!(source.column.unwrap() > 1);
        assert!(!d.suggested_action.is_empty());
        assert!(!json!(d).to_string().contains("private-canary"));
    }
}

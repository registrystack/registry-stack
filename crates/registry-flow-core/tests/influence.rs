// SPDX-License-Identifier: Apache-2.0
//! Owner review names each proposed value that can decide an outside effect.
use registry_flow_core::{load, load_sources, owner_review::proposal, Index, Project};
use serde_json::{json, Value};

const MARK: &str = " can decide whether ";

fn provider() -> Value {
    let reference = json!({"type":"string","maximumLength":48,"basis":"confirmed"});
    let origin = json!({"ref":{"start":true,"group":"case","field":"ref"}});
    let read = json!({"method":"read","protection":"none","maximumAttempts":1,
        "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":300});
    let write = json!({"method":"lookup","protection":"business-key","settlement":"by-key",
        "maximumAttempts":1,"retryDelaySeconds":1,"reconciliationIntervalSeconds":30,
        "windowSeconds":60,"evidenceSeconds":300});
    let status = |codes: Value| json!({"type":"code","codes":codes,"basis":"confirmed"});
    let change = json!({"activity":"run-registry-action","recipient":"register","purpose":"update","settings":{"action":"amend"},
        "inputs":{"ref":reference},"origins":origin,"exclusiveKey":"ref",
        "outputs":{"status":status(json!(["committed"]))},"recovery":write});
    let mut decided = change.clone();
    decided["requires"] = json!([{"provider":"desk.work","operation":"review",
        "group":"decision","field":"status","code":"approved"}]);
    json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"desk.work","version":"1",
        "requests":{"submit":{"version":"1","fields":{
            "ref":reference,
            "level":{"type":"integer","minimum":0,"maximum":9,"basis":"proposed"},
            "sites":{"type":"collection","identity":"site","maximumItems":4,"maximumBytes":4096,
                "basis":"proposed","items":{"site":{"type":"reference","basis":"confirmed"}}},
            "kind":{"type":"code","codes":["new","old"],"basis":"confirmed"}}}},
        "operations":{
            "assess":[{"activity":"read-record","recipient":"helper","purpose":"suggest",
                "inputs":{"ref":reference},"origins":origin,
                "outputs":{"status":status(json!(["done"])),
                    "advice":{"type":"code","codes":["clear","doubt","unclear"],"basis":"proposed"},
                    "note":{"type":"code","codes":["seen"],"basis":"proposed","optional":true},
                    "fact":{"type":"code","codes":["open","closed"],"basis":"confirmed"}},
                "recovery":read}],
            "change":[change],
            "change_decided":[decided],
            "ask":[{"activity":"ask-an-office","recipient":"office","purpose":"check",
                "inputs":{"ref":reference},"origins":origin,
                "outputs":{"status":status(json!(["answered"]))},"recovery":write}],
            "review":[{"activity":"request-decision","recipient":"office","purpose":"decide",
                "inputs":{"ref":reference},"origins":origin,
                "outputs":{"status":status(json!(["approved","rejected"]))},"recovery":write}]}})
}

fn step(id: &str, operation: &str) -> String {
    let tag = if matches!(operation, "ask" | "review") {
        "userTask"
    } else {
        "serviceTask"
    };
    let action = if operation.starts_with("change") {
        r#" action="amend""#
    } else {
        ""
    };
    format!(
        r#"<{tag} id="{id}"><extensionElements><flow:call ref="desk.{operation}"{action}>
        <flow:input name="ref" from="start.ref"/></flow:call></extensionElements></{tag}>"#
    )
}

fn split(id: &str, default: &str) -> String {
    let default = if default.is_empty() {
        String::new()
    } else {
        format!(r#" default="{default}""#)
    };
    format!(r#"<exclusiveGateway id="{id}"{default}/>"#)
}

fn end(id: &str) -> String {
    format!(r#"<endEvent id="{id}"/>"#)
}

fn flow(id: &str, from: &str, to: &str) -> String {
    format!(r#"<sequenceFlow id="{id}" sourceRef="{from}" targetRef="{to}"/>"#)
}

fn when(id: &str, from: &str, to: &str, condition: &str) -> String {
    format!(
        r#"<sequenceFlow id="{id}" sourceRef="{from}" targetRef="{to}">
        <conditionExpression xsi:type="bpmn:tFormalExpression">{condition}</conditionExpression></sequenceFlow>"#
    )
}

fn drawing(id: &str, start: &str, body: &[String]) -> Vec<u8> {
    format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
        xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:influence"
        expressionLanguage="urn:registry:flow:condition:1">
        <process id="{id}" isExecutable="true">{start}{}</process></definitions>"#,
        body.concat()
    )
    .into_bytes()
}

const START: &str = r#"<startEvent id="start"><extensionElements><flow:request ref="desk.submit"/></extensionElements></startEvent>"#;
const TABLE: &str = r#"<definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/"
    id="bands" name="Bands" namespace="urn:example:bands">
  <decision id="band" name="Band"><decisionTable id="rows" hitPolicy="UNIQUE">
    <input id="in_level"><inputExpression id="level_value" typeRef="number"><text>level</text></inputExpression></input>
    <output id="out_band" name="band" typeRef="string"><outputValues><text>"low","high"</text></outputValues></output>
    <rule id="small"><inputEntry><text>&lt;= 7</text></inputEntry><outputEntry><text>"low"</text></outputEntry></rule>
    <rule id="large"><inputEntry><text>&gt;= 8</text></inputEntry><outputEntry><text>"high"</text></outputEntry></rule>
  </decisionTable></decision>
</definitions>"#;
const BAND: &str = r#"<businessRuleTask id="rate"><extensionElements><flow:decision ref="band">
    <flow:input name="level" from="start.level"/></flow:decision></extensionElements></businessRuleTask>"#;

fn sources(body: &[String]) -> Index<Vec<u8>> {
    let mut files = Index::from([
        (
            "contracts/providers/desk.work.json".to_owned(),
            provider().to_string().into_bytes(),
        ),
        (
            "processes/case.bpmn".to_owned(),
            drawing("case", START, body),
        ),
    ]);
    let mut manifest = json!({
        "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2","kind":"FlowProject",
        "project":{"id":"influence","version":"1"},"connections":{"desk":"desk.work"},
        "processes":{"case":{"file":"processes/case.bpmn","callers":{"machine":{"roles":["clerk"]}},
            "asService":{"role":"worker","products":["desk"]}}}});
    if body.concat().contains("flow:decision") {
        manifest["decisions"] = json!(["decisions/band.dmn"]);
        files.insert("decisions/band.dmn".into(), TABLE.as_bytes().to_vec());
    }
    files.insert("flow.yaml".into(), manifest.to_string().into_bytes());
    files
}

/// Add a procedure that another process calls.
fn procedure(files: &mut Index<Vec<u8>>, id: &str, interface: Value, body: &[String]) {
    let mut manifest: Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
    manifest["processes"][id] = json!({"file":format!("processes/{id}.bpmn"),"callable":interface});
    files.insert("flow.yaml".into(), manifest.to_string().into_bytes());
    let file = format!("processes/{id}.bpmn");
    files.insert(file, drawing(id, r#"<startEvent id="begin"/>"#, body));
}

fn checked(files: Index<Vec<u8>>) -> Project {
    load_sources(files).unwrap_or_else(|e| panic!("{e:?}"))
}

fn found(project: &Project) -> Vec<String> {
    let summary = json!(proposal(project, None).unwrap().summary);
    let mut lines = vec![];
    for kind in ["services", "procedures"] {
        for section in summary[kind].as_object().unwrap().values() {
            for line in section["statements"].as_array().unwrap() {
                let line = line.as_str().unwrap();
                if line.contains(MARK) {
                    lines.push(line.to_owned());
                }
            }
        }
    }
    lines
}

fn finds(body: &[String]) -> Vec<String> {
    found(&checked(sources(body)))
}

/// A suggestion, a split on it and a route to each of two ends.
fn suggestion(yes: &str, no: &str) -> Vec<String> {
    vec![
        step("assess", "assess"),
        split("check", "other"),
        flow("f1", "start", "assess"),
        flow("f2", "assess", "check"),
        when("clear", "check", yes, r#"assess.advice = "clear""#),
        flow("other", "check", no),
    ]
}

fn direct() -> Vec<String> {
    let mut body = suggestion("change", "stopped");
    body.extend([
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f3", "change", "done"),
    ]);
    body
}

#[test]
fn a_suggestion_decides_directly() {
    assert_eq!(
        finds(&direct()),
        ["A proposed value can decide whether case.change runs. case.assess.advice decides at check, if assess.advice is clear. The desk.work contract requires no office decision."]
    );
}

#[test]
fn the_default_route_is_named_too() {
    let mut body = suggestion("stopped", "change");
    body.extend([
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f3", "change", "done"),
    ]);
    assert_eq!(
        finds(&body),
        ["A proposed value can decide whether case.change runs. case.assess.advice decides at check, on the default route. The desk.work contract requires no office decision."]
    );
}

#[test]
fn a_missing_value_decides_on_both_of_its_routes() {
    for (to, other, route) in [
        (
            "change",
            "stopped",
            "if assess.note is missing (no value was returned)",
        ),
        ("stopped", "change", "on the default route"),
    ] {
        // Only a drawing with a round can ask for a missing value.
        let body = [
            r#"<exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>"#
                .to_owned(),
            step("assess", "assess"),
            split("open", "back"),
            split("check", "other"),
            step("change", "change"),
            end("done"),
            end("stopped"),
            end("limit"),
            flow("f1", "start", "again"),
            flow("enter", "again", "assess"),
            flow("last", "again", "limit"),
            flow("f2", "assess", "open"),
            when("is_open", "open", "check", r#"assess.fact = "open""#),
            flow("back", "open", "again"),
            when("absent", "check", to, "assess.note = null"),
            flow("other", "check", other),
            flow("f3", "change", "done"),
        ];
        let lines = finds(&body);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains(&format!(
                "whether case.change runs. case.assess.note decides at check, {route}."
            )),
            "{lines:?}"
        );
    }
}

#[test]
fn a_table_keeps_the_source_of_its_result() {
    let body = [
        BAND.to_owned(),
        split("check", ""),
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f1", "start", "rate"),
        flow("f2", "rate", "check"),
        when("low", "check", "change", r#"rate.band = "low""#),
        when("high", "check", "stopped", r#"rate.band = "high""#),
        flow("f3", "change", "done"),
    ];
    let lines = finds(&body);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("case.start.level decides at check, if rate.band is low."),
        "{lines:?}"
    );
    // The boundary of a rule is a literal. It stays in the table.
    assert!(!lines[0].contains('7') && !lines[0].contains('8'));
}

fn screen(files: &mut Index<Vec<u8>>) {
    let mut body = suggestion("fine", "unsure");
    body.extend([end("fine"), end("unsure")]);
    let body: Vec<_> = body
        .iter()
        .map(|s| s.replace(r#"sourceRef="start""#, r#"sourceRef="begin""#))
        .collect();
    let interface = json!({"inputs":{"ref":{"type":"string","maximumLength":48,"basis":"confirmed"}},
        "returns":{"fine":{},"unsure":{}}});
    procedure(files, "screen", interface, &body);
}

fn call(id: &str, target: &str, inputs: &[(&str, &str)]) -> String {
    let inputs: String = inputs
        .iter()
        .map(|(name, from)| format!(r#"<flow:input name="{name}" from="{from}"/>"#))
        .collect();
    format!(
        r#"<callActivity id="{id}" calledElement="{target}"><extensionElements>{inputs}</extensionElements></callActivity>"#
    )
}

#[test]
fn the_outcome_of_a_called_procedure_keeps_its_source() {
    let mut files = sources(&[
        call("first", "screen", &[("ref", "start.ref")]),
        split("check", "other"),
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f1", "start", "first"),
        flow("f2", "first", "check"),
        when("ok", "check", "change", r#"first.outcome = "fine""#),
        flow("other", "check", "stopped"),
        flow("f3", "change", "done"),
    ]);
    screen(&mut files);
    let lines = found(&checked(files));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("whether case.change runs. screen.assess.advice decides at check, if first.outcome is fine."),
        "{lines:?}"
    );
}

/// The procedure changes the register only for a low level of its caller.
fn handle(files: &mut Index<Vec<u8>>) {
    let interface = json!({"inputs":{
            "ref":{"type":"string","maximumLength":48,"basis":"confirmed"},
            "level":{"type":"integer","minimum":0,"maximum":9,"basis":"proposed"}},
        "returns":{"changed":{},"left":{}}});
    procedure(
        files,
        "handle",
        interface,
        &[
            BAND.to_owned(),
            split("gate", ""),
            step("change", "change"),
            end("changed"),
            end("left"),
            flow("g1", "begin", "rate"),
            flow("g2", "rate", "gate"),
            when("low", "gate", "change", r#"rate.band = "low""#),
            when("high", "gate", "left", r#"rate.band = "high""#),
            flow("g3", "change", "changed"),
        ],
    );
    let mut manifest: Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
    manifest["decisions"] = json!(["decisions/band.dmn"]);
    files.insert("flow.yaml".into(), manifest.to_string().into_bytes());
    files.insert("decisions/band.dmn".into(), TABLE.as_bytes().to_vec());
}

#[test]
fn an_action_inside_a_called_procedure_names_the_value_of_the_caller() {
    let mut files = sources(&[
        call(
            "go",
            "handle",
            &[("ref", "start.ref"), ("level", "start.level")],
        ),
        end("done"),
        flow("f1", "start", "go"),
        flow("f2", "go", "done"),
    ]);
    handle(&mut files);
    let lines = found(&checked(files));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("whether handle.change runs, called from go. case.start.level decides at handle.gate, if rate.band is low."),
        "{lines:?}"
    );
    assert!(
        lines[1].contains(
            "whether handle.change runs. handle.start.level decides at gate, if rate.band is low."
        ),
        "{lines:?}"
    );
}

#[test]
fn a_suggestion_can_decide_whether_a_procedure_is_called() {
    let mut body = suggestion("go", "stopped");
    body.extend([
        call("go", "record", &[("ref", "start.ref")]),
        end("done"),
        end("stopped"),
        flow("f3", "go", "done"),
    ]);
    let mut files = sources(&body);
    procedure(
        &mut files,
        "record",
        json!({"inputs":{"ref":{"type":"string","maximumLength":48,"basis":"confirmed"}},"returns":{"saved":{}}}),
        &[
            step("change", "change"),
            end("saved"),
            flow("g1", "begin", "change"),
            flow("g2", "change", "saved"),
        ],
    );
    let lines = found(&checked(files));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("whether record.change runs, called from go. case.assess.advice decides at check, if assess.advice is clear."),
        "{lines:?}"
    );
}

#[test]
fn routes_that_always_reach_the_same_action_are_no_finding() {
    let mut body = suggestion("meet", "pause");
    body.extend([
        r#"<intermediateCatchEvent id="pause"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>"#.to_owned(),
        split("meet", ""),
        step("change", "change"),
        end("done"),
        flow("f3", "pause", "meet"),
        flow("f4", "meet", "change"),
        flow("f5", "change", "done"),
    ]);
    assert_eq!(finds(&body), [""; 0]);
}

#[test]
fn a_later_confirmed_check_is_not_blamed_on_an_earlier_suggestion() {
    let mut body = suggestion("meet", "pause");
    body.extend([
        r#"<intermediateCatchEvent id="pause"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>"#.to_owned(),
        split("meet", ""),
        split("open", ""),
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f3", "pause", "meet"),
        flow("f4", "meet", "open"),
        when("is_open", "open", "change", r#"assess.fact = "open""#),
        when("is_closed", "open", "stopped", r#"assess.fact = "closed""#),
        flow("f5", "change", "done"),
    ]);
    assert_eq!(finds(&body), [""; 0]);
}

#[test]
fn a_suggestion_that_skips_the_office_is_a_finding() {
    let mut body = suggestion("meet", "review");
    body.extend([
        step("review", "review"),
        split("decision", ""),
        split("meet", ""),
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f3", "review", "decision"),
        when("yes", "decision", "meet", r#"review.status = "approved""#),
        when("no", "decision", "stopped", r#"review.status = "rejected""#),
        flow("f4", "meet", "change"),
        flow("f5", "change", "done"),
    ]);
    let lines = finds(&body);
    assert!(
        lines.iter().any(|l| l.contains("whether case.change runs. case.assess.advice decides at check, always if assess.advice is clear. Its other routes lead there only after another condition.")),
        "{lines:?}"
    );
}

#[test]
fn a_question_to_an_office_is_shown_without_an_alarm() {
    let asked = |target: &str| {
        let mut body = suggestion(target, "stopped");
        if target == "ask" {
            body.extend([step("ask", "ask"), flow("f3", "ask", "done")]);
        }
        body.push(end("stopped"));
        body.push(end("done"));
        body
    };
    let new = checked(sources(&asked("ask")));
    assert_eq!(
        found(&new),
        ["A proposed value can decide whether case.ask asks staff at office. case.assess.advice decides at check, if assess.advice is clear."]
    );
    let old = checked(sources(&asked("done")));
    let report = proposal(&new, Some(&old)).unwrap();
    assert!(!report.widenings.iter().any(|l| l.contains(MARK)));
    assert!(report.changes.iter().any(|l| l.contains(MARK)));
}

/// An office decides, and the register asks for that decision.
fn decided(first: &[String], from: &str) -> Vec<String> {
    let mut body = first.to_vec();
    body.extend([
        step("review", "review"),
        split("decision", ""),
        step("change", "change_decided"),
        end("done"),
        end("refused"),
        flow("g1", "review", "decision"),
        when("yes", "decision", "change", r#"review.status = "approved""#),
        when("no", "decision", "refused", r#"review.status = "rejected""#),
        flow("g2", "change", "done"),
    ]);
    if !from.is_empty() {
        body.push(flow("g0", from, "review"));
    }
    body
}

#[test]
fn a_confirmed_office_decision_is_no_finding() {
    assert_eq!(finds(&decided(&[], "start")), [""; 0]);
}

#[test]
fn the_decision_that_the_contract_requires_is_named() {
    let mut first = suggestion("review", "stopped");
    first.push(end("stopped"));
    let lines = finds(&decided(&first, ""));
    let change = lines
        .iter()
        .find(|l| l.contains("case.change runs"))
        .unwrap();
    assert!(change.ends_with("The desk.work contract requires the office decision desk.work.review.status, which must be approved."), "{change}");
}

#[test]
fn another_round_can_repeat_an_action() {
    let body = [
        r#"<exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="last"/>"#.to_owned(),
        step("ask", "ask"),
        step("assess", "assess"),
        split("check", "back"),
        end("done"),
        end("limit"),
        flow("f1", "start", "again"),
        flow("enter", "again", "ask"),
        flow("last", "again", "limit"),
        flow("f2", "ask", "assess"),
        flow("f3", "assess", "check"),
        when("ok", "check", "done", r#"assess.advice = "clear""#),
        flow("back", "check", "again"),
    ];
    assert_eq!(
        finds(&body),
        ["A proposed value can decide whether case.ask asks staff at office again. case.assess.advice decides at check, on the default route."]
    );
}

#[test]
fn a_read_that_ends_a_wait_can_decide_what_follows() {
    let body = [
        step("assess", "assess"),
        step("ask", "ask"),
        r#"<boundaryEvent id="leave" attachedToRef="ask"><conditionalEventDefinition>
          <condition xsi:type="bpmn:tFormalExpression">assess.advice = "doubt"</condition>
          </conditionalEventDefinition></boundaryEvent>"#
            .to_owned(),
        step("change", "change"),
        end("done"),
        end("left"),
        flow("f1", "start", "assess"),
        flow("f2", "assess", "ask"),
        flow("f3", "ask", "change"),
        flow("f4", "change", "done"),
        flow("f5", "leave", "left"),
    ];
    let lines = finds(&body);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("whether case.change runs. case.assess.advice decides at ask, unless a repeated read ends the wait."),
        "{lines:?}"
    );
}

#[test]
fn a_parallel_branch_decides_only_its_own_actions() {
    let mut body = vec![
        r#"<parallelGateway id="both"/><parallelGateway id="joined"/>"#.to_owned(),
        step("assess", "assess"),
        split("check", "other"),
        step("inner", "change"),
        split("meet", ""),
        step("ask", "ask"),
        step("later", "ask"),
        end("done"),
        flow("f1", "start", "assess"),
        flow("f2", "assess", "both"),
        flow("f3", "both", "check"),
        flow("f4", "both", "ask"),
        when("clear", "check", "inner", r#"assess.advice = "clear""#),
        flow("other", "check", "meet"),
        flow("f5", "inner", "meet"),
        flow("f6", "meet", "joined"),
        flow("f7", "ask", "joined"),
        flow("f8", "joined", "later"),
        flow("f9", "later", "done"),
    ];
    let lines = finds(&body);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("whether case.inner runs."), "{lines:?}");

    // A suggestion before the fork decides both branches.
    body = suggestion("both", "stopped");
    body.extend([
        r#"<parallelGateway id="both"/><parallelGateway id="joined"/>"#.to_owned(),
        step("one", "change"),
        step("two", "ask"),
        end("done"),
        end("stopped"),
        flow("g1", "both", "one"),
        flow("g2", "both", "two"),
        flow("g3", "one", "joined"),
        flow("g4", "two", "joined"),
        flow("g5", "joined", "done"),
    ]);
    let lines = finds(&body);
    assert_eq!(lines.len(), 2, "{lines:?}");
}

#[test]
fn a_new_influence_is_a_risk_and_a_removed_one_is_another_change() {
    let plain = checked(sources(&[
        step("assess", "assess"),
        step("change", "change"),
        end("done"),
        flow("f1", "start", "assess"),
        flow("f2", "assess", "change"),
        flow("f3", "change", "done"),
    ]));
    let steered = checked(sources(&direct()));
    let text = "A proposed value can decide whether case.change runs. case.assess.advice";
    let report = proposal(&steered, Some(&plain)).unwrap();
    assert!(
        report
            .widenings
            .iter()
            .any(|l| l.starts_with("New influence of case.assess.advice. ") && l.contains(text)),
        "{:?}",
        report.widenings
    );
    let report = proposal(&plain, Some(&steered)).unwrap();
    assert!(!report.widenings.iter().any(|l| l.contains("influence")));
    assert!(
        report
            .changes
            .iter()
            .any(|l| l == "case.assess.advice no longer decides whether case.change runs."),
        "{:?}",
        report.changes
    );
    let report = proposal(&steered, Some(&steered)).unwrap();
    assert!(report.widenings.is_empty() && report.changes.is_empty());
}

/// Every shipped project that branches on the answer of a partner. No other
/// request follows these branches.
#[test]
fn booking_and_the_other_partner_examples_keep_their_review() {
    for name in ["direct_booking", "service_effect", "http_requests/search"] {
        let project = load(format!("../../products/flow/integration/{name}")).unwrap();
        assert_eq!(found(&project), [""; 0], "{name}");
    }
}

#[test]
fn a_derived_outcome_cannot_hide_its_source_from_the_next_procedure() {
    let mut files = sources(&[
        call("first", "screen", &[("ref", "start.ref")]),
        call(
            "go",
            "handle",
            &[("ref", "start.ref"), ("route", "first.outcome")],
        ),
        end("done"),
        flow("f1", "start", "first"),
        flow("f2", "first", "go"),
        flow("f3", "go", "done"),
    ]);
    screen(&mut files);
    let interface = json!({"inputs":{
            "ref":{"type":"string","maximumLength":48,"basis":"confirmed"},
            "route":{"type":"code","codes":["fine","unsure"],"basis":"derived"}},
        "returns":{"changed":{},"left":{}}});
    procedure(
        &mut files,
        "handle",
        interface,
        &[
            split("gate", "other"),
            step("change", "change"),
            end("changed"),
            end("left"),
            flow("g1", "begin", "gate"),
            when("ok", "gate", "change", r#"start.route = "fine""#),
            flow("other", "gate", "left"),
            flow("g3", "change", "changed"),
        ],
    );
    let lines = found(&checked(files));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("whether handle.change runs, called from go. screen.assess.advice decides at handle.gate, if start.route is fine."),
        "{lines:?}"
    );
}

/// Both ends return a confirmed fact, and the suggestion selects which one.
#[test]
fn a_returned_field_keeps_the_suggestion_that_selects_it() {
    let mut files = sources(&[
        call("first", "pick", &[("ref", "start.ref")]),
        split("check", "other"),
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f1", "start", "first"),
        flow("f2", "first", "check"),
        when("ok", "check", "change", r#"first.state = "open""#),
        flow("other", "check", "stopped"),
        flow("f3", "change", "done"),
    ]);
    let mut body = suggestion("one", "second");
    body[2] = flow("f1", "begin", "assess");
    body.extend([
        step("second", "assess"),
        end("one"),
        end("two"),
        flow("f3", "second", "two"),
    ]);
    let state = |from: &str| json!({"from":from,"type":"code","codes":["open","closed"],"basis":"confirmed"});
    let interface = json!({"inputs":{"ref":{"type":"string","maximumLength":48,"basis":"confirmed"}},
        "returns":{"one":{"fields":{"state":state("assess.fact")}},
            "two":{"fields":{"state":state("second.fact")}}}});
    procedure(&mut files, "pick", interface, &body);
    let lines = found(&checked(files));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("pick.assess.advice decides at check, if first.state is open."),
        "{lines:?}"
    );
}

#[test]
fn a_proposed_list_decides_how_often_a_procedure_runs() {
    let mut files = sources(&[
        r#"<callActivity id="each" calledElement="visit"><extensionElements>
        <flow:items from="start.sites" item="row" output="answers" concurrency="2"/>
        <flow:input name="ref" from="start.ref"/></extensionElements>
        <multiInstanceLoopCharacteristics isSequential="false"/></callActivity>"#
            .to_owned(),
        end("done"),
        flow("f1", "start", "each"),
        flow("f2", "each", "done"),
    ]);
    procedure(
        &mut files,
        "visit",
        json!({"inputs":{"ref":{"type":"string","maximumLength":48,"basis":"confirmed"}},"returns":{"asked":{}}}),
        &[
            step("ask", "ask"),
            end("asked"),
            flow("g1", "begin", "ask"),
            flow("g2", "ask", "asked"),
        ],
    );
    assert_eq!(
        found(&checked(files)),
        ["A proposed value can decide whether visit.ask asks staff at office, called from each. case.start.sites decides at each, once for each row of start.sites."]
    );
}

/// A calculation can carry a suggestion beside a confirmed fact.
#[test]
fn a_calculation_keeps_its_values_apart() {
    for (field, code, expected) in [("fact", "open", 0), ("advice", "clear", 1)] {
        let body = [
            step("assess", "assess"),
            r#"<task id="copy"><extensionElements><flow:prepare>
            <flow:input name="advice" from="assess.advice"/><flow:input name="fact" from="assess.fact"/>
            <flow:project name="advice" from="advice"/><flow:project name="fact" from="fact"/>
            </flow:prepare></extensionElements></task>"#
                .to_owned(),
            split("check", "other"),
            step("change", "change"),
            end("done"),
            end("stopped"),
            flow("f1", "start", "assess"),
            flow("f2", "assess", "copy"),
            flow("f3", "copy", "check"),
            when("yes", "check", "change", &format!(r#"copy.{field} = "{code}""#)),
            flow("other", "check", "stopped"),
            flow("f4", "change", "done"),
        ];
        assert_eq!(finds(&body).len(), expected, "{field}");
    }
}

/// Several splits on one way to an action make one sentence each.
#[test]
fn every_branch_on_the_way_is_named() {
    let mut body = suggestion("rate", "stopped");
    body.extend([
        BAND.to_owned(),
        split("size", ""),
        step("change", "change"),
        end("done"),
        end("stopped"),
        end("large"),
        flow("g1", "rate", "size"),
        when("low", "size", "change", r#"rate.band = "low""#),
        when("high", "size", "large", r#"rate.band = "high""#),
        flow("g2", "change", "done"),
    ]);
    assert_eq!(
        finds(&body),
        ["Proposed values can decide whether case.change runs. case.assess.advice decides at check, if assess.advice is clear. case.start.level decides at size, if rate.band is low. The desk.work contract requires no office decision."]
    );
}

fn with_contract(files: &mut Index<Vec<u8>>, edit: impl Fn(&mut Value)) {
    let file = "contracts/providers/desk.work.json";
    let mut contract: Value = serde_json::from_slice(&files[file]).unwrap();
    edit(&mut contract);
    files.insert(file.into(), contract.to_string().into_bytes());
}

/// The risks and the other changes that are about an influence.
fn compared(old: &Project, new: &Project) -> (Vec<String>, Vec<String>) {
    let report = proposal(new, Some(old)).unwrap();
    let about = |lines: Vec<String>| {
        let mut lines = lines;
        lines.retain(|l| l.contains(MARK));
        lines
    };
    (about(report.widenings), about(report.changes))
}

/// The suggestion asks the office. The other route stops, or goes around it.
fn around(new: bool) -> Vec<String> {
    let (refused, accepted) = if new {
        ("stopped", "meet")
    } else {
        ("meet", "change")
    };
    vec![
        step("assess", "assess"),
        split("check", "other"),
        step("review", "review"),
        split("decision", ""),
        split("meet", ""),
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f1", "start", "assess"),
        flow("f2", "assess", "check"),
        when("clear", "check", "review", r#"assess.advice = "clear""#),
        flow("other", "check", "meet"),
        flow("f3", "review", "decision"),
        when("yes", "decision", accepted, r#"review.status = "approved""#),
        when("no", "decision", refused, r#"review.status = "rejected""#),
        flow("f4", "meet", if new { "change" } else { "stopped" }),
        flow("f5", "change", "done"),
    ]
}

#[test]
fn the_same_value_on_a_new_route_around_the_office_is_a_risk() {
    let old = checked(sources(&around(false)));
    let new = checked(sources(&around(true)));
    let (risks, _) = compared(&old, &new);
    assert_eq!(risks.len(), 1, "{risks:?}");
    assert!(
        risks[0].starts_with("Changed influence of case.assess.advice. ")
            && risks[0].contains("whether case.change runs."),
        "{risks:?}"
    );
}

/// The branch and its condition stay. Only the office is gone.
#[test]
fn an_office_that_no_longer_stands_in_between_is_a_risk() {
    let version = |office: bool| {
        let (next, other) = if office {
            ("review", "late")
        } else {
            ("change", "stopped")
        };
        let mut body = suggestion(next, other);
        if office {
            body.extend([
                step("review", "review"),
                split("decision", ""),
                split("late", ""),
                flow("f4", "late", "stopped"),
                when("yes", "decision", "change", r#"review.status = "approved""#),
                when("no", "decision", "late", r#"review.status = "rejected""#),
                flow("f3", "review", "decision"),
            ]);
        }
        body.extend([
            step("change", "change"),
            end("done"),
            end("stopped"),
            flow("f5", "change", "done"),
        ]);
        checked(sources(&body))
    };
    let (asked, unasked) = (version(true), version(false));
    let (risks, _) = compared(&asked, &unasked);
    assert_eq!(risks.len(), 1, "{risks:?}");
    assert!(
        risks[0].starts_with("Changed influence of case.assess.advice. ")
            && risks[0].ends_with(" case.review is no longer always answered first."),
        "{risks:?}"
    );
    // Asking the office first is no risk.
    let (risks, _) = compared(&unasked, &asked);
    assert_eq!(risks, [""; 0]);
}

/// A doubtful case already went around the office, so the office does not
/// always come first. Now every other case goes around it as well.
#[test]
fn a_default_route_that_moves_is_a_risk() {
    let version = |around: bool| {
        let (clear, other) = if around {
            ("review", "meet")
        } else {
            ("review_too", "review_too")
        };
        let mut body = vec![
            step("assess", "assess"),
            split("check", "other"),
            step("review", "review"),
            split("decision", ""),
            split("meet", ""),
            split("open", ""),
            split("late", ""),
            step("change", "change"),
            end("done"),
            end("stopped"),
            flow("f1", "start", "assess"),
            flow("f2", "assess", "check"),
            when("clear", "check", clear, r#"assess.advice = "clear""#),
            when("doubt", "check", "meet", r#"assess.advice = "doubt""#),
            flow("other", "check", other),
            flow("f3", "review", "decision"),
            when("yes", "decision", "meet", r#"review.status = "approved""#),
            when("no", "decision", "late", r#"review.status = "rejected""#),
            flow("f4", "meet", "open"),
            when("is_open", "open", "change", r#"assess.fact = "open""#),
            when("is_closed", "open", "late", r#"assess.fact = "closed""#),
            flow("f5", "late", "stopped"),
            flow("f6", "change", "done"),
        ];
        if !around {
            body.extend([split("review_too", ""), flow("f7", "review_too", "review")]);
        }
        checked(sources(&body))
    };
    let (old, new) = (version(false), version(true));
    let report = proposal(&new, Some(&old)).unwrap();
    assert!(
        report
            .widenings
            .iter()
            .any(|l| l.starts_with("case changes route other. ")),
        "{:?}",
        report.widenings
    );
}

/// Another suggestion now leads to the action, on the same route.
#[test]
fn another_answer_on_the_same_route_is_a_risk() {
    let old = checked(sources(&direct()));
    let other: Vec<_> = direct()
        .iter()
        .map(|s| s.replace(r#"= "clear""#, r#"= "doubt""#))
        .collect();
    let (risks, _) = compared(&old, &checked(sources(&other)));
    assert_eq!(risks.len(), 1, "{risks:?}");
    assert!(
        risks[0].starts_with("Changed influence of case.assess.advice. ")
            && risks[0].contains("if assess.advice is doubt."),
        "{risks:?}"
    );
}

/// The list can be empty, and then the procedure asks nobody.
#[test]
fn a_question_for_each_row_is_not_always_answered() {
    let version = |rows_only: bool| {
        let input = r#"<flow:input name="ref" from="start.ref"/>"#;
        let mut body = suggestion("each", "stopped");
        body.extend([
            if rows_only {
                for_each_site("visit", input)
            } else {
                call("each", "visit", &[("ref", "start.ref")])
            },
            step("change", "change"),
            end("done"),
            end("stopped"),
            flow("f3", "each", "change"),
            flow("f4", "change", "done"),
        ]);
        let mut files = sources(&body);
        rows(&mut files, "confirmed");
        procedure(
            &mut files,
            "visit",
            json!({"inputs":{"ref":{"type":"string","maximumLength":48,"basis":"confirmed"}},"returns":{"asked":{}}}),
            &[
                step("ask", "ask"),
                end("asked"),
                flow("g1", "begin", "ask"),
                flow("g2", "ask", "asked"),
            ],
        );
        checked(files)
    };
    let (risks, _) = compared(&version(false), &version(true));
    assert_eq!(risks.len(), 1, "{risks:?}");
    assert!(
        risks[0].contains("whether case.change runs.")
            && risks[0].ends_with(" visit.ask is no longer always answered first."),
        "{risks:?}"
    );
}

/// The procedure changes the register in two places, and one loses its office.
#[test]
fn an_office_counts_only_if_every_place_of_the_action_waits_for_it() {
    let reference = json!({"type":"string","maximumLength":48,"basis":"confirmed"});
    let version = |both: bool| {
        let mut body = suggestion("go", "stopped");
        body.extend([
            call(
                "go",
                "middle",
                &[("ref", "start.ref"), ("kind", "start.kind")],
            ),
            end("done"),
            end("stopped"),
            flow("f3", "go", "done"),
        ]);
        let mut files = sources(&body);
        let (first, next, last) = if both {
            ("ask", "sort", "with_office")
        } else {
            ("sort", "with_office", "ask")
        };
        procedure(
            &mut files,
            "middle",
            json!({"inputs":{"ref":reference,
                "kind":{"type":"code","codes":["new","old"],"basis":"confirmed"}},
                "returns":{"one":{},"two":{}}}),
            &[
                step("ask", "ask"),
                split("sort", ""),
                call("plain", "record", &[("ref", "start.ref")]),
                call("with_office", "record", &[("ref", "start.ref")]),
                end("one"),
                end("two"),
                flow("g1", "begin", first),
                flow("g2", "ask", next),
                when("is_old", "sort", "plain", r#"start.kind = "old""#),
                when("is_new", "sort", last, r#"start.kind = "new""#),
                flow("g3", "plain", "one"),
                flow("g4", "with_office", "two"),
            ],
        );
        procedure(
            &mut files,
            "record",
            json!({"inputs":{"ref":reference},"returns":{"saved":{}}}),
            &[
                step("change", "change"),
                end("saved"),
                flow("g1", "begin", "change"),
                flow("g2", "change", "saved"),
            ],
        );
        checked(files)
    };
    let (risks, _) = compared(&version(true), &version(false));
    assert!(
        risks.iter().any(
            |l| l.contains("whether record.change runs, called from go.")
                && l.ends_with(" middle.ask is no longer always answered first.")
        ),
        "{risks:?}"
    );
}

/// A confirmed check stood between the suggestion and the action.
#[test]
fn a_further_condition_that_no_longer_follows_is_a_risk() {
    let version = |checked_too: bool| {
        let (next, other) = if checked_too {
            ("open", "late")
        } else {
            ("change", "stopped")
        };
        let mut body = suggestion(next, other);
        if checked_too {
            body.extend([
                split("open", ""),
                split("late", ""),
                when("is_open", "open", "change", r#"assess.fact = "open""#),
                when("is_closed", "open", "late", r#"assess.fact = "closed""#),
                flow("f4", "late", "stopped"),
            ]);
        }
        body.extend([
            step("change", "change"),
            end("done"),
            end("stopped"),
            flow("f5", "change", "done"),
        ]);
        checked(sources(&body))
    };
    let (risks, _) = compared(&version(true), &version(false));
    assert_eq!(risks.len(), 1, "{risks:?}");
    assert!(
        risks[0].ends_with(" No further condition follows now."),
        "{risks:?}"
    );
    let (risks, _) = compared(&version(false), &version(true));
    assert_eq!(risks, [""; 0]);
}

/// A join waits for the office, so a parallel question counts as well.
#[test]
fn an_office_that_is_asked_in_parallel_still_comes_first() {
    let version = |parallel: bool| {
        let mut body = suggestion(if parallel { "both" } else { "ask" }, "stopped");
        body.extend([
            step("ask", "ask"),
            step("change", "change"),
            end("done"),
            end("stopped"),
            flow("f5", "change", "done"),
        ]);
        if parallel {
            body.extend([
                r#"<parallelGateway id="both"/><parallelGateway id="joined"/>"#.to_owned(),
                step("look", "assess"),
                flow("g1", "both", "ask"),
                flow("g2", "both", "look"),
                flow("g3", "ask", "joined"),
                flow("g4", "look", "joined"),
                flow("g5", "joined", "change"),
            ]);
        } else {
            body.push(flow("f3", "ask", "change"));
        }
        checked(sources(&body))
    };
    let (risks, _) = compared(&version(false), &version(true));
    assert_eq!(risks, [""; 0]);
}

/// The question has one answer and no branch, so only the office is lost. The
/// second way loses the answer, because a later read ends the wait.
#[test]
fn a_question_that_is_skipped_or_left_unanswered_is_a_risk() {
    let version = |asked: bool, leave: bool| {
        let mut body = suggestion(if asked { "ask" } else { "change" }, "stopped");
        let next = if leave { "meet" } else { "change" };
        if asked {
            body.extend([step("ask", "ask"), flow("f3", "ask", next)]);
        }
        if leave {
            body.extend([
                r#"<boundaryEvent id="leave" attachedToRef="ask"><conditionalEventDefinition>
                <condition xsi:type="bpmn:tFormalExpression">assess.fact = "closed"</condition>
                </conditionalEventDefinition></boundaryEvent>"#
                    .to_owned(),
                split("meet", ""),
                flow("f4", "leave", "meet"),
                flow("f6", "meet", "change"),
            ]);
        }
        body.extend([
            step("change", "change"),
            end("done"),
            end("stopped"),
            flow("f5", "change", "done"),
        ]);
        checked(sources(&body))
    };
    let asked = version(true, false);
    for new in [version(false, false), version(true, true)] {
        let (risks, _) = compared(&asked, &new);
        assert_eq!(risks.len(), 1, "{risks:?}");
        assert!(
            risks[0].ends_with(" case.ask is no longer always answered first."),
            "{risks:?}"
        );
    }
}

/// The called procedure asked its office before it changed the register.
#[test]
fn an_office_that_a_called_procedure_no_longer_asks_is_a_risk() {
    let version = |office: bool| {
        let mut body = suggestion("go", "stopped");
        body.extend([
            call("go", "record", &[("ref", "start.ref")]),
            end("done"),
            end("stopped"),
            flow("f3", "go", "done"),
        ]);
        let mut files = sources(&body);
        let mut inner = vec![step("change", "change"), end("saved"), end("left")];
        if office {
            inner.extend(decided(&[], "begin"));
            inner.retain(|s| !s.contains(r#"id="done""#) && !s.contains(r#"id="refused""#));
            inner.remove(0);
            for line in &mut inner {
                *line = line
                    .replace(r#"targetRef="done""#, r#"targetRef="saved""#)
                    .replace(r#"targetRef="refused""#, r#"targetRef="left""#)
                    .replace("desk.change_decided", "desk.change");
            }
        } else {
            inner.retain(|s| !s.contains(r#"id="left""#));
            inner.extend([flow("g1", "begin", "change"), flow("g2", "change", "saved")]);
        }
        let returns = if office {
            json!({"saved":{},"left":{}})
        } else {
            json!({"saved":{}})
        };
        procedure(
            &mut files,
            "record",
            json!({"inputs":{"ref":{"type":"string","maximumLength":48,"basis":"confirmed"}},"returns":returns}),
            &inner,
        );
        checked(files)
    };
    let (risks, _) = compared(&version(true), &version(false));
    assert!(
        risks.iter().any(
            |l| l.contains("whether record.change runs, called from go.")
                && l.ends_with(" record.review is no longer always answered first.")
        ),
        "{risks:?}"
    );
}

#[test]
fn a_question_that_becomes_an_action_is_a_risk() {
    let version = |operation: &str| {
        let mut body = suggestion("act", "stopped");
        body.extend([
            step("act", operation),
            end("done"),
            end("stopped"),
            flow("f3", "act", "done"),
        ]);
        checked(sources(&body))
    };
    let (risks, _) = compared(&version("ask"), &version("change"));
    assert_eq!(risks.len(), 1, "{risks:?}");
    assert!(risks[0].contains("whether case.act runs."), "{risks:?}");
    let (risks, _) = compared(&version("change"), &version("ask"));
    assert_eq!(risks, [""; 0]);
}

/// The contract asks for an answer and forgets to say which one.
#[test]
fn a_required_answer_without_its_code_is_not_called_a_decision_in_favour() {
    let mut body = suggestion("review", "stopped");
    body.extend([
        step("review", "review"),
        split("decision", ""),
        step("change", "change_decided"),
        end("done"),
        end("stopped"),
        end("approved"),
        flow("g1", "review", "decision"),
        when("no", "decision", "change", r#"review.status = "rejected""#),
        when(
            "yes",
            "decision",
            "approved",
            r#"review.status = "approved""#,
        ),
        flow("g2", "change", "done"),
    ]);
    let mut files = sources(&body);
    with_contract(&mut files, |c| {
        c["operations"]["change_decided"][0]["requires"][0]
            .as_object_mut()
            .unwrap()
            .remove("code");
    });
    let lines = found(&checked(files));
    assert!(
        lines.iter().any(|l| l.ends_with("The desk.work contract requires the office decision desk.work.review.status, with any answer, also a refusal.")),
        "{lines:?}"
    );
}

/// Only the confirmed fact leads to the end that the caller asks about.
#[test]
fn a_value_is_not_blamed_for_another_end_of_a_called_procedure() {
    for (code, expected) in [("closed", 0), ("fine", 1)] {
        let mut files = sources(&[
            call("first", "screen", &[("ref", "start.ref")]),
            split("check", "other"),
            step("change", "change"),
            end("done"),
            end("stopped"),
            flow("f1", "start", "first"),
            flow("f2", "first", "check"),
            when(
                "is",
                "check",
                "stopped",
                &format!(r#"first.outcome = "{code}""#),
            ),
            flow("other", "check", "change"),
            flow("f3", "change", "done"),
        ]);
        let body = [
            step("assess", "assess"),
            split("open", "no"),
            split("check", "other"),
            end("closed"),
            end("fine"),
            end("unsure"),
            flow("f1", "begin", "assess"),
            flow("f2", "assess", "open"),
            when("yes", "open", "check", r#"assess.fact = "open""#),
            flow("no", "open", "closed"),
            when("clear", "check", "fine", r#"assess.advice = "clear""#),
            flow("other", "check", "unsure"),
        ];
        procedure(
            &mut files,
            "screen",
            json!({"inputs":{"ref":{"type":"string","maximumLength":48,"basis":"confirmed"}},
                "returns":{"closed":{},"fine":{},"unsure":{}}}),
            &body,
        );
        let lines = found(&checked(files));
        assert_eq!(lines.len(), expected, "{code}: {lines:?}");
    }
}

/// A list with parts. The `mark` has the basis of the list, a `fact` is confirmed.
fn rows(files: &mut Index<Vec<u8>>, basis: &str) {
    with_contract(files, |c| {
        let code = |basis: &str| json!({"type":"code","codes":["yes","no"],"basis":basis});
        c["requests"]["submit"]["fields"]["sites"] = json!({"type":"collection","identity":"site",
        "maximumItems":4,"maximumBytes":4096,"basis":basis,"items":{
            "site":{"type":"reference","basis":"confirmed"},
            "mark":code(basis),"fact":code("confirmed"),
            "parts":{"type":"collection","identity":"part","maximumItems":2,"maximumBytes":512,
                "basis":basis,"items":{"part":{"type":"reference","basis":"confirmed"},
                    "mark":code(basis),"fact":code("confirmed")}}}});
    });
}

fn prepare(id: &str, body: &str) -> String {
    format!(
        r#"<task id="{id}"><extensionElements><flow:prepare>{body}</flow:prepare></extensionElements></task>"#
    )
}

/// Calculate in a row of tasks. The table turns the last number into a route.
fn calculation(tasks: &[(&str, String)], number: &str) -> Vec<String> {
    let mut body = vec![BAND.replace("start.level", number)];
    let mut last = "start";
    for (id, task) in tasks {
        body.push(task.clone());
        body.push(flow(&format!("to_{id}"), last, id));
        last = id;
    }
    body.extend([
        flow("to_rate", last, "rate"),
        split("check", ""),
        step("change", "change"),
        end("done"),
        end("stopped"),
        flow("f2", "rate", "check"),
        when("low", "check", "change", r#"rate.band = "low""#),
        when("high", "check", "stopped", r#"rate.band = "high""#),
        flow("f3", "change", "done"),
    ]);
    body
}

fn calculated(basis: &str, tasks: &[(&str, String)], number: &str) -> Vec<String> {
    let mut files = sources(&calculation(tasks, number));
    rows(&mut files, basis);
    found(&checked(files))
}

fn names_only(lines: &[String], names: &str) {
    assert_eq!(lines.len(), 1, "{lines:?}");
    let verb = if names.contains(',') {
        "decide"
    } else {
        "decides"
    };
    assert!(
        lines[0].contains(&format!(" {names} {verb} at check, if ")),
        "{lines:?}"
    );
}

/// The caller chose the rows, so the list itself always counts. A confirmed
/// member adds nothing, and a proposed one is named too.
const ROWS: &str = "runs. case.start.sites";
const ROWS_AND_MARK: &str = "runs. case.start.sites, case.start.sites.mark";

#[test]
fn a_count_of_rows_follows_the_member_it_tests() {
    let count = |member: &str| {
        let task = prepare(
            "sum",
            &format!(
                r#"<flow:input name="rows" from="start.sites"/>
            <flow:count name="n" items="rows" field="{member}" value="yes"/>"#
            ),
        );
        calculated("proposed", &[("sum", task)], "sum.n")
    };
    names_only(&count("mark"), ROWS_AND_MARK);
    names_only(&count("fact"), ROWS);
}

#[test]
fn a_filtered_list_keeps_the_member_that_selected_its_rows() {
    let filtered = |member: &str| {
        let keep = prepare(
            "keep",
            &format!(
                r#"<flow:input name="rows" from="start.sites"/>
            <flow:filter name="some" items="rows" field="{member}" value="yes">
            <flow:keep name="site"/></flow:filter>"#
            ),
        );
        let sum = prepare(
            "sum",
            r#"<flow:input name="rows" from="keep.some"/><flow:count name="n" items="rows"/>"#,
        );
        calculated("proposed", &[("keep", keep), ("sum", sum)], "sum.n")
    };
    names_only(&filtered("mark"), ROWS_AND_MARK);
    names_only(&filtered("fact"), ROWS);
}

#[test]
fn a_test_for_any_row_follows_the_member_it_tests() {
    for (member, expected) in [("mark", ROWS_AND_MARK), ("fact", ROWS)] {
        let any = prepare(
            "look",
            &format!(
                r#"<flow:input name="rows" from="start.sites"/>
            <flow:any name="some" items="rows" field="{member}" value="yes"/>"#
            ),
        );
        let mut files = sources(&calculation(&[("look", any)], "look.some"));
        rows(&mut files, "proposed");
        let table = TABLE
            .replace(r#"typeRef="number""#, r#"typeRef="boolean""#)
            .replace("&lt;= 7", "true")
            .replace("&gt;= 8", "false");
        files.insert("decisions/band.dmn".into(), table.into_bytes());
        names_only(&found(&checked(files)), expected);
    }
}

#[test]
fn a_flattened_list_keeps_the_members_of_its_parts() {
    let flat = |scope: &str| {
        let flatten = prepare(
            "flat",
            &format!(
                r#"<flow:input name="rows" from="start.sites"/>
            <flow:flatten items="rows" child="parts" output="all" maximumItems="8" maximumBytes="8192">
            <flow:input name="flag" from="{scope}"/></flow:flatten>"#
            ),
        );
        let sum = prepare(
            "sum",
            r#"<flow:input name="rows" from="flat.all"/>
            <flow:count name="n" items="rows" field="flag" value="yes"/>"#,
        );
        calculated("proposed", &[("flat", flatten), ("sum", sum)], "sum.n")
    };
    for scope in ["child.mark", "parent.mark"] {
        let lines = flat(scope);
        assert_eq!(lines.len(), 1, "{scope}: {lines:?}");
    }
}

#[test]
fn a_calculation_for_each_row_keeps_a_value_from_outside_the_list() {
    let each = |from: &str, code: &str| {
        let mark = format!(
            r#"<task id="mark"><extensionElements><flow:each items="start.sites" item="row" output="rows" maxItems="4" maxBytes="4096">
            <flow:input name="flag" from="{from}"/>
            <flow:prepare><flow:input name="flag" from="outer.flag"/><flow:project name="flag" from="flag"/></flow:prepare>
            </flow:each></extensionElements></task>"#
        );
        let sum = prepare(
            "sum",
            &format!(
                r#"<flow:input name="rows" from="mark.rows"/>
            <flow:count name="n" items="rows" field="flag" value="{code}"/>"#
            ),
        );
        calculated(
            "confirmed",
            &[
                ("assess", step("assess", "assess")),
                ("mark", mark),
                ("sum", sum),
            ],
            "sum.n",
        )
    };
    names_only(&each("assess.advice", "clear"), "case.assess.advice");
    assert_eq!(each("assess.fact", "open"), [""; 0]);
}

#[test]
fn a_script_keeps_the_sources_of_its_inputs() {
    let task = r#"<scriptTask id="sum" scriptFormat="rhai"><extensionElements><flow:script ref="same">
        <flow:input name="level" from="start.level"/></flow:script></extensionElements></scriptTask>"#;
    let mut files = sources(&calculation(&[("sum", task.to_owned())], "sum.n"));
    let mut manifest: Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
    let number = json!({"type":"integer","minimum":0,"maximum":9});
    let mut level = number.clone();
    level["basis"] = json!("proposed");
    manifest["scripts"] = json!({"same":{"runtime":"rhai","file":"scripts/same.rhai","inputs":{"level":level},"outputs":{"n":number}}});
    files.insert("flow.yaml".into(), manifest.to_string().into_bytes());
    files.insert(
        "scripts/same.rhai".into(),
        b"fn transform(input) { #{n: input.level} }\n".to_vec(),
    );
    names_only(&found(&checked(files)), "case.start.level");
}

/// The office asks for another visit. Here a proposed value of the register
/// also decides whether that visit takes place.
#[test]
fn a_repeated_question_names_the_value_that_repeats_it() {
    let project = load("../../products/flow/examples/renewal-sites").unwrap();
    assert!(!found(&project).iter().any(|l| l.contains(" again")));
    let mut files = project.sources().clone();
    let mut edit = |file: &str, changes: &[(&str, &str)]| {
        let mut text = String::from_utf8(files[file].clone()).unwrap();
        for (from, to) in changes {
            assert_eq!(text.matches(from).count(), 1, "{file}: {from}");
            text = text.replace(from, to);
        }
        files.insert(file.into(), text.into_bytes());
    };
    let name = r#"<flow:input name="name" from="start.name"/>"#;
    let hint = format!(r#"{name}<flow:input name="hint" from="start.hint"/>"#);
    edit("processes/inspect_site.bpmn", &[(name, &hint)]);
    let site = r#"<flow:input name="name" from="site.name"/>"#;
    let passed = format!(r#"{site}<flow:input name="hint" from="read.hint"/>"#);
    edit("processes/service.bpmn", &[(site, &passed)]);
    edit(
        "processes/visit.bpmn",
        &[(
            r#"<sequenceFlow id="found_revisit" sourceRef="result" targetRef="revisit">"#,
            r#"<exclusiveGateway id="useful" default="useless"/>
            <sequenceFlow id="useless" sourceRef="useful" targetRef="missing"/>
            <sequenceFlow id="visit_again" sourceRef="useful" targetRef="revisit">
              <conditionExpression xsi:type="bpmn:tFormalExpression">start.hint = "again"</conditionExpression>
            </sequenceFlow>
            <sequenceFlow id="found_revisit" sourceRef="result" targetRef="useful">"#,
        )],
    );
    let input = "name: {type: string, maximumLength: 64, basis: confirmed}";
    let manifest = String::from_utf8(files["flow.yaml"].clone()).unwrap();
    assert_eq!(manifest.matches(input).count(), 2);
    let more =
        format!("{input}\n        hint: {{type: code, codes: [again, enough], basis: proposed}}");
    files.insert(
        "flow.yaml".into(),
        manifest.replace(input, &more).into_bytes(),
    );
    let file = "contracts/providers/breg.licensing.json";
    let mut contract: Value = serde_json::from_slice(&files[file]).unwrap();
    for variant in contract["operations"]["read"].as_array_mut().unwrap() {
        if variant["settings"]["projection"] == "renewal" {
            variant["outputs"]["hint"] =
                json!({"type":"code","codes":["again","enough"],"basis":"proposed"});
        }
    }
    files.insert(file.into(), contract.to_string().into_bytes());
    let lines = found(&checked(files));
    assert!(
        lines.iter().any(|l| l.contains("whether visit.ask asks staff at licensing again, called from survey. renewal.read.hint decides at inspect_site.reassess, while the outcome is revisit.")),
        "{lines:?}"
    );
}

fn for_each_site(target: &str, inputs: &str) -> String {
    format!(
        r#"<callActivity id="each" calledElement="{target}"><extensionElements>
        <flow:items from="start.sites" item="row" output="answers" concurrency="2"/>{inputs}</extensionElements>
        <multiInstanceLoopCharacteristics isSequential="false"/></callActivity>"#
    )
}

#[test]
fn the_results_of_a_call_for_each_row_keep_their_source() {
    let sum = prepare(
        "sum",
        r#"<flow:input name="rows" from="each.answers"/>
        <flow:count name="n" items="rows" field="outcome" value="fine"/>"#,
    );
    let each = for_each_site("screen", r#"<flow:input name="ref" from="start.ref"/>"#);
    let mut files = sources(&calculation(&[("each", each), ("sum", sum)], "sum.n"));
    rows(&mut files, "confirmed");
    screen(&mut files);
    names_only(&found(&checked(files)), "screen.assess.advice");
}

#[test]
fn a_member_of_a_row_is_followed_into_the_called_procedure() {
    let lines = |member: &str| {
        let inputs = format!(
            r#"<flow:input name="ref" from="start.ref"/><flow:input name="mark" from="row.{member}"/>"#
        );
        let mut files = sources(&[
            for_each_site("visit", &inputs),
            end("done"),
            flow("f1", "start", "each"),
            flow("f2", "each", "done"),
        ]);
        rows(&mut files, "proposed");
        procedure(
            &mut files,
            "visit",
            json!({"inputs":{"ref":{"type":"string","maximumLength":48,"basis":"confirmed"},
                "mark":{"type":"code","codes":["yes","no"],"basis":"proposed"}},
                "returns":{"asked":{},"left":{}}}),
            &[
                split("gate", "other"),
                step("ask", "ask"),
                end("asked"),
                end("left"),
                flow("g1", "begin", "gate"),
                when("yes", "gate", "ask", r#"start.mark = "yes""#),
                flow("other", "gate", "left"),
                flow("g2", "ask", "asked"),
            ],
        );
        let mut lines = found(&checked(files));
        lines.retain(|l| l.contains(", called from each."));
        lines
    };
    let decides = "decide at visit.gate, if start.mark is yes.";
    assert!(
        lines("mark")[0].contains(&format!(
            "case.start.sites, case.start.sites.mark {decides}"
        )),
        "{:?}",
        lines("mark")
    );
    assert!(
        !lines("fact")[0].contains("case.start.sites.fact")
            && !lines("fact")[0].contains("case.start.sites.mark"),
        "{:?}",
        lines("fact")
    );
}

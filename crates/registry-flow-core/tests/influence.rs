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

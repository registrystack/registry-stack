// SPDX-License-Identifier: Apache-2.0
//! Native projects exercise proofs, mappings and execution together. The
//! expected projections and identifiers below are independent of the DMN reader.
use registry_flow_core::{load, load_sources, verify, Execution, Index, Project, Stimulus};
use serde_json::{json, Value};

const LEVELS: &str = include_str!("fixtures/rules/levels.dmn");
const TABLE: &str = "decisions/levels.dmn";
const PROVIDER: &str = "contracts/providers/desk.incoming.json";
const ROOT: &str = "processes/quote.bpmn";
const SAMPLE: &str = "examples/fees.json";

fn fixture() -> Index<Vec<u8>> {
    // Share the original table with the parser's unit tests.
    let mut files = Index::from([(TABLE.into(), LEVELS.as_bytes().to_vec())]);
    for file in ["flow.yaml", ROOT, "processes/assess.bpmn", PROVIDER, SAMPLE] {
        files.insert(
            file.into(),
            std::fs::read(format!("tests/fixtures/rules/calls/{file}")).unwrap(),
        );
    }
    files
}

fn change(files: &mut Index<Vec<u8>>, file: &str, old: &str, new: &str) {
    let source = std::str::from_utf8(&files[file]).unwrap();
    assert!(source.contains(old));
    files.insert(file.to_owned(), source.replace(old, new).into_bytes());
}

#[test]
fn three_call_sites_keep_ordered_ids_separate_from_five_fee_results() {
    let p = load_sources(fixture()).unwrap();
    let report = p.test();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    let result = &report.examples[SAMPLE];
    assert_eq!(
        json!(result)["matchedRules"],
        json!({
            "fee":["ordinary"],"second/fee":["ordinary"],
            "others[0]":["ask"],"others[1]":["before"],"others[2]":["discount"],
            "others[3]":["ordinary"],"others[4]":["after"]
        })
    );
    assert!(result.rule.is_empty());
    let explanation = report.trace[SAMPLE].join(" ");
    assert!(explanation.contains("second/fee matched rule ordinary"));
    assert!(explanation.contains("others[2] matched rule discount"));
    assert!(!explanation.contains("standard_rate"));
    assert_eq!(result.values["second/fee.reason"], "standard_rate");
    assert_eq!(
        result.values["others.fees"],
        p.examples[SAMPLE].expect.values["others.fees"]
    );
    assert_eq!(result.output, json!({}));
    let objects = p.objects();
    assert_eq!(
        objects["decision/classify"]["usedBy"],
        json!(["assess.fee", "quote.fee", "quote.others"])
    );
    for name in ["assess.fee", "quote.fee", "quote.others"] {
        let detail = &objects[name]["decisionReview"];
        assert_eq!(detail["table"]["policy"], "unique");
        assert_eq!(detail["table"]["outputs"][1]["label"], "Explanation");
        assert_eq!(detail["rules"][0]["label"], "Ask for a level");
        assert_eq!(detail["outputs"]["reason"]["basis"], "derived");
        assert_eq!(detail["witnesses"].as_array().unwrap().len(), 5);
    }
    let summary = p.plan.owner_summary(None);
    let text = summary.services["quote"].statements.join(" ");
    assert!(text.contains("UNIQUE") && text.contains("reason"));
    let owner = registry_flow_core::owner_review::proposal(&p, None)
        .unwrap()
        .text();
    assert!(owner.contains("UNIQUE") && owner.contains("reason = \"standard_rate\""));
    assert!(!owner.contains("sets  to "));
}

#[test]
fn edited_live_table_during_a_wait_cannot_change_pinned_explanations() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("live");
    let package = dir.path().join("reviewed");
    let p = load_sources(fixture()).unwrap();
    p.save_sources(&live).unwrap();
    let digest = p.build(&package).unwrap();
    let begin = p
        .plan
        .begin("one", "quote", &p.examples[SAMPLE].input, 0)
        .unwrap();
    let first = p.plan.decide(&begin, 0, Stimulus::Wake).unwrap();
    assert_eq!(first.due, Some(2000));
    let returned = first
        .state
        .completed
        .values()
        .find(|c| c.occurrence.step == "second")
        .unwrap();
    assert_eq!(
        returned.output,
        json!({"outcome":"classified", "reason":"standard_rate"})
    );
    let bytes = serde_json::to_vec(&first.state).unwrap();
    let expected = p.plan.decide(&first.state, 2000, Stimulus::Wake).unwrap();
    std::fs::write(live.join(TABLE), LEVELS.replace("ordinary", "standard_row")).unwrap();
    let edited = load(&live).unwrap();
    assert_ne!(edited.digest().unwrap(), digest);
    assert_eq!(
        json!(edited.test().examples[SAMPLE])["matchedRules"]["others[3]"],
        json!(["standard_row"])
    );
    let pinned = verify(&package, &digest).unwrap();
    let restored: Execution = serde_json::from_slice(&bytes).unwrap();
    let replay = pinned.plan.decide(&restored, 2000, Stimulus::Wake).unwrap();
    assert_eq!(json!(expected.state), json!(replay.state));
    assert_eq!(expected.trace, replay.trace);
    assert_eq!(
        json!(replay.state.progress)["matchedRules"]["others[3]"],
        json!(["ordinary"])
    );
    assert_eq!(
        p.objects()["quote.others"],
        pinned.objects()["quote.others"]
    );
}

fn single(table: &str, field: Value) -> Index<Vec<u8>> {
    let manifest = json!({
        "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2","kind":"FlowProject",
        "project":{"id":"tariffs","version":"1"},"connections":{"office":"desk.incoming"},
        "decisions":[TABLE],"processes":{"quote":{"file":ROOT,"callers":{"machine":{"roles":["intake"]}}}}
    });
    let provider = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"desk.incoming","version":"1","requests":{"submit":{"version":"1","fields":{"level":field}}}
    });
    let root = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:schedule">
    <process id="quote" isExecutable="true">
     <startEvent id="start"><extensionElements><flow:request ref="office.submit"/></extensionElements></startEvent>
     <businessRuleTask id="fee"><extensionElements><flow:decision ref="classify">
        <flow:input name="level" from="start.level"/>
     </flow:decision></extensionElements></businessRuleTask>
     <endEvent id="done"/>
     <sequenceFlow id="s0" sourceRef="start" targetRef="fee"/>
     <sequenceFlow id="s1" sourceRef="fee" targetRef="done"/>
    </process></definitions>"#;
    Index::from([
        ("flow.yaml".into(), serde_json::to_vec(&manifest).unwrap()),
        (PROVIDER.into(), serde_json::to_vec(&provider).unwrap()),
        (ROOT.into(), root.as_bytes().to_vec()),
        (TABLE.into(), table.as_bytes().to_vec()),
    ])
}

fn table(policy: &str, rows: &[(&str, &str, &str)]) -> String {
    let extra = if policy.starts_with("COLLECT") {
        ""
    } else {
        r#"<output id="flag" name="flag" typeRef="boolean"/>"#
    };
    let mut text = format!(
        r#"<definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/" namespace="urn:example:fees">
    <decision id="classify"><decisionTable id="fees" hitPolicy="{policy}">
      <input id="in_level"><inputExpression typeRef="boolean"><text>level</text></inputExpression></input>
      <output id="out_points" name="points" typeRef="integer"/>{extra}"#
    );
    for &(id, test, literal) in rows {
        text.push_str(&format!(
            r#"<rule id="{id}"><inputEntry><text>{test}</text></inputEntry>
        <outputEntry><text>{literal}</text></outputEntry>"#
        ));
        if !extra.is_empty() {
            text.push_str("<outputEntry><text>false</text></outputEntry>");
        }
        text.push_str("</rule>");
    }
    text + "</decisionTable></decision></definitions>"
}

fn run(project: &Project, input: Value, output: Value, hits: &[&str]) {
    let state = project.plan.begin("test", "quote", &input, 0).unwrap();
    let change = project.plan.decide(&state, 0, Stimulus::Wake).unwrap();
    let completed = change
        .state
        .completed
        .values()
        .find(|c| c.occurrence.step == "fee")
        .unwrap();
    assert_eq!(completed.output, output);
    assert_eq!(
        json!(change.state.progress)["matchedRules"]["fee"],
        json!(hits)
    );
    assert_eq!(change.state.progress.output, json!({}));
    let explanation = change.trace.join(" ");
    assert!(explanation.contains(&match hits {
        [] => "fee matched no rules".to_owned(),
        [id] => format!("fee matched rule {id}"),
        _ => format!("fee matched rules {}", hits.join(", ")),
    }));
    assert!(change.state.progress.rule.is_empty());
    assert!(change.intents.is_empty());
}

fn flag() -> Value {
    json!({"type":"boolean","basis":"confirmed","optional":true})
}

#[test]
fn first_any_and_rule_order_keep_winners_tuples_and_duplicates() {
    let rows = [
        ("absent", "null", "1"),
        ("negative", "false", "0"),
        ("rest", "-", "2"),
    ];
    let first = load_sources(single(&table("FIRST", &rows), flag())).unwrap();
    run(
        &first,
        json!({}),
        json!({"points":1,"flag":false}),
        &["absent"],
    );
    run(
        &first,
        json!({"level":false}),
        json!({"points":0,"flag":false}),
        &["negative"],
    );
    run(
        &first,
        json!({"level":true}),
        json!({"points":2,"flag":false}),
        &["rest"],
    );
    for bad in [json!(null), json!(0), json!("false")] {
        assert!(first
            .plan
            .begin("test", "quote", &json!({"level":bad}), 0)
            .is_err());
    }
    let view = first.objects();
    let witnesses = view["quote.fee"]["decisionReview"]["witnesses"]
        .as_array()
        .unwrap();
    assert!(witnesses
        .iter()
        .any(|w| w["winner"] == "negative" && w["rules"] == json!(["negative", "rest"])));
    let err = load_sources(single(&table("FIRST", &[rows[2], rows[0]]), flag())).unwrap_err();
    assert_eq!(err[0].code, "flow.decision.hidden");
    let same = [("second", "false", "0"), ("first", "-", "0")];
    let any = load_sources(single(&table("ANY", &same), flag())).unwrap();
    run(
        &any,
        json!({"level":false}),
        json!({"points":0,"flag":false}),
        &["second", "first"],
    );
    let mut bad = single(&table("ANY", &same), flag());
    let xml = std::str::from_utf8(&bad[TABLE]).unwrap().replacen(
        "<text>false</text></outputEntry>",
        "<text>true</text></outputEntry>",
        1,
    );
    bad.insert(TABLE.into(), xml.into_bytes());
    assert_eq!(
        load_sources(bad).unwrap_err()[0].code,
        "flow.decision.overlap"
    );
    let ordered = load_sources(single(&table("RULE ORDER", &same), flag())).unwrap();
    run(
        &ordered,
        json!({"level":false}),
        json!({"count":2,"items":[{"points":0,"flag":false},{"points":0,"flag":false}]}),
        &["second", "first"],
    );
}

#[test]
fn collect_is_checked_and_preserves_wide_integer_encoding_for_empty_results() {
    let terms = [
        ("large", "true", "9007199254740991"),
        ("small", "true", "2"),
    ];
    for (aggregate, hit, miss) in [
        ("SUM", json!("9007199254740993"), json!("0")),
        ("COUNT", json!(2), json!(0)),
    ] {
        let policy = format!(r#"COLLECT" aggregation="{aggregate}"#);
        let p = load_sources(single(&table(&policy, &terms), flag())).unwrap();
        run(
            &p,
            json!({"level":true}),
            json!({"points":hit}),
            &["large", "small"],
        );
        run(&p, json!({}), json!({"points":miss}), &[]);
    }
    let overflow = table(
        r#"COLLECT" aggregation="SUM"#,
        &[("max", "true", "9223372036854775807"), terms[1]],
    );
    assert_eq!(
        load_sources(single(&overflow, flag())).unwrap_err()[0].code,
        "flow.decision.overflow"
    );
}

#[test]
fn proposed_absence_and_proposed_collection_members_never_gain_authority() {
    let mut field = flag();
    field["basis"] = json!("proposed");
    let rows = [("missing", "null", "0"), ("present", "-", "1")];
    let p = load_sources(single(&table("FIRST", &rows), field)).unwrap();
    run(
        &p,
        json!({}),
        json!({"points":0,"flag":false}),
        &["missing"],
    );
    let objects = p.objects();
    for column in ["points", "flag"] {
        assert_eq!(objects["quote.fee"]["outputs"][column]["basis"], "proposed");
        assert_eq!(objects["quote.fee"]["outputs"][column]["publish"], false);
    }
    let mut files = fixture();
    let mut provider: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    provider["requests"]["submit"]["fields"]["entries"]["items"]["level"]["basis"] =
        json!("proposed");
    files.insert(PROVIDER.into(), serde_json::to_vec(&provider).unwrap());
    assert!(
        load_sources(files.clone()).is_err(),
        "a proposed member cannot sit in a confirmed collection"
    );
    provider["requests"]["submit"]["fields"]["entries"]["basis"] = json!("proposed");
    files.insert(PROVIDER.into(), serde_json::to_vec(&provider).unwrap());
    let p = load_sources(files).unwrap();
    let objects = p.objects();
    let fees = &objects["quote.others"]["outputs"]["fees"];
    assert_eq!(fees["basis"], "proposed");
    assert_eq!(fees["items"]["band"]["basis"], "proposed");
    assert!(p.test().diagnostics.is_empty());
}

#[test]
fn each_proves_its_own_input_domain_even_if_the_parent_and_child_pass() {
    let mut files = fixture();
    change(
        &mut files,
        TABLE,
        r#"id="levels""#,
        r#"id="levels" hitPolicy="FIRST""#,
    );
    let mut provider: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    // Only the item domain excludes the previously reachable 'after' rule.
    provider["requests"]["submit"]["fields"]["entries"]["items"]["level"]["maximum"] = json!(5);
    files.insert(PROVIDER.into(), serde_json::to_vec(&provider).unwrap());
    let errors = load_sources(files).unwrap_err();
    assert_eq!(errors[0].code, "flow.decision.hidden");
    assert_eq!(errors[0].object_id, "after");
}

#[test]
fn proposed_inputs_disable_publication_even_for_a_one_code_table() {
    let table = include_str!("../../../products/flow/examples/quote/decisions/fee_band.dmn")
        .replace("fee_band", "classify");
    let field =
        json!({"type":"integer","minimum":0,"maximum":99,"basis":"proposed","optional":true});
    let mut files = single(&table, field);
    let p = load_sources(files.clone()).unwrap();
    let review = p.objects();
    let band = &review["quote.fee"]["decisionReview"]["outputs"]["band"];
    assert_eq!(band["basis"], "proposed");
    assert_eq!(band["publish"], false);
    change(
        &mut files,
        ROOT,
        r#"<endEvent id="done"/>"#,
        r#"<endEvent id="done"><extensionElements><flow:output name="band" from="fee.band"/></extensionElements></endEvent>"#,
    );
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.mapping.invalid"
    );
}

#[test]
fn absence_keeps_private_dependency_without_inventing_an_owner_value() {
    let level =
        json!({"type":"integer","minimum":0,"maximum":99,"basis":"confirmed","optional":true});
    let mut files = single(LEVELS, level.clone());
    let mut doc: Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
    doc["processes"]["quote"]["asService"] = json!({"role":"reader","products":["office"]});
    files.insert("flow.yaml".into(), serde_json::to_vec(&doc).unwrap());
    let mut provider: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    provider["operations"] = json!({"read":[{
        "activity":"read-record","recipient":"office","purpose":"fee","inputs":{},"origins":{},
        "outputs":{"status":{"type":"code","codes":["current"],"basis":"confirmed"},"level":level},
        "recovery":{"method":"read","protection":"none","maximumAttempts":1,"retryDelaySeconds":1,"windowSeconds":5,"evidenceSeconds":10}
    }]});
    files.insert(PROVIDER.into(), serde_json::to_vec(&provider).unwrap());
    change(&mut files, ROOT, "start.level", "read.level");
    change(
        &mut files,
        ROOT,
        r#"<endEvent id="done"/>"#,
        r#"<serviceTask id="read"><extensionElements><flow:call ref="office.read"/></extensionElements></serviceTask>
    <intermediateCatchEvent id="pause"><timerEventDefinition><timeDuration>PT2S</timeDuration></timerEventDefinition></intermediateCatchEvent>
    <endEvent id="done"/>"#,
    );
    change(
        &mut files,
        ROOT,
        r#"sourceRef="start" targetRef="fee"/>"#,
        r#"sourceRef="start" targetRef="read"/><sequenceFlow id="reply" sourceRef="read" targetRef="fee"/>"#,
    );
    change(
        &mut files,
        ROOT,
        r#"sourceRef="fee" targetRef="done"/>"#,
        r#"sourceRef="fee" targetRef="pause"/><sequenceFlow id="paused" sourceRef="pause" targetRef="done"/>"#,
    );
    let p = load_sources(files).unwrap();
    let state = p.plan.begin("a", "quote", &json!({}), 0).unwrap();
    let state = p.plan.decide(&state, 0, Stimulus::Wake).unwrap().state;
    let key = state.pending.keys().next().unwrap().clone();
    let parked = p
        .plan
        .decide(
            &state,
            1,
            Stimulus::Verified {
                key: key.clone(),
                output: json!({"status":"current"}),
                receipt: "private".into(),
            },
        )
        .unwrap();
    let saved = json!(parked.state);
    let scope = &saved["scopes"][0];
    assert_eq!(scope["origins"]["fee.reason"], json!([key]));
    assert!(scope["values"].get("read.level").is_none());
    assert_eq!(scope["values"]["fee.reason"], "information_required");
    assert!(!parked.trace.join(" ").contains("private"));
}

#[test]
fn original_scalar_unique_keeps_single_rule_and_public_output() {
    let v1 = load("../../products/flow/examples/quote").unwrap();
    let mut files = v1.sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    change(&mut files, "flow.yaml", "v1alpha1", "v1alpha2");
    let v2 = load_sources(files).unwrap();
    for n in [None, Some(0), Some(2), Some(5), Some(6)] {
        let input = n.map_or(json!({}), |v| json!({"level":v}));
        let prior = v1.plan.advance("quote", &input, &Index::new()).unwrap();
        let state = v2.plan.begin("test", "quote", &input, 0).unwrap();
        let after = v2
            .plan
            .decide(&state, 0, Stimulus::Wake)
            .unwrap()
            .state
            .progress;
        assert_eq!(prior.output, after.output);
        assert_eq!(prior.rule, after.rule);
        assert!(json!(after).get("matchedRules").is_none());
    }
}

/// One decision over a form answer and, on request, a register value.
fn answered(mark: &str, unmarked: bool) -> Index<Vec<u8>> {
    let table = include_str!("../../../products/flow/examples/quote/decisions/fee_band.dmn")
        .replace("fee_band", "classify")
        .replace(
            r#"namespace="urn:example:fees""#,
            r#"namespace="urn:example:fees" xmlns:flow="urn:registry:flow:1""#,
        )
        .replace(r#"name="band""#, &format!(r#"name="band"{mark}"#));
    let basis = if unmarked { "confirmed" } else { "proposed" };
    let field = json!({"type":"integer","minimum":0,"maximum":99,"basis":basis,"optional":true});
    let mut files = single(&table, field);
    change(
        &mut files,
        ROOT,
        r#"<endEvent id="done"/>"#,
        r#"<endEvent id="done"><extensionElements><flow:output name="fee" from="fee.band"/></extensionElements></endEvent>"#,
    );
    files
}

#[test]
fn a_marked_decision_over_a_form_answer_is_returned_as_proposed() {
    const MARK: &str = r#" flow:publish="true""#;
    let project = load_sources(answered(MARK, false)).unwrap();
    assert_eq!(
        project.plan.processes["quote"].steps["done"].proposed,
        ["fee"]
    );
    let band = &project.objects()["quote.fee"]["decisionReview"]["outputs"]["band"];
    assert_eq!(band["basis"], "proposed");
    assert_eq!(band["publish"], true);
    let review = registry_flow_core::owner_review::proposal(&project, None)
        .unwrap()
        .text();
    assert!(review.contains("fee rests on start.level."), "{review}");
    assert!(
        review.contains("The result says that fee is proposed, not confirmed."),
        "{review}"
    );

    // The author did not mark this one.
    let found = load_sources(answered("", false)).unwrap_err();
    assert_eq!(found[0].code, "flow.mapping.invalid");
    // A one-code table over confirmed values needs no mark.
    let project = load_sources(answered("", true)).unwrap();
    assert!(project.plan.processes["quote"].steps["done"]
        .proposed
        .is_empty());
    for wrong in [r#" flow:publish="false""#, r#" flow:publish="yes""#] {
        let found = load_sources(answered(wrong, false)).unwrap_err();
        assert_eq!(found[0].code, "flow.decision.publish");
    }
    assert!(load_sources(answered(r#" publish="true""#, false)).is_err());
}

/// One code for each value of the income. The code gives the income away.
const MIXED: &str = r#"<definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/"
    xmlns:flow="urn:registry:flow:1" namespace="urn:example:fees">
  <decision id="classify"><decisionTable id="fees" hitPolicy="UNIQUE">
    <input id="in_level"><inputExpression typeRef="boolean"><text>level</text></inputExpression></input>
    <input id="in_income"><inputExpression typeRef="boolean"><text>income</text></inputExpression></input>
    <output id="out_points" name="points" typeRef="string"><outputValues><text>"a","b"</text></outputValues></output>
    <rule id="low"><inputEntry><text>-</text></inputEntry><inputEntry><text>true</text></inputEntry>
      <outputEntry><text>"a"</text></outputEntry></rule>
    <rule id="high"><inputEntry><text>-</text></inputEntry><inputEntry><text>false</text></inputEntry>
      <outputEntry><text>"b"</text></outputEntry></rule>
  </decisionTable></decision></definitions>"#;

#[test]
fn a_register_value_beside_a_form_answer_does_not_go_out_without_a_mark() {
    let files = |table: &str| {
        let mut files = single(table, json!({"type":"boolean","basis":"proposed"}));
        let mut provider: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
        provider["requests"]["submit"]["fields"]["income"] =
            json!({"type":"boolean","basis":"confirmed"});
        files.insert(PROVIDER.into(), serde_json::to_vec(&provider).unwrap());
        change(
            &mut files,
            ROOT,
            r#"<flow:input name="level" from="start.level"/>"#,
            r#"<flow:input name="level" from="start.level"/><flow:input name="income" from="start.income"/>"#,
        );
        change(
            &mut files,
            ROOT,
            r#"<endEvent id="done"/>"#,
            r#"<endEvent id="done"><extensionElements><flow:output name="points" from="fee.points"/></extensionElements></endEvent>"#,
        );
        files
    };
    let found = load_sources(files(MIXED)).unwrap_err();
    assert_eq!(found[0].code, "flow.mapping.invalid", "{found:?}");
    let marked = MIXED.replace(r#"name="points""#, r#"name="points" flow:publish="true""#);
    let project = load_sources(files(&marked)).unwrap();
    let review = registry_flow_core::owner_review::proposal(&project, None)
        .unwrap()
        .text();
    assert!(
        review.contains("points rests on start.income, start.level."),
        "{review}"
    );
}

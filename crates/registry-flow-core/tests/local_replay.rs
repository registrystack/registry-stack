// SPDX-License-Identifier: Apache-2.0
//! Parse, check and execute exactly the UTF-8 bytes that would be packaged.
use registry_flow_core::{load, load_sources, Basis, Index};
use serde_json::{json, Value};
use std::path::Path;

const PROVIDER: &str = "contracts/providers/breg.inventory.json";
const PROCESS: &str = "processes/service.bpmn";
const TABLE: &str = "decisions/inspection_class.dmn";
fn fixture() -> Index<Vec<u8>> {
    load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/examples/classify"))
        .unwrap()
        .sources()
        .clone()
}
fn update(files: &mut Index<Vec<u8>>, path: &str, old: &str, new: &str) {
    let before = String::from_utf8(files[path].clone()).unwrap();
    assert!(before.contains(old), "{old}");
    files.insert(path.into(), before.replace(old, new).into_bytes());
}
fn fields(files: &mut Index<Vec<u8>>, change: impl FnOnce(&mut Value)) {
    let mut definition: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    change(&mut definition["events"]["list_ready"]["fields"]);
    files.insert(PROVIDER.into(), serde_json::to_vec(&definition).unwrap());
}

#[test]
fn unique_coverage_and_replay_include_absent_items() {
    let mut files = fixture();
    fields(&mut files, |f| {
        f["visits"]["items"]["decisionInput"] = json!({
            "type":"code","basis":"confirmed","codes":["clear","blocked"],"optional":true
        })
    });
    update(&mut files, PROCESS, "visit.finding", "visit.decisionInput");
    assert!(
        load_sources(files.clone()).is_err(),
        "no rule covers absence"
    );
    update(
        &mut files,
        TABLE,
        "</decisionTable>",
        r#"<rule id="missing"><inputEntry><text>null</text></inputEntry>
    <outputEntry><text>"hold"</text></outputEntry></rule></decisionTable>"#,
    );
    let project = load_sources(files.clone()).unwrap();
    let input = json!({"visits":[
        {"id":"a","finding":"clear"},
        {"id":"b","finding":"blocked","decisionInput":"clear"},
        {"id":"c","finding":"blocked","decisionInput":"blocked"}
    ]});
    for len in [0, 1, 3] {
        let v = json!({"visits":&input["visits"].as_array().unwrap()[..len]});
        let run = || project.plan.advance("classify", &v, &Index::new()).unwrap();
        let first = run();
        assert_eq!(first.route, ["start", "summary", "classes", "done"]);
        assert!(first.calls.is_empty() && first.next.is_none());
        assert_eq!(first.rule.len(), len);
        for (i, key) in ["missing", "rule_0", "rule_1"].iter().take(len).enumerate() {
            assert_eq!(first.rule[&format!("classes[{i}]")], *key);
        }
        assert_eq!(json!(first), json!(run()));
    }
    let mut invalid = input;
    invalid["visits"][1]["decisionInput"] = Value::Null;
    assert!(project
        .plan
        .advance("classify", &invalid, &Index::new())
        .is_err());
    update(&mut files, TABLE, ">null<", ">-<");
    assert!(
        load_sources(files).is_err(),
        "overlap with every present value"
    );
}
fn counted() -> Index<Vec<u8>> {
    let mut files = fixture();
    update(
        &mut files,
        PROCESS,
        "<task id=\"classes\">",
        r#"<businessRuleTask id="classes">"#,
    );
    let xml = String::from_utf8(files[PROCESS].clone()).unwrap();
    let old = &xml[xml.find("<flow:each ").unwrap()..xml.find("<endEvent ").unwrap()];
    update(
        &mut files,
        PROCESS,
        old,
        r#"<flow:decision ref="inspection_class">
      <flow:input name="finding" from="summary.blockedCount"/>
      </flow:decision></extensionElements></businessRuleTask>"#,
    );
    update(
        &mut files,
        TABLE,
        "typeRef=\"string\"><text>finding",
        "typeRef=\"integer\"><text>finding",
    );
    update(&mut files, TABLE, "\"clear\"", "0");
    update(&mut files, TABLE, "\"blocked\"", "&gt; 0");
    files
}

#[test]
fn zero_and_false_are_values_and_proposed_counts_cannot_drive_a_rule() {
    let mut files = counted();
    let p = load_sources(files.clone()).unwrap();
    for n in [0, 1, 100] {
        let rows = (0..n)
            .map(|id| json!({"id":format!("n{id}"),"finding":"blocked"}))
            .collect::<Vec<_>>();
        let result = p
            .plan
            .advance("classify", &json!({"visits":rows}), &Index::new())
            .unwrap();
        assert_eq!(result.values["summary.blockedCount"], n);
        assert_eq!(result.values["summary.anyBlocked"], n > 0);
        assert_eq!(
            result.rule["classes"],
            if n == 0 { "rule_0" } else { "rule_1" }
        );
        assert_eq!(
            result.values["summary.problems"].as_array().unwrap().len(),
            n
        );
    }
    for bad in [json!({}), json!({"visits":false}), json!({"visits":null})] {
        assert!(p.plan.advance("classify", &bad, &Index::new()).is_err());
    }
    fields(&mut files, |f| {
        f["visits"]["items"]["finding"]["basis"] = json!("proposed")
    });
    assert!(
        load_sources(files.clone()).is_err(),
        "a proposed fact counted into a decision"
    );
    update(
        &mut files,
        PROCESS,
        "summary.blockedCount",
        "summary.anyBlocked",
    );
    update(
        &mut files,
        TABLE,
        "typeRef=\"integer\"",
        "typeRef=\"boolean\"",
    );
    update(&mut files, TABLE, ">0<", ">false<");
    update(&mut files, TABLE, ">&gt; 0<", ">true<");
    assert!(load_sources(files.clone()).is_err(), "a proposed boolean");
    fields(&mut files, |f| {
        f["visits"]["items"]["finding"]["basis"] = json!("confirmed")
    });
    let p = load_sources(files).unwrap();
    let r = p
        .plan
        .advance("classify", &json!({"visits":[]}), &Index::new())
        .unwrap();
    assert_eq!(r.rule["classes"], "rule_0");
    assert_eq!(
        p.plan.processes["classify"].steps["summary"].local_outputs["problems"].basis,
        Basis::Derived
    );
}

#[test]
fn enforce_both_declared_and_observed_list_limits() {
    let files = fixture();
    let plan = load_sources(files.clone()).unwrap().plan;
    for n in [100, 101] {
        let rows = (0..n)
            .map(|id| json!({"id":format!("n{id}"),"finding":"clear"}))
            .collect::<Vec<_>>();
        assert_eq!(
            plan.advance("classify", &json!({"visits":rows}), &Index::new())
                .is_ok(),
            n == 100
        );
    }
    let mut too_many = files.clone();
    fields(&mut too_many, |f| f["visits"]["maximumItems"] = json!(200));
    assert!(load_sources(too_many).is_err());
    let mut nested = files;
    fields(&mut nested, |f| {
        f["visits"]["items"]["nested"] = f["visits"].clone()
    });
    assert!(load_sources(nested).is_err());
}

#[test]
fn inspection_connects_a_local_iteration_to_its_table() {
    let project = load_sources(fixture()).unwrap();
    let objects = project.objects();
    let table = "decision/inspection_class";
    assert!(objects["classify.classes"]["dependencies"]
        .as_array()
        .unwrap()
        .contains(&json!(table)));
    assert_eq!(objects[table]["usedBy"], json!(["classify.classes"]));
    assert_eq!(
        objects["classify.classes"]["outputs"]["items"]["type"],
        "collection"
    );
    assert_eq!(
        objects["classify.summary"]["outputs"]["blockedCount"]["type"],
        "integer"
    );
}

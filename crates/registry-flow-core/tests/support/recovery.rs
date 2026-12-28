// SPDX-License-Identifier: Apache-2.0
//! The same checked read or task is used by local and PostgreSQL examples.
use registry_flow_core::{load, Index};
use serde_json::{json, Value};

const ROOT: &str = "../../products/flow/examples/waiting-room";
pub const PROVIDER: &str = "contracts/providers/desk.incoming.json";

pub fn project(human: bool) -> Index<Vec<u8>> {
    let mut files = load(ROOT).unwrap().sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let replace = |files: &mut Index<Vec<u8>>, name: &str, a: &str, b: &str| {
        let text = String::from_utf8(files.remove(name).unwrap()).unwrap();
        assert!(text.contains(a));
        files.insert(name.into(), text.replace(a, b).into_bytes());
    };
    replace(
        &mut files,
        "flow.yaml",
        "    callers:",
        "    asService: {role: worker, products: [office]}\n    callers:",
    );
    let decl = "processes/accept.bpmn";
    let tag = if human { "userTask" } else { "serviceTask" };
    replace(
        &mut files,
        decl,
        r#"<sequenceFlow id="entered" sourceRef="start" targetRef="assess"/>"#,
        &format!(
            r#"
        <{tag} id="question"><extensionElements><flow:call ref="office.check">
            <flow:input name="finding" from="start.finding"/>
        </flow:call></extensionElements></{tag}>
        <sequenceFlow id="entered" sourceRef="start" targetRef="question"/>
        <sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#
        ),
    );
    let mut contract: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    let mut op = json!({
        "activity":if human{"request-decision"}else{"read-record"},"recipient":"desk","purpose":"check",
        "inputs":contract["requests"]["submit"]["fields"],"origins":{"finding":{"start":true,"group":"filing","field":"finding"}},
        "outputs":{"status":{"type":"code","codes":["known"],"basis":"confirmed"}},
        "recovery":{"method":if human{"lookup"}else{"read"},"protection":if human{"business-key"}else{"none"},
            "maximumAttempts":2,"retryDelaySeconds":2,"windowSeconds":3600,"evidenceSeconds":7200}
    });
    if human {
        op["recovery"]["settlement"] = json!("by-key");
        op["recovery"]["reconciliationIntervalSeconds"] = json!(30);
    }
    contract["operations"] = json!({"check":[op]});
    files.insert(PROVIDER.into(), serde_json::to_vec(&contract).unwrap());
    files
}

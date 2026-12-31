// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, Diagnostic, Index};
use serde_json::{json, Value};

const PROCESS: &str = "processes/issue.bpmn";
const REGISTER: &str = "contracts/providers/breg.events.json";

fn permit() -> Index<Vec<u8>> {
    load("../../products/flow/examples/permit")
        .unwrap()
        .sources()
        .clone()
}

fn wrong_approval(mut files: Index<Vec<u8>>, replacement: &str) -> Diagnostic {
    let bpmn = std::str::from_utf8(&files[PROCESS]).unwrap();
    let changed = bpmn.replace(
        r#"name="approval" from="review.receipt""#,
        &format!(r#"name="approval" {replacement}"#),
    );
    files.insert(PROCESS.into(), changed.into_bytes());
    let mut errors = load_sources(files).unwrap_err();
    assert_eq!(errors.len(), 1);
    errors.remove(0)
}

#[test]
fn tutorial_repair_identifies_the_exact_input_and_approved_receipt() {
    let mut files = permit();
    let mut provider: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    // Same name and type, but the read cannot grant approval.
    provider["operations"]["read"][0]["outputs"]["receipt"] =
        json!({"type":"reference","basis":"confirmed"});
    files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
    let error = wrong_approval(files.clone(), r#"from="read.application""#);
    assert_eq!(error.code, "flow.mapping.origin");
    assert_eq!(error.path, "/issue/approval");
    assert_eq!(error.field, "issue.approval");
    assert_eq!(error.file, PROCESS);
    let source = error.source.as_ref().unwrap();
    assert_eq!((source.line, source.column), (Some(45), Some(11)));
    let json = serde_json::to_value(&error).unwrap();
    let advice = json["suggestedAction"].as_str().unwrap();
    assert!(error.render_human().contains(advice));
    assert!(advice.contains("issue.approval"));
    assert!(advice.contains("review.receipt"));
    assert!(advice.contains("flow check"));
    assert!(!advice.contains("read.receipt"));
    assert!(!advice.contains("read.application"));
    load_sources(files).unwrap();
}

#[test]
fn replacing_a_rejected_literal_never_displays_its_value() {
    let error = wrong_approval(permit(), r#"value="private-input""#);
    assert_eq!(error.code, "flow.mapping.invalid");
    assert!(!serde_json::to_string(&error)
        .unwrap()
        .contains("private-input"));
    assert!(!error.render_human().contains("private-input"));
    assert!(error.suggested_action.contains("review.receipt"));
}

#[test]
fn no_substitution_is_offered_when_two_inputs_conflict() {
    let mut files = permit();
    let bpmn = std::str::from_utf8(&files[PROCESS]).unwrap();
    let changed = bpmn.replace(
        r#"name="application" from="read.application""#,
        r#"name="application" from="review.receipt""#,
    );
    files.insert(PROCESS.into(), changed.into_bytes());
    let bpmn = std::str::from_utf8(&files[PROCESS]).unwrap();
    let changed = bpmn.replace(
        r#"name="approval" from="review.receipt""#,
        r#"name="approval" from="read.application""#,
    );
    files.insert(PROCESS.into(), changed.into_bytes());
    let errors = load_sources(files).unwrap_err();
    assert_eq!(errors.len(), 2);
    for field in ["issue.application", "issue.approval"] {
        let error = errors.iter().find(|error| error.field == field).unwrap();
        assert_eq!(error.code, "flow.mapping.origin");
        assert!(error.suggested_action.contains(field));
        assert!(!error.suggested_action.contains("read.application"));
        assert!(!error.suggested_action.contains("review.receipt"));
        assert!(error.suggested_action.contains("flow check"));
        assert!(error.mapping.as_ref().unwrap().eligible_inputs.is_empty());
    }
}

#[test]
fn several_verified_sources_require_a_choice_and_mark_omitted_options() {
    let mut files = permit();
    let mut provider: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    // Start exactly at the four-choice display limit.
    provider["operations"]["read"][0]["outputs"]["record"]["type"] = json!("boolean");
    provider["operations"]["action"][0]["inputs"]["record"]["type"] = json!("boolean");
    provider["operations"]["action"][0]["inputs"]["contact"] = json!({"type":"reference"});
    for extra in [false, true] {
        if extra {
            provider["events"]["application_submitted"]["fields"]["other"] =
                json!({"type":"reference","basis":"confirmed"});
        }
        files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
        let error = load_sources(files.clone()).unwrap_err().remove(0);
        assert_eq!(error.field, "issue.contact");
        let advice = &error.suggested_action;
        assert!(advice.contains("Choose"));
        assert!(advice.contains("issue.contact"));
        let mut sources = vec!["read.application", "read.initiator", "review.receipt"];
        sources.push(if extra {
            "start.other"
        } else {
            "start.recordId"
        });
        for pair in sources.windows(2) {
            assert!(advice.find(pair[0]).unwrap() < advice.find(pair[1]).unwrap());
        }
        assert_eq!(advice.contains("start.recordId"), !extra);
        assert_eq!(advice.contains("more"), extra);
        assert!(advice.contains("flow check"));
    }
}

#[test]
fn rejected_pairs_count_toward_the_advice_limit_only() {
    let mut files = permit();
    let mut provider: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    for i in 0..124 {
        provider["events"]["application_submitted"]["fields"][format!("extra{i}")] =
            json!({"type":"reference","basis":"confirmed"});
        provider["operations"]["action"][0]["inputs"][format!("flag{i}")] =
            json!({"type":"boolean","optional":true});
    }
    files.insert(REGISTER.into(), serde_json::to_vec(&provider).unwrap());
    load_sources(files.clone()).unwrap();
    let error = wrong_approval(files, r#"from="read.application""#);
    assert_eq!(error.code, "flow.mapping.origin");
    assert!(error.suggested_action.contains("incomplete"));
    assert!(error.suggested_action.contains("review.receipt"));
}

const WEB: &str = "contracts/providers/http.public.json";

/// Send the note of the catalogue, an answer from outside, in a second request.
fn reply_in_the_next_request(basis: &str) -> Index<Vec<u8>> {
    let mut files = load("../../products/flow/integration/http_requests/search")
        .unwrap()
        .sources()
        .clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let mut flow = String::from_utf8(files["flow.yaml"].clone()).unwrap();
    let detail = flow
        .split_once("httpRequests:\n")
        .unwrap()
        .1
        .replacen("  search:", "  detail:", 1)
        .replacen(
            "maximumLength: 2048, basis: confirmed",
            &format!("maximumLength: 32, basis: {basis}"),
            1,
        );
    assert!(detail.contains(&format!("basis: {basis}")));
    flow.push_str(&detail);
    files.insert("flow.yaml".into(), flow.into_bytes());

    let mut web: Value = serde_json::from_slice(&files[WEB]).unwrap();
    let requests = web["operations"]["request"].as_array_mut().unwrap();
    let mut detail = requests[0].clone();
    detail["settings"]["request"] = json!("detail");
    detail["inputs"]["item"] = json!({"type":"string","maximumLength":32,"basis":basis});
    detail["origins"] = json!({});
    requests.push(detail);
    files.insert(WEB.into(), serde_json::to_vec(&web).unwrap());

    let process = "processes/search.bpmn";
    let bpmn = std::str::from_utf8(&files[process]).unwrap();
    let changed = bpmn
        .replace(
            r#"targetRef="listed">"#,
            r#"targetRef="more">"#,
        )
        .replace(
            r#"<endEvent id="listed"/>"#,
            r#"<serviceTask id="more">
      <extensionElements>
        <flow:call ref="web.request" request="detail" version="1">
          <flow:input name="item" from="send.note"/>
        </flow:call>
      </extensionElements>
    </serviceTask>
    <exclusiveGateway id="answer"/>
    <endEvent id="listed"/>
    <endEvent id="unknown"/>
    <sequenceFlow id="second" sourceRef="more" targetRef="answer"/>
    <sequenceFlow id="known" sourceRef="answer" targetRef="listed">
      <conditionExpression xsi:type="bpmn:tFormalExpression">more.status = "listed"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="silent" sourceRef="answer" targetRef="unknown">
      <conditionExpression xsi:type="bpmn:tFormalExpression">more.status = "not-checked"</conditionExpression>
    </sequenceFlow>"#,
        );
    files.insert(process.into(), changed.into_bytes());
    files
}

#[test]
fn an_input_declared_proposed_takes_any_answer_from_outside() {
    load_sources(reply_in_the_next_request("proposed")).unwrap();
}

#[test]
fn a_confirmed_input_names_where_to_accept_an_answer_from_outside() {
    let errors = load_sources(reply_in_the_next_request("confirmed")).unwrap_err();
    assert_eq!(errors.len(), 1, "{errors:?}");
    let error = &errors[0];
    assert_eq!(error.code, "flow.mapping.origin");
    assert_eq!(error.field, "more.item");
    let text = error.render_human();
    assert!(
        text.contains(
            "\"item\" of \"more\" takes confirmed values only, and \"send.note\" is an answer from outside. To accept it, write basis: proposed for \"item\" of the request \"detail\" in flow.yaml and in contracts/providers/http.public.json."
        ),
        "{text}"
    );
    assert_eq!(
        error.suggested_action,
        "Map a confirmed value, or accept the answer from outside as described."
    );
}

#[test]
fn a_human_step_follows_the_same_rule_for_answers_from_outside() {
    const OFFICE: &str = "contracts/providers/casework.licensing.json";
    let files = load("../../products/flow/examples/renewal-sites")
        .unwrap()
        .sources()
        .clone();
    let with = |change: &dyn Fn(&mut Value)| {
        let mut files = files.clone();
        let mut office: Value = serde_json::from_slice(&files[OFFICE]).unwrap();
        let review = &mut office["operations"]["review"][0];
        assert_eq!(review["activity"], "request-decision");
        assert_eq!(review["inputs"]["newExpiry"]["basis"], "proposed");
        change(review);
        files.insert(OFFICE.into(), serde_json::to_vec(&office).unwrap());
        load_sources(files)
    };
    let without_origin = |review: &mut Value| {
        review["origins"]
            .as_object_mut()
            .unwrap()
            .remove("newExpiry")
            .unwrap();
    };
    with(&without_origin).unwrap();

    let errors = with(&|review| {
        without_origin(review);
        review["inputs"]["newExpiry"]["basis"] = json!("confirmed");
    })
    .unwrap_err();
    assert!(
        errors.iter().any(|error| error.code == "flow.mapping.origin"
            && error.render_human().contains(
                "To accept it, ask the owner of contracts/providers/casework.licensing.json to export \"newExpiry\" with basis: proposed."
            )),
        "{errors:?}"
    );

    // A named origin still has to match.
    let errors = with(&|review| {
        review["origins"]["newExpiry"]["field"] = json!("currentExpiry");
    })
    .unwrap_err();
    assert!(errors
        .iter()
        .any(|error| error.code == "flow.mapping.origin"));
}

// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, Index};
use serde_json::{json, Value};

fn revise(files: &mut Index<Vec<u8>>, name: &str, old: &str, new: &str) {
    let source = std::str::from_utf8(&files[name]).unwrap();
    assert!(source.contains(old));
    files.insert(name.into(), source.replace(old, new).into_bytes());
}

fn add_read(files: &mut Index<Vec<u8>>, attempts: u32) {
    revise(
        files,
        "flow.yaml",
        "    callers:",
        "    asService: {role: caseworker, products: [office]}\n    callers:",
    );
    let file = "contracts/providers/desk.incoming.json";
    let mut provider: Value = serde_json::from_slice(&files[file]).unwrap();
    provider["operations"] = json!({"read":[{
        "activity":"read-record","recipient":"supplies","purpose":"read-current","inputs":{},
        "outputs":{"status":{"type":"code","codes":["known"],"basis":"confirmed"}},"origins":{},
        "recovery":{"method":"read","protection":"none","maximumAttempts":attempts,"retryDelaySeconds":5,
                    "windowSeconds":3600,"evidenceSeconds":86400}
    }]});
    files.insert(file.into(), serde_json::to_vec(&provider).unwrap());
    revise(
        files,
        "processes/classify.bpmn",
        r#"<sequenceFlow id="enter" sourceRef="begin""#,
        r#"<serviceTask id="view">
        <extensionElements><flow:call ref="office.read"/></extensionElements>
      </serviceTask>
      <sequenceFlow id="read_now" sourceRef="begin" targetRef="view"/>
      <sequenceFlow id="enter" sourceRef="view""#,
    );
}

// This test checks a plan, without simulating effects. An unshared authority
// or a summary that counts one copy per definition would fail here.
#[test]
fn shared_recipient_is_counted_at_every_call_site() {
    let office = load("../../products/flow/examples/waiting-room").unwrap();
    let mut files = office.sources().clone();
    add_read(&mut files, 3);
    revise(
        &mut files,
        "processes/accept.bpmn",
        r#"sourceRef="start" targetRef="assess""#,
        r#"sourceRef="start" targetRef="first""#,
    );
    revise(
        &mut files,
        "processes/accept.bpmn",
        r#"<callActivity id="assess""#,
        r#"<callActivity id="first" calledElement="classify">
        <extensionElements><flow:input name="finding" from="start.finding"/></extensionElements>
      </callActivity>
      <sequenceFlow id="first_done" sourceRef="first" targetRef="assess"/>
      <callActivity id="assess""#,
    );
    let revised = load_sources(files).unwrap();
    let review = revised.plan.owner_summary(Some(&office.plan));
    assert_eq!(review.procedures["classify"].roles, Vec::<String>::new());
    assert_eq!(review.procedures["classify"].recipients["supplies"], 1);
    let root = &review.services["accept"];
    assert_eq!(root.recipients["supplies"], 2);
    assert_eq!((root.maximum_requests, root.maximum_attempts), (2, 6));
    let statements = root.statements.join("\n");
    for term in [
        "caseworker",
        "accept.assess",
        "accept.first",
        "classify.view",
        "desk.incoming.read",
        "supplies",
    ] {
        assert!(statements.contains(term), "{term} in {statements}");
    }
    let changes = review.changes.unwrap().join("\n");
    assert!(changes.contains("supplies") && changes.contains("classify"));
}

#[test]
fn repeated_child_counts_logical_requests_separately_from_delivery_attempts() {
    let mut files = load("../../products/flow/examples/waiting-room")
        .unwrap()
        .sources()
        .clone();
    add_read(&mut files, 2);
    let single = load_sources(files.clone())
        .unwrap()
        .plan
        .owner_summary(None);
    let once = &single.services["accept"];
    assert_eq!((once.maximum_requests, once.maximum_attempts), (1, 2));
    assert_eq!(json!(once.recipients), json!({"supplies": 1}));

    revise(
        &mut files,
        "processes/accept.bpmn",
        "</extensionElements>\n    </callActivity>",
        r#"<flow:repeat whileOutcome="refer" delayDays="1"/></extensionElements>
      <standardLoopCharacteristics loopMaximum="2"/>
    </callActivity>"#,
    );
    revise(
        &mut files,
        "processes/accept.bpmn",
        r#"assess.outcome = "refer""#,
        r#"assess.outcome = "limit_reached""#,
    );
    let repeated = load_sources(files).unwrap().plan.owner_summary(None);
    let root = &repeated.services["accept"];
    assert_eq!((root.maximum_requests, root.maximum_attempts), (2, 4));
    assert_eq!(json!(root.recipients), json!({"supplies": 2}));
    assert_eq!(repeated.procedures["classify"].recipients["supplies"], 1);
    assert!(root
        .statements
        .iter()
        .any(|s| s == "supplies can receive up to 2 requests per run."));
}

#[test]
fn parallel_recipients_include_every_item_and_count_the_common_path_once() {
    let mut files = load("../../products/flow/examples/renewal-sites")
        .unwrap()
        .sources()
        .clone();
    revise(
        &mut files,
        "contracts/providers/breg.licensing.json",
        r#""recipient": "licensing""#,
        r#""recipient": "registry""#,
    );
    let summary = load_sources(files).unwrap().plan.owner_summary(None);
    let root = &summary.services["renewal"];
    // Two reads before the fork and one write after it. In parallel, one
    // file check and two sites at three visits each, then a single review.
    assert_eq!(root.maximum_requests, 11);
    assert_eq!(
        json!(root.recipients),
        json!({"registry": 3, "licensing": 8})
    );
    assert_eq!(
        summary.procedures["inspect_site"].recipients["licensing"],
        3
    );
}

#[test]
fn exclusive_routes_do_not_add_their_requests_to_the_same_recipient() {
    let mut files = load("../../products/flow/examples/waiting-room")
        .unwrap()
        .sources()
        .clone();
    add_read(&mut files, 2);
    for end in ["accepted", "referred"] {
        let file = "processes/accept.bpmn";
        revise(
            &mut files,
            file,
            &format!(r#"targetRef="{end}""#),
            &format!(r#"targetRef="read_{end}""#),
        );
        revise(
            &mut files,
            file,
            &format!(r#"<endEvent id="{end}"/>"#),
            &format!(
                r#"<serviceTask id="read_{end}">
          <extensionElements><flow:call ref="office.read"/></extensionElements>
        </serviceTask>
        <sequenceFlow id="finish_{end}" sourceRef="read_{end}" targetRef="{end}"/>
        <endEvent id="{end}"/>"#
            ),
        );
    }
    let summary = load_sources(files).unwrap().plan.owner_summary(None);
    let root = &summary.services["accept"];
    // One read in classify, then one on either outcome.
    assert_eq!(root.maximum_requests, 2);
    assert_eq!(root.recipients["supplies"], 2);
}

#[test]
fn a_service_review_shows_each_called_wait_and_which_outcome_waits() {
    let mut files = load("../../products/flow/examples/waiting-room")
        .unwrap()
        .sources()
        .clone();
    files.remove("examples/blocked.json");
    revise(
        &mut files,
        "processes/classify.bpmn",
        r#"<sequenceFlow id="enter" sourceRef="begin""#,
        r#"
    <intermediateCatchEvent id="review_period">
      <timerEventDefinition><timeDuration>P3D</timeDuration></timerEventDefinition>
    </intermediateCatchEvent>
    <sequenceFlow id="to_wait" sourceRef="begin" targetRef="review_period"/>
    <sequenceFlow id="enter" sourceRef="review_period""#,
    );
    revise(&mut files, "examples/clear.json", "1209600", "1468800");
    let p = load_sources(files).unwrap();
    assert!(p.test().diagnostics.is_empty());
    let owner = p.plan.owner_summary(None);
    let lines = &owner.services["accept"].statements;
    for terms in [
        &["classify.review_period", "3 days"][..],
        &["accept.objection_period", "14 days"],
        &["pass", "objection_period"],
        &["refer", "referred"],
        &["accept.assess", "start.finding"],
    ] {
        assert!(
            lines
                .iter()
                .any(|line| terms.iter().all(|term| line.contains(term))),
            "{terms:?}"
        );
    }
}

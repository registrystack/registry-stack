// SPDX-License-Identifier: Apache-2.0
//! A run that stores a document and opens it for a person. Each test requires
//! its own empty disposable ledger.
use super::scripted::{disposition, work, Scripted};
use super::*;
use uuid::Uuid;

const DOCUMENT: &str = "6f1c2b7e-0000-4000-8000-000000000001";
const VERSION: &str = "6f1c2b7e-0000-4000-8000-000000000002";
const GRANT: &str = "6f1c2b7e-0000-4000-8000-000000000003";
const EXPIRY: &str = "2027-02-03T08:00:00Z";

fn ready() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"ready","document":DOCUMENT,"version":VERSION}),
        evidence: json!({"kept":true}),
        completed_at: None,
    })
}

fn opened() -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"status":"active","grant":GRANT,"expiry":EXPIRY}),
        evidence: json!({"given":true}),
        completed_at: None,
    })
}

fn prevented() -> Option<Observation> {
    Some(Observation::Closed {
        evidence: json!({"prevented":true}),
    })
}

/// Store, open for the reader of this selector, then wait for two weeks.
fn sources(selector: &str) -> registry_flow_core::Index<Vec<u8>> {
    let field = |kind: &str| json!({"type":kind,"basis":"confirmed"});
    let start = |name: &str| {
        json!({"group":"filing","field":name,"start":true,
            "trigger":{"provider":"desk.incoming","request":"submit","version":"1"}})
    };
    let kept = |name: &str| {
        json!({"group":"stored","field":name,"provider":"documents.archive","operation":"keep",
            "settings":{"policy":"permits","custodian":"office"}})
    };
    let recovery = json!({"method":"lookup","settlement":"by-key","protection":"business-key",
        "maximumAttempts":3,"retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":300});
    let provider = |name: &str, member: &str, value: Value| {
        serde_json::to_vec(
            &json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
            "kind":"FlowProvider","provider":name,"version":"1",member:value}),
        )
        .unwrap()
    };
    let requests = json!({"submit":{"version":"1","fields":{
        "application":field("reference"),"content":field("reference")}}});
    let operations = json!({
        "keep":[{"activity":"store-document","recipient":"archive","purpose":"keep-permit",
            "settings":{"policy":"permits","custodian":"office"},
            "inputs":{"application":field("reference"),"content":field("reference")},
            "origins":{"application":start("application"),"content":start("content")},
            "recovery":recovery}],
        "open":[{"activity":"grant-document-access","recipient":"archive","purpose":"open-permit",
            "settings":{"policy":"permits","selector":selector,"expiryHours":"720","granteeKind":"human"},
            "inputs":{"application":field("reference"),"document":field("reference"),"version":field("reference")},
            "origins":{"application":start("application"),"document":kept("document"),"version":kept("version")},
            "recovery":recovery}]});
    let process = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="urn:example:permit" expressionLanguage="urn:registry:flow:condition:1"><process id="permit" isExecutable="true">
<startEvent id="start"><extensionElements><flow:request ref="desk.submit"/></extensionElements></startEvent><sequenceFlow id="a" sourceRef="start" targetRef="store"/>
<serviceTask id="store"><extensionElements><flow:call ref="archive.keep" policy="permits" custodian="office"><flow:input name="application" from="start.application"/><flow:input name="content" from="start.content"/></flow:call></extensionElements></serviceTask><sequenceFlow id="b" sourceRef="store" targetRef="kept"/>
<exclusiveGateway id="kept"/><sequenceFlow id="c" sourceRef="kept" targetRef="refused"><conditionExpression xsi:type="bpmn:tFormalExpression">store.status = "rejected"</conditionExpression></sequenceFlow><endEvent id="refused"/>
<sequenceFlow id="d" sourceRef="kept" targetRef="allow"><conditionExpression xsi:type="bpmn:tFormalExpression">store.status = "ready"</conditionExpression></sequenceFlow>
<serviceTask id="allow"><extensionElements><flow:call ref="archive.open" policy="permits" selector="SELECTOR" expiryHours="720" granteeKind="human"><flow:input name="application" from="start.application"/><flow:input name="document" from="store.document"/><flow:input name="version" from="store.version"/></flow:call></extensionElements></serviceTask><sequenceFlow id="e" sourceRef="allow" targetRef="objection"/>
<intermediateCatchEvent id="objection"><timerEventDefinition><timeDuration>P14D</timeDuration></timerEventDefinition></intermediateCatchEvent><sequenceFlow id="f" sourceRef="objection" targetRef="end"/><endEvent id="end"/></process></definitions>"#
        .replace("SELECTOR", selector);
    let project = "apiVersion: id.registrystack.org/formats/flow/project/v1alpha2\nkind: FlowProject\nproject: {id: permit, version: \"1\"}\nconnections: {desk: desk.incoming, archive: documents.archive}\nprocesses:\n  permit:\n    file: processes/permit.bpmn\n    callers: {machine: {roles: [intake]}}\n    asService: {role: worker, products: [archive]}\n";
    let files = [
        ("flow.yaml", project.as_bytes().to_vec()),
        ("processes/permit.bpmn", process.into_bytes()),
        (
            "contracts/providers/desk.incoming.json",
            provider("desk.incoming", "requests", requests),
        ),
        (
            "contracts/providers/documents.archive.json",
            provider("documents.archive", "operations", operations),
        ),
    ];
    files
        .into_iter()
        .map(|(name, bytes)| (name.to_owned(), bytes))
        .collect()
}

/// The same procedure, called by another flow that takes the request.
fn called(mut files: registry_flow_core::Index<Vec<u8>>) -> registry_flow_core::Index<Vec<u8>> {
    let entry = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:counter" expressionLanguage="urn:registry:flow:condition:1"><process id="counter" isExecutable="true">
<startEvent id="start"><extensionElements><flow:request ref="desk.submit"/></extensionElements></startEvent><sequenceFlow id="a" sourceRef="start" targetRef="issue"/>
<callActivity id="issue" calledElement="permit"><extensionElements><flow:input name="application" from="start.application"/><flow:input name="content" from="start.content"/></extensionElements></callActivity><sequenceFlow id="b" sourceRef="issue" targetRef="done"/>
<endEvent id="done"/></process></definitions>"#;
    files.insert("processes/counter.bpmn".into(), entry.as_bytes().to_vec());
    for (file, from, to) in [
        (
            "processes/permit.bpmn",
            r#"<startEvent id="start"><extensionElements><flow:request ref="desk.submit"/></extensionElements></startEvent>"#,
            r#"<startEvent id="start"/>"#,
        ),
        (
            "flow.yaml",
            "    callers: {machine: {roles: [intake]}}\n    asService: {role: worker, products: [archive]}\n",
            "    callable:\n      inputs:\n        application: {type: reference, basis: confirmed}\n        content: {type: reference, basis: confirmed}\n      returns: {refused: {}, end: {}}\n  counter:\n    file: processes/counter.bpmn\n    callers: {machine: {roles: [intake]}}\n    asService: {role: worker, products: [archive]}\n",
        ),
    ] {
        let source = String::from_utf8(files[file].clone()).unwrap();
        assert!(source.contains(from), "{file}");
        files.insert(file.into(), source.replace(from, to).into_bytes());
    }
    files
}

fn binding() -> Binding {
    Binding {
        destination: "archive".into(),
        audience: "archive".into(),
        role: "worker".into(),
        kind: Kind::Other,
        owner_expiry: false,
        maximum_attempts: 3,
        retry_delay_seconds: 1,
        attempt_timeout_milliseconds: 3000,
        recovery_seconds: 60,
        receipt_seconds: 300,
        business_uniqueness: true,
    }
}

async fn started(owner: Arc<Scripted>) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let (flow, caller, dir) = fixture_with(
        owner,
        sources("lawyer"),
        "intake",
        &["archive.keep", "archive.open"],
        binding(),
    )
    .await;
    let input = json!({"application":"fixture:case-1","content":"fixture:letter-1"});
    let run = flow
        .admit(&caller, "permit", "storing", input, None)
        .await
        .unwrap()
        .run;
    (flow, caller, run, dir)
}

/// The installation asks for a person before a run starts, and only for the
/// applicant. The operator's list names everybody else. A flow that is only
/// called starts no run, so the one that calls it needs the person.
#[test]
fn a_run_needs_a_person_only_where_the_applicant_gets_access() {
    for (files, needing) in [
        (sources("initiator"), Some("permit")),
        (sources("lawyer"), None),
        (called(sources("initiator")), Some("counter")),
        (called(sources("lawyer")), None),
    ] {
        let source = registry_flow_core::load_sources(files).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join("package");
        let digest = source.build(&package).unwrap();
        let mut installed = deployment(&source, "intake", &binding());
        for operation in ["archive.keep", "archive.open"] {
            installed.bindings.insert(operation.into(), binding());
        }
        let plan = InstalledPlan::verify(&package, &digest, installed).unwrap();
        let found: Vec<_> = ["permit", "counter", "elsewhere"]
            .into_iter()
            .filter(|process| plan.needs_person(process))
            .collect();
        assert_eq!(found, Vec::from_iter(needing));
    }
}

/// The check of the content takes longer than the upload. The file is never
/// sent again for that, and nobody has to help.
#[tokio::test]
async fn a_document_that_is_still_checked_after_its_upload_is_asked_for_again() {
    let owner = Scripted::new([
        Some(Observation::Pending),
        Some(Observation::Pending),
        ready(),
        opened(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone()).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Dispatch]
    );
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!((status.state.as_str(), status.reason), ("waiting", None));
}

/// The owner first closes nothing after the cancel. The scripted owner fails
/// the test at any call beyond these.
async fn cancelled_after(open: Observation, answer: Option<Observation>, end: &str) {
    let owner = Scripted::new([Some(Observation::Pending), Some(open), answer]);
    let (flow, caller, run, _dir) = started(owner.clone()).await;
    let mut at = 1;
    while owner.modes().is_empty() {
        assert!(at < 10);
        step(&flow, run, at, false).await;
        at += 1;
    }
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, end);
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "cancelled");
}

#[tokio::test]
async fn a_cancel_while_a_document_is_checked_records_the_one_that_was_kept() {
    cancelled_after(Observation::Pending, ready(), "committed").await;
}

#[tokio::test]
async fn a_cancel_while_a_document_is_checked_can_find_that_nothing_is_kept() {
    cancelled_after(Observation::Pending, prevented(), "prevented").await;
}

/// The Document Store closes only so many keys in a minute. Its refusal says
/// nothing about the key, so Flow asks again and never counts it as closed.
#[tokio::test]
async fn a_cancel_that_the_store_cannot_take_yet_asks_again_later() {
    let busy = Observation::Busy {
        retry_after_seconds: Some(1),
    };
    cancelled_after(busy, prevented(), "prevented").await;
}

/// After a long outage many cancelled runs come back at once, all of them past
/// their recovery time. One order is enough for each. The store takes them one
/// minute after the other.
#[tokio::test]
async fn a_cancel_past_its_recovery_time_waits_for_the_store_and_ends_by_itself() {
    let owner = Scripted::new([
        Some(Observation::Pending),
        Some(Observation::Busy {
            retry_after_seconds: Some(2),
        }),
        prevented(),
    ]);
    let (flow, caller, run, _dir) = started(owner.clone()).await;
    let mut at = 1;
    while owner.modes().is_empty() {
        assert!(at < 10);
        step(&flow, run, at, false).await;
        at += 1;
    }
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET recovery_until=clock_timestamp(),next_check=clock_timestamp()
        WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    assert!(!matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("recovery-expired"));
    command(&flow, &caller, run, Action::Cancel).await;
    command(&flow, &caller, run, Action::Reconcile).await;
    let asked = std::time::Instant::now();
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert!(asked.elapsed() >= std::time::Duration::from_millis(1900));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Close, Mode::Close]);
    assert_eq!(disposition(&flow, run).await, "prevented");
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "cancelled");
}

/// A cancel takes no access back, so it must name what stands.
#[tokio::test]
async fn after_a_cancel_the_operator_sees_the_access_that_stands() {
    let owner = Scripted::new([ready(), opened()]);
    let (flow, caller, run, _dir) = started(owner.clone()).await;
    let mut at = 1;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    let mut viewer = caller.clone();
    viewer.permissions = vec![Permission::ReadAll];
    let status = json!(flow.status(&viewer, run).await.unwrap());
    assert_eq!(status["state"], "cancelled");
    let details = status["occurrences"]["details"].as_object().unwrap();
    let given: Vec<_> = details
        .values()
        .filter_map(|entry| entry.get("access"))
        .collect();
    assert_eq!(
        given,
        [&json!({"document":DOCUMENT,"grant":GRANT,"expiry":EXPIRY})]
    );
    // The caller sees no ids.
    let own = json!(flow.status(&caller, run).await.unwrap());
    assert!(!own.to_string().contains(GRANT));
}

/// What the operator finds in the status under this name.
async fn named(flow: &Flow, caller: &Principal, run: Uuid, name: &str) -> Vec<Value> {
    let mut viewer = caller.clone();
    viewer.permissions = vec![Permission::ReadAll];
    let status = json!(flow.status(&viewer, run).await.unwrap());
    let details = status["occurrences"]["details"].as_object().unwrap();
    details
        .values()
        .filter_map(|entry| entry.get(name).cloned())
        .collect()
}

/// The document is kept before the access is refused. The operator adds the
/// sign-in issuer to the Document Store, and the same step gives the access.
#[tokio::test]
async fn an_unknown_sign_in_issuer_is_named_and_can_be_corrected() {
    let owner = Scripted::new([ready(), Some(Observation::RecipientIssuerUnknown), opened()]);
    let (flow, caller, run, _dir) = started(owner.clone()).await;
    let mut at = 1;
    assert!(!matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("recipient-issuer-unknown"));
    assert!(named(&flow, &caller, run, "access").await.is_empty());
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Wait(_)));
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Dispatch, Mode::Dispatch]
    );
    assert_eq!(named(&flow, &caller, run, "access").await.len(), 1);
}

/// Nobody has access to this document and it has no end date, so the operator
/// must be able to find it.
#[tokio::test]
async fn after_a_cancel_the_operator_sees_the_document_that_nobody_can_open() {
    let owner = Scripted::new([ready(), Some(Observation::RecipientIssuerUnknown)]);
    let (flow, caller, run, _dir) = started(owner.clone()).await;
    let mut at = 1;
    assert!(!matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Dispatch, Mode::Dispatch]);
    assert_eq!(
        named(&flow, &caller, run, "document").await,
        [json!(DOCUMENT)]
    );
    assert!(named(&flow, &caller, run, "access").await.is_empty());
    let own = json!(flow.status(&caller, run).await.unwrap());
    assert!(!own.to_string().contains(DOCUMENT));
}

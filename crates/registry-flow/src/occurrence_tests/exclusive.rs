// SPDX-License-Identifier: Apache-2.0
//! A register action with and without a business key. Each test owns a
//! disposable loopback ledger.
use super::*;
use std::sync::Mutex;
use uuid::Uuid;

/// Saves a change on its first request and loses the reply. A lookup finds
/// the saved change by the key of the request.
#[derive(Default)]
struct Shelf {
    changes: Mutex<Vec<(Uuid, String)>>,
    lookups: Mutex<Vec<String>>,
}

#[async_trait]
impl Owner for Shelf {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }
    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        _: Option<&Acceptance>,
    ) -> Observation {
        let key = request.operation_key.clone();
        let mut changes = self.changes.lock().unwrap();
        match mode {
            Mode::Dispatch => {
                assert!(changes.iter().all(|(_, prior)| *prior != key));
                changes.push((request.run, key));
                Observation::Unknown
            }
            Mode::Lookup => {
                assert!(changes.contains(&(request.run, key.clone())));
                self.lookups.lock().unwrap().push(key.clone());
                Observation::Confirmed {
                    output: json!({"status":"committed"}),
                    evidence: json!({"key":key}),
                    completed_at: None,
                }
            }
            _ => panic!("nothing stops these runs"),
        }
    }
}

fn project(key: Option<&str>, codes: &[&str]) -> registry_flow_core::Index<Vec<u8>> {
    let serial = json!({"type":"reference","basis":"confirmed"});
    let mut action = json!({
        "activity":"run-registry-action","recipient":"store","purpose":"open",
        "settings":{"action":"open"},"inputs":{"serial":serial},
        "origins":{"serial":{"start":true,"group":"order","field":"serial"}},
        "outputs":{"status":{"type":"code","codes":codes,"basis":"confirmed"}},
        "native":{"project":"stock","revision":format!("sha256:{}","1".repeat(64)),
            "actionRevision":format!("sha256:{}","2".repeat(64)),
            "inputs":{"serial":"serial"},"outputs":{},"effects":["entry"]},
        "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
            "maximumAttempts":2,"retryDelaySeconds":1,"windowSeconds":90,"evidenceSeconds":300}
    });
    if let Some(key) = key {
        action["exclusiveKey"] = json!(key);
    }
    let route = |id: &str, code: &str, end: &str| {
        format!(
            r#"<endEvent id="{end}"/><sequenceFlow id="{id}" sourceRef="result" targetRef="{end}">
            <conditionExpression xsi:type="bpmn:tFormalExpression">open.status = "{code}"</conditionExpression>
            </sequenceFlow>"#
        )
    };
    let mut routes = String::new();
    if codes.len() == 1 {
        routes.push_str(
            r#"<endEvent id="opened"/><sequenceFlow id="after" sourceRef="open" targetRef="opened"/>"#,
        );
    } else {
        routes.push_str(
            r#"<exclusiveGateway id="result"/><sequenceFlow id="after" sourceRef="open" targetRef="result"/>"#,
        );
        for (i, code) in codes.iter().enumerate() {
            let end = match *code {
                "committed" => "opened",
                "refused" => "sent-back",
                _ => "already-there",
            };
            routes.push_str(&route(&format!("path{i}"), code, end));
        }
    }
    let process = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1"
        expressionLanguage="urn:registry:flow:condition:1" targetNamespace="urn:example:shelves">
        <process id="put" isExecutable="true">
          <startEvent id="start"><extensionElements><flow:request ref="book.order"/></extensionElements></startEvent>
          <serviceTask id="open"><extensionElements><flow:call ref="book.action" action="open">
            <flow:input name="serial" from="start.serial"/></flow:call></extensionElements></serviceTask>
          <sequenceFlow id="entry" sourceRef="start" targetRef="open"/>{routes}
        </process></definitions>"#
    );
    [
        (
            "flow.yaml",
            json!({
                "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
                "kind":"FlowProject","project":{"id":"shelves","version":"1"},
                "processes":{"put":{"file":"processes/put.bpmn",
                    "callers":{"machine":{"roles":["keeper"]}},
                    "asService":{"role":"recorder","products":["book"]}}},
                "connections":{"book":"breg.stock"}
            })
            .to_string()
            .into_bytes(),
        ),
        (
            "contracts/providers/breg.stock.json",
            json!({
                "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
                "kind":"FlowProvider","provider":"breg.stock","version":"1",
                "requests":{"order":{"version":"1","fields":{"serial":serial}}},
                "operations":{"action":[action]}
            })
            .to_string()
            .into_bytes(),
        ),
        ("processes/put.bpmn", process.into_bytes()),
    ]
    .into_iter()
    .map(|(name, bytes)| (name.into(), bytes))
    .collect()
}

async fn fixture(
    owner: &Arc<Shelf>,
    files: registry_flow_core::Index<Vec<u8>>,
) -> (Flow, Principal, tempfile::TempDir) {
    worker_fixture(
        owner.clone(),
        files,
        "keeper",
        "book.action",
        Binding {
            destination: "store".into(),
            audience: "shelves".into(),
            role: "recorder".into(),
            kind: Kind::Exclusive,
            owner_expiry: false,
            maximum_attempts: 2,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 90,
            receipt_seconds: 300,
            business_uniqueness: true,
        },
    )
    .await
}

/// Drive one filing until its run ends or stops for an operator.
async fn file(flow: &Flow, caller: &Principal, key: &str) -> (Uuid, Status) {
    let run = flow
        .admit(caller, "put", key, json!({"serial":"R-7"}), None)
        .await
        .unwrap()
        .run;
    let mut finalize = false;
    for invocation in 1..40 {
        match step(flow, run, invocation, finalize).await {
            Turn::Continue => {}
            Turn::Wait(milliseconds) => {
                tokio::time::sleep(std::time::Duration::from_millis(milliseconds.min(1500))).await;
            }
            Turn::Finalize => finalize = true,
            Turn::Done(_) | Turn::Blocked => {
                return (run, flow.status(caller, run).await.unwrap());
            }
            Turn::Fenced => panic!("one worker drives this run"),
        }
    }
    panic!("the run neither ended nor stopped")
}

#[tokio::test]
async fn without_a_business_key_each_run_changes_the_register_once() {
    let owner = Arc::new(Shelf::default());
    let (flow, caller, _dir) = fixture(&owner, project(None, &["committed"])).await;
    let mut runs = Vec::new();
    for key in ["first", "second"] {
        let (run, status) = file(&flow, &caller, key).await;
        assert_eq!(status.outcome.as_deref(), Some("opened"), "{key}");
        runs.push(run);
    }
    // The reply of each request was lost. The step looked for the saved change
    // under its own key and sent nothing a second time.
    let changes = owner.changes.lock().unwrap().clone();
    assert_eq!(
        changes.iter().map(|(run, _)| *run).collect::<Vec<_>>(),
        runs
    );
    assert_ne!(changes[0].1, changes[1].1);
    assert_eq!(
        *owner.lookups.lock().unwrap(),
        changes.into_iter().map(|(_, key)| key).collect::<Vec<_>>()
    );
    // A repeated filing under its own message key is the first run.
    let again = flow
        .admit(&caller, "put", "first", json!({"serial":"R-7"}), None)
        .await
        .unwrap();
    assert_eq!(again.run, runs[0]);
}

#[tokio::test]
async fn a_business_key_without_a_path_still_stops_the_second_run() {
    let owner = Arc::new(Shelf::default());
    let (flow, caller, _dir) = fixture(&owner, project(Some("serial"), &["committed"])).await;
    let (_, first) = file(&flow, &caller, "first").await;
    assert_eq!(first.outcome.as_deref(), Some("opened"));
    let (_, second) = file(&flow, &caller, "second").await;
    assert_eq!(second.outcome, None);
    assert_eq!(second.reason.as_deref(), Some("duplicate-business-key"));
    assert_eq!(owner.changes.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_held_business_key_takes_the_drawn_path_and_sends_nothing() {
    let owner = Arc::new(Shelf::default());
    let codes = ["committed", "refused", "conflict"];
    let (flow, caller, _dir) = fixture(&owner, project(Some("serial"), &codes)).await;
    let (first, status) = file(&flow, &caller, "first").await;
    assert_eq!(status.outcome.as_deref(), Some("opened"));
    let (second, status) = file(&flow, &caller, "second").await;
    assert_eq!(status.outcome.as_deref(), Some("already-there"));
    assert_eq!((status.state.as_str(), status.reason), ("completed", None));
    let changes = owner.changes.lock().unwrap().clone();
    assert_eq!(
        changes.iter().map(|(run, _)| *run).collect::<Vec<_>>(),
        [first]
    );
    let db = flow.db.protected_session().await.unwrap();
    let effect = db
        .query_one(
            "SELECT attempts,first_handed_at IS NULL,output,evidence FROM flow_effects WHERE run_id=$1",
            &[&second],
        )
        .await
        .unwrap();
    assert_eq!(
        (effect.get::<_, i16>(0), effect.get::<_, bool>(1)),
        (0, true)
    );
    assert_eq!(effect.get::<_, Value>(2), json!({"status":"conflict"}));
    assert_eq!(effect.get::<_, Value>(3), json!({"businessKeyHeld":true}));
    // The key stays with the run that used it.
    let holder = db
        .query_one("SELECT run_id FROM flow_business_identities", &[])
        .await
        .unwrap();
    assert_eq!(holder.get::<_, Uuid>(0), first);
}

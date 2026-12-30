// SPDX-License-Identifier: Apache-2.0
//! A register action with and without a business key. Each test owns a
//! disposable loopback ledger.
use super::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use uuid::Uuid;

/// Saves a change on its first request and loses the reply. A lookup finds
/// the saved change by the key of the request.
#[derive(Default)]
struct Shelf {
    /// Somebody else changes the record after the run has found it.
    moved: AtomicBool,
    changes: Mutex<Vec<(Uuid, String)>>,
    lookups: Mutex<Vec<String>>,
}

#[async_trait]
impl Owner for Shelf {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }
    async fn prepare(&self, _: &Invocation) -> Result<Option<Value>> {
        if self.moved.load(Ordering::SeqCst) {
            return Err(Error::Conflict);
        }
        Ok(Some(json!({"command":"open"})))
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
    (run, drive(flow, caller, run, 1).await)
}

async fn drive(flow: &Flow, caller: &Principal, run: Uuid, from: i64) -> Status {
    let mut finalize = false;
    for invocation in from..40 {
        match step(flow, run, invocation, finalize).await {
            Turn::Continue => {}
            Turn::Wait(milliseconds) => {
                tokio::time::sleep(std::time::Duration::from_millis(milliseconds.min(1500))).await;
            }
            Turn::Finalize => finalize = true,
            Turn::Done(_) | Turn::Blocked => {
                return flow.status(caller, run).await.unwrap();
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

#[tokio::test]
async fn a_record_that_changed_before_the_send_takes_the_drawn_path() {
    let owner = Arc::new(Shelf::default());
    owner.moved.store(true, Ordering::SeqCst);
    let codes = ["committed", "refused", "conflict"];
    let (flow, caller, _dir) = fixture(&owner, project(Some("serial"), &codes)).await;
    let (first, status) = file(&flow, &caller, "first").await;
    assert_eq!(status.outcome.as_deref(), Some("already-there"));
    assert_eq!((status.state.as_str(), status.reason), ("completed", None));
    assert!(owner.changes.lock().unwrap().is_empty());
    let db = flow.db.protected_session().await.unwrap();
    let effect = db
        .query_one(
            "SELECT attempts,first_handed_at IS NULL,output,evidence FROM flow_effects WHERE run_id=$1",
            &[&first],
        )
        .await
        .unwrap();
    assert_eq!(
        (effect.get::<_, i16>(0), effect.get::<_, bool>(1)),
        (0, true)
    );
    assert_eq!(effect.get::<_, Value>(2), json!({"status":"conflict"}));
    assert_eq!(effect.get::<_, Value>(3), json!({"recordChanged":true}));
    // Nothing was sent, so a new filing for the same case can use the key.
    owner.moved.store(false, Ordering::SeqCst);
    let (second, status) = file(&flow, &caller, "second").await;
    assert_eq!(status.outcome.as_deref(), Some("opened"));
    let changes = owner.changes.lock().unwrap().clone();
    assert_eq!(
        changes.iter().map(|(run, _)| *run).collect::<Vec<_>>(),
        [second]
    );
}

#[tokio::test]
async fn a_changed_record_without_a_path_stops_the_run_and_says_why() {
    let owner = Arc::new(Shelf::default());
    owner.moved.store(true, Ordering::SeqCst);
    let (flow, caller, _dir) = fixture(&owner, project(None, &["committed"])).await;
    let (_, status) = file(&flow, &caller, "first").await;
    assert_eq!(status.outcome, None);
    assert_eq!(status.reason.as_deref(), Some("condition-refused"));
    assert!(owner.changes.lock().unwrap().is_empty());
}

/// Two arms open two shelves at once. Each has a path for a held key.
fn both_arms() -> registry_flow_core::Index<Vec<u8>> {
    const STOCK: &str = "contracts/providers/breg.stock.json";
    let mut files = project(Some("serial"), &["committed", "conflict"]);
    let mut book: Value = serde_json::from_slice(&files[STOCK]).unwrap();
    book["requests"]["order"]["fields"]["other"] =
        book["requests"]["order"]["fields"]["serial"].clone();
    let mut first = book["operations"]["action"][0].take();
    first["settings"]["projection"] = json!("serial");
    let mut second = first.clone();
    second["settings"]["projection"] = json!("other");
    second["origins"]["serial"]["field"] = json!("other");
    book["operations"]["action"] = json!([first, second]);
    files.insert(STOCK.into(), serde_json::to_vec(&book).unwrap());
    let arm = |id: &str, field: &str| {
        let path = |code: &str| {
            format!(
                r#"<sequenceFlow id="{id}_{code}" sourceRef="{id}_result" targetRef="{id}_seen">
                <conditionExpression xsi:type="bpmn:tFormalExpression">{id}.status = "{code}"</conditionExpression>
                </sequenceFlow>"#
            )
        };
        format!(
            r#"<serviceTask id="{id}"><extensionElements><flow:call ref="book.action" action="open" projection="{field}">
              <flow:input name="serial" from="start.{field}"/></flow:call></extensionElements></serviceTask>
            <exclusiveGateway id="{id}_result"/><exclusiveGateway id="{id}_seen" gatewayDirection="Converging"/>
            <sequenceFlow id="{id}_in" sourceRef="fork" targetRef="{id}"/>
            <sequenceFlow id="{id}_after" sourceRef="{id}" targetRef="{id}_result"/>{}{}
            <sequenceFlow id="{id}_out" sourceRef="{id}_seen" targetRef="join"/>"#,
            path("committed"),
            path("conflict")
        )
    };
    let process = std::str::from_utf8(&files["processes/put.bpmn"]).unwrap();
    let start = process.find(r#"<serviceTask id="open""#).unwrap();
    let end = process.find("</process>").unwrap();
    let process = format!(
        r#"{}<parallelGateway id="fork"/><parallelGateway id="join"/><endEvent id="done"/>{}{}
        <sequenceFlow id="entry" sourceRef="start" targetRef="fork"/>
        <sequenceFlow id="finish" sourceRef="join" targetRef="done"/>{}"#,
        &process[..start],
        arm("left", "serial"),
        arm("right", "other"),
        &process[end..]
    );
    files.insert("processes/put.bpmn".into(), process.into_bytes());
    files
}

#[tokio::test]
async fn two_runs_with_crossed_keys_never_wait_for_each_other() {
    let owner = Arc::new(Shelf::default());
    let (flow, caller, _dir) = fixture(&owner, both_arms()).await;
    // Hold each run after every key it takes, so both hold one at a time.
    flow.db
        .protected_session()
        .await
        .unwrap()
        .batch_execute(
            "CREATE FUNCTION slow_key() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN PERFORM pg_sleep(0.5); RETURN NULL; END $$;
             CREATE TRIGGER slow_key AFTER INSERT ON flow_business_identities
             FOR EACH ROW EXECUTE FUNCTION slow_key()",
        )
        .await
        .unwrap();
    let mut runs = Vec::new();
    for (key, serial, other) in [("one", "R-1", "R-2"), ("two", "R-2", "R-1")] {
        let filing = json!({"serial":serial,"other":other});
        let admitted = flow.admit(&caller, "put", key, filing, None).await;
        runs.push(admitted.unwrap().run);
    }
    let (first, second) = tokio::join!(
        step(&flow, runs[0], 1, false),
        step(&flow, runs[1], 1, false)
    );
    assert!(matches!((first, second), (Turn::Continue, Turn::Continue)));
    for run in &runs {
        let status = drive(&flow, &caller, *run, 2).await;
        assert_eq!(status.outcome.as_deref(), Some("done"));
    }
    // One run got both keys. The other took its conflict path twice.
    let changes = owner.changes.lock().unwrap().clone();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0].0, changes[1].0);
}

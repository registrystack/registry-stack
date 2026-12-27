// SPDX-License-Identifier: Apache-2.0
//! Controlled connector and processor for a single, person-authorised selection.
//! The processor only recognises the exact synthetic bytes in the test. The
//! connector and staff application share a process, separate from the worker.
use crate::{
    document_draft::{DocumentDraft, Opened},
    sha256, support,
    worker_cli::{cli, serve, status_until, Process},
};
use axum::{
    extract::{Query, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use registry_coordinator::{runtime::RuntimeConfig, store::Store};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Weak,
    },
    time::Duration,
};
use tokio::sync::Notify;
use uuid::Uuid;
use wiremock::{
    matchers::{body_bytes, method, path},
    Mock, MockServer, ResponseTemplate,
};

pub struct Suggestion {
    pub job: String,
    pub value: String,
    selected: Opened,
}

impl Suggestion {
    pub async fn confirm(&self, draft: &DocumentDraft) -> (u16, Value) {
        draft.save(&self.selected, &self.value).await
    }

    pub async fn current(&self, draft: &DocumentDraft) -> bool {
        draft.open().await == self.selected
    }
}

struct Selection {
    job: String,
    draft: Weak<DocumentDraft>,
    selected: Opened,
    processor: String,
    receipt: PathBuf,
    interrupt: bool,
    committed: Notify,
    attempts: AtomicUsize,
}

async fn submit(
    State(app): State<Arc<Selection>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert!(
        body == json!({"jobId":app.job}),
        "only the selected reference leaves the worker"
    );
    let request = sha256(headers["idempotency-key"].as_bytes());
    app.attempts.fetch_add(1, Ordering::SeqCst);
    if let Err(error) = fs::File::create_new(&app.receipt) {
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        // Reconcile from the connector's receipt, even if the processor no
        // longer remembers duplicate requests. An unresolved send must hold.
        let saved: Value = serde_json::from_slice(&fs::read(&app.receipt).unwrap()).unwrap();
        assert!(saved["request"] == request && saved["job"] == app.job);
        assert!(saved["execution"].is_string());
    } else {
        let file = app
            .draft
            .upgrade()
            .unwrap()
            .file_for(&app.selected)
            .await
            .unwrap();
        let response = registry_platform_httputil::reqwest_client()
            .post(format!("{}/extract", app.processor))
            .body(file)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let answer: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        let record = json!({"request":request,"job":app.job,"execution":answer["execution"]});
        support::private_file(&app.receipt, &serde_json::to_vec(&record).unwrap());
        if app.interrupt {
            app.committed.notify_one();
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }
    Json(body)
}

async fn read_processor(app: &Selection, path: &str) -> Value {
    let saved: Value = serde_json::from_slice(&fs::read(&app.receipt).unwrap()).unwrap();
    let id = saved["execution"].as_str().unwrap();
    let response = registry_platform_httputil::reqwest_client()
        .get(format!("{}/{path}/{id}", app.processor))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert!(body["execution"] == id);
    body
}

async fn status(
    State(app): State<Arc<Selection>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Json<Value> {
    assert!(query.len() == 1 && query["id"] == app.job);
    let current = app.draft.upgrade().unwrap().open().await == app.selected;
    let state = if current {
        let report = read_processor(&app, "status").await;
        assert!(report["state"] == "ready");
        "ready"
    } else {
        "replaced"
    };
    Json(json!({"jobId":app.job,"state":state}))
}

pub async fn suggest(
    draft: &Arc<DocumentDraft>,
    selected: &Opened,
    expected_file: &[u8],
    value: &str,
    interrupt: bool,
) -> Suggestion {
    let root = tempfile::tempdir().unwrap();
    let job = Uuid::new_v4().to_string();
    let execution = Uuid::new_v4().to_string();
    let processor = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/extract"))
        .and(body_bytes(expected_file.to_vec()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"execution":execution})))
        .expect(1)
        .mount(&processor)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/status/{execution}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"execution":execution,"state":"ready"})),
        )
        .expect(1)
        .mount(&processor)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/results/{execution}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"execution":execution,"label":value})),
        )
        .expect(1)
        .mount(&processor)
        .await;
    let app = Arc::new(Selection {
        job: job.clone(),
        draft: Arc::downgrade(draft),
        selected: selected.clone(),
        processor: processor.uri(),
        receipt: root.path().join("receipt.json"),
        interrupt,
        committed: Notify::new(),
        attempts: AtomicUsize::new(0),
    });
    let (endpoint, connector) = serve(
        Router::new()
            .route("/jobs", post(submit))
            .route("/jobs/status", get(status))
            .with_state(app.clone()),
    )
    .await;

    let project = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/document-suggestions")
        .canonicalize()
        .unwrap();
    let config = root.path().canonicalize().unwrap().join("runtime.yaml");
    let runtime_source = project.join("runtime.yaml");
    let runtime_bytes = fs::read(&runtime_source)
        .unwrap_or_else(|error| panic!("read document-suggestions runtime.yaml: {error}"));
    let mut file: Value = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(&runtime_bytes)
        .unwrap_or_else(|error| panic!("scan document-suggestions runtime.yaml: {error}"))
        .expect("document-suggestions runtime.yaml is empty")
        .to_json_value();
    file["namespace"] = json!(format!("coordinator_{}", Uuid::new_v4().simple()));
    file["connections"]["documents"]["baseUrl"] = json!(format!("{endpoint}/"));
    support::private_file(&config, serde_norway::to_string(&file).unwrap().as_bytes());
    let runtime = RuntimeConfig::load(&config).unwrap();
    let input = root.path().join("input.json");
    let key = root.path().join("key");
    support::private_file(&input, &serde_json::to_vec(&json!({"jobId":job})).unwrap());
    support::private_file(&key, job.as_bytes());
    cli(&config, &["init-db"]);
    let run = cli(
        &config,
        &[
            "start",
            "--project",
            project.to_str().unwrap(),
            "--input",
            input.to_str().unwrap(),
            "--producer",
            "intake",
            "--key-file",
            key.to_str().unwrap(),
        ],
    )["runId"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut worker = Process::worker(&config);
    if interrupt {
        tokio::time::timeout(Duration::from_secs(60), app.committed.notified())
            .await
            .expect("processor committed before the lost reply");
        worker.terminate();
        worker = Process::worker(&config);
        let held = status_until(&config, &run, "attention").await;
        assert_eq!(held["uncertain"], true);
        cli(&config, &["retry-same", "--run", &run]);
    }
    let complete = status_until(&config, &run, "finished").await;
    assert_eq!(complete["outcome"], "ready-to-compare");
    worker.terminate();
    connector.abort();
    assert_eq!(
        app.attempts.load(Ordering::SeqCst),
        if interrupt { 2 } else { 1 }
    );
    let url = runtime.database_url().unwrap();
    let store = Store::connect(&url, &runtime.namespace).await.unwrap();
    let inspection = store
        .inspect(run.parse().unwrap(), &runtime.binding_digest().unwrap())
        .await
        .unwrap();
    for report in [
        serde_json::to_string(&inspection).unwrap(),
        complete.to_string(),
    ] {
        for private in [
            value,
            &execution,
            &selected.sha256,
            &selected.proposal_id,
            std::str::from_utf8(expected_file).unwrap(),
        ] {
            assert!(
                !report.contains(private),
                "private document material in run details"
            );
        }
    }
    drop(store);
    let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    let task = tokio::spawn(connection);
    admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", runtime.namespace))
        .await
        .unwrap();
    task.abort();

    // The staff application fetches the suggestion outside Coordinator.
    assert!(draft.open().await == *selected);
    let result = read_processor(&app, "results").await;
    processor.verify().await;
    Suggestion {
        job,
        value: result["label"].as_str().unwrap().to_owned(),
        selected: selected.clone(),
    }
}

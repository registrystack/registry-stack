// SPDX-License-Identifier: Apache-2.0
//! A start after a restore, as `registry-compact --restore-hold` makes it. It
//! places the restore hold before it listens, and nothing goes out until a
//! person has released that hold.
use super::*;
use registry_coordinator::{service::StartupInputs, store::Actor, CoordinatorError};
use registry_platform_audit::AuditProfile;
use registry_platform_crypto::{
    delivery_signature::{sign, DeliveryKey, DeliveryKeys},
    mac::hmac_sha256,
};
use registry_platform_testing::CapturedDiagnosticLogs;
use registry_review_protocol::REVIEW_COMPLETIONS_PATH;
use std::io::Write;
use tokio::{sync::oneshot, task::JoinHandle};
use tracing::instrument::WithSubscriber;

const HOLD: &str = "The restore hold stands in the database.";
const STOOD: &str = "The restore hold stood before this start";
const NEW_CASES: &str = "The hold on new cases stands in the database.";
const ELSEWHERE: &str = "The last command was sent from another database.";
const PLACED: &str = "restore-hold-at-start";
/// Longer than an ordinary process takes to claim what is due.
const LONGER_THAN_A_CLAIM: Duration = Duration::from_secs(2);

/// One held start inside this process.
struct Held {
    stop: oneshot::Sender<()>,
    served: JoinHandle<Result<(), CoordinatorError>>,
    logs: CapturedDiagnosticLogs,
}

impl Held {
    fn start(file: &File) -> Self {
        let posture = registry_platform_config::declared_from(None, None).unwrap();
        let inputs = StartupInputs::load(&file.path, posture).unwrap();
        assert!(!inputs.sending_held());
        let inputs = inputs.without_sending();
        assert!(inputs.sending_held());
        let (stop, stopped) = oneshot::channel();
        let logs = CapturedDiagnosticLogs::default();
        let serving = inputs.serve_until(async move {
            let _ = stopped.await;
        });
        Self {
            stop,
            served: tokio::spawn(serving.with_subscriber(logs.subscriber())),
            logs,
        }
    }

    async fn serving(file: &File) -> Self {
        let held = Self::start(file);
        held.await_serving().await;
        held
    }

    async fn await_serving(&self) {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !self.logs.text().contains("serving Registry Coordinator") {
                assert!(!self.served.is_finished(), "{}", self.logs.text());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the held start serves");
    }

    /// Why it ended without serving.
    async fn refused(self) -> CoordinatorError {
        let ended = tokio::time::timeout(Duration::from_secs(20), self.served);
        let refusal = ended.await.unwrap().unwrap().unwrap_err();
        assert!(!self.logs.text().contains("serving Registry Coordinator"));
        refusal
    }

    /// Everything it wrote to its log.
    async fn stop(self) -> String {
        self.stop.send(()).unwrap();
        self.served.await.unwrap().unwrap();
        self.logs.text()
    }
}

/// The level and the message of each line.
fn said(log: &str) -> Vec<(String, String)> {
    log.lines()
        .map(|line| {
            let line: Value = serde_json::from_str(line).unwrap();
            let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
            (text(&line["level"]), text(&line["fields"]["message"]))
        })
        .collect()
}

fn position(said: &[(String, String)], start: &str) -> usize {
    said.iter()
        .position(|(_, message)| message.starts_with(start))
        .unwrap_or_else(|| panic!("nothing starts with {start:?}: {said:#?}"))
}

fn operator() -> Actor {
    Actor {
        issuer: "urn:example:issuer".into(),
        subject: "operator".into(),
        client_id: "operator".into(),
        operator: true,
    }
}

/// What a person states with each step of the recovery.
fn stated() -> Value {
    json!({"reasonCode": "database-restore", "operatorReference": "RESTORE-1"})
}

/// The same, with the statement that this history is complete.
fn attested(history: &str) -> Value {
    let mut body = stated();
    body[history] = json!(true);
    body["priorDeploymentFenced"] = json!(true);
    body
}

/// How the audit journal of this fixture names the identity of a held start.
fn held_start_reference() -> String {
    let actor = "urn:registrystack:coordinator:held-start";
    let mut identity = b"registry-coordinator/commitment/v1".to_vec();
    for part in ["owner", "two-flow-test", actor, "held-start", "held-start"] {
        identity.extend((part.len() as u64).to_be_bytes());
        identity.extend(part.as_bytes());
    }
    let owner = hex::encode(hmac_sha256(&[82; 32], &identity));
    AuditProfile::production_from_secret_bytes(vec![83; 32].into())
        .unwrap()
        .key_hasher()
        .audit_reference_hash("actor-v1", "two-flow-test", &owner)
        .unwrap()
}

impl Site {
    /// Serve the metrics of every file that is written from now on.
    fn metrics(&mut self) -> String {
        let address = format!("127.0.0.1:{}", next_service_port());
        self.f.doc["deployment"]["metricsListener"] = json!({"bind": address});
        format!("http://{address}")
    }

    /// Wait until `count` sessions of the service wait for a lock.
    async fn await_waiting(&self, count: i64) {
        let (watch, connection) = tokio_postgres::connect(&self.f.database, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        tokio::time::timeout(Duration::from_secs(20), async {
            let waiting =
                "SELECT count(*) FROM pg_stat_activity WHERE usename=$1 AND wait_event_type='Lock'";
            while watch
                .query_one(waiting, &[&self.f.role])
                .await
                .unwrap()
                .get::<_, i64>(0)
                < count
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the starts wait for the control row");
    }

    async fn sql(&self, sql: &str) {
        let sql = sql.replace("{schema}", &self.f.namespace);
        self.f.admin.batch_execute(&sql).await.unwrap();
    }

    async fn rows(&self, select: &str) -> Value {
        let select = select.replace("{schema}", &self.f.namespace);
        self.f.admin.query_one(&select, &[]).await.unwrap().get(0)
    }

    /// The restore hold and the admission hold.
    async fn holds(&self) -> Value {
        self.rows("SELECT jsonb_build_array(restore_hold,admissions_hold) FROM {schema}.control")
            .await
    }

    async fn jobs(&self) -> Value {
        self.rows("SELECT jsonb_agg(to_jsonb(j) ORDER BY j.run_id,j.step) FROM {schema}.jobs j")
            .await
    }

    /// Everything a hold writes, each row with the version that PostgreSQL gave
    /// it, so that a second write of the same values shows too.
    async fn written(&self) -> Value {
        self.rows(
            "SELECT jsonb_build_object(
                'control',(SELECT jsonb_agg(to_jsonb(c)||jsonb_build_object('version',c.xmin::text)) FROM {schema}.control c),
                'runs',(SELECT jsonb_agg(to_jsonb(r)||jsonb_build_object('version',r.xmin::text) ORDER BY r.run_id) FROM {schema}.runs r),
                'history',(SELECT jsonb_agg(to_jsonb(h) ORDER BY to_jsonb(h)::text) FROM {schema}.run_history h))",
        )
        .await
    }

    fn journal(&self, name: &str) -> PathBuf {
        self.f.root_path.join(format!("{name}-audit.jsonl"))
    }

    /// What the journal of `file` says about a hold that a start placed.
    fn placed(&self, name: &str) -> Vec<Value> {
        fs::read_to_string(self.journal(name))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap()["record"].take())
            .filter(|record| record["action"] == PLACED)
            .collect()
    }

    /// The newest saved send of this run came from another database.
    async fn sent_elsewhere(&self, run: Uuid) {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use registry_platform_crypto::sealed_value::{seal, Context};
        let record = json!({"version": 1, "firstSentAt": Utc::now(), "database": "another one"});
        let context = Context {
            domain: "registry-coordinator/state/v1",
            scope: &["two-flow-test", &run.to_string(), "sent", "create"],
            key_version: 1,
        };
        let sealed = seal(&[81; 32], &context, &serde_json::to_vec(&record).unwrap()).unwrap();
        let sealed = json!({"sealedCoordinatorV1": STANDARD.encode(sealed)});
        self.sql(&format!(
            "UPDATE {{schema}}.jobs SET sent='{sealed}' WHERE run_id='{run}'"
        ))
        .await;
    }

    async fn post(&self, origin: &str, path: &str, client: &str, body: Value) -> (u16, Value) {
        let token = self.f.token(client, client, "coordinator:operate");
        let request = self.http.post(format!("{origin}/v1/{path}"));
        let response = request.bearer_auth(token).json(&body).send().await.unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    }
}

/// A backup with a step, a retry and a timer that are all due.
struct Due {
    site: Site,
    file: File,
    metrics: String,
    step: Uuid,
    retry: Uuid,
    timer: Uuid,
}

impl Due {
    async fn restored() -> Self {
        let mut site = Site::start().await;
        let outside = site.service.uri();
        for connection in ["applications", "notices"] {
            let connection = &mut site.f.doc["connections"][connection];
            connection["baseUrl"] = json!(outside);
            connection["authorization"]["tokenEndpoint"] = json!(format!("{outside}/token"));
        }
        let metrics = site.metrics();
        let delayed = site.f.pin(&site.f.delayed_project, "delayed");
        let mut file = site.file("restored");
        (file.path, file.runtime, file.workflows) = site
            .f
            .runtime("restored.yaml", json!([site.pin.clone(), delayed]));
        local_cli(&file.path, "apply", true);

        let bills = site.admit(&file, 2).await;
        let (origin, router) = serve_runtime(&file.runtime, &file.workflows).await;
        let (status, body) = start_run(
            &site.http,
            &origin,
            &site
                .f
                .token("producer-wide", "owner-wide", "coordinator:start"),
            &Uuid::new_v4().to_string(),
            DELAYED,
            json!({"applicationId": Uuid::new_v4(), "sendAfter": Utc::now().to_rfc3339()}),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        router.abort();
        let _ = router.await;
        // Its attempt ended before a request was saved. The test of a repeated
        // read has the attempt that ended after it.
        site.sql(&format!(
            "UPDATE {{schema}}.jobs SET attempt=1 WHERE run_id='{}'",
            bills[1]
        ))
        .await;
        // Only new runs were held when the backup was taken.
        site.sql("UPDATE {schema}.control SET admissions_hold=true")
            .await;
        Self {
            site,
            file,
            metrics,
            step: bills[0],
            retry: bills[1],
            timer: Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap(),
        }
    }

    /// How often the outside service was asked for something else than a token.
    async fn asked(&self) -> Vec<String> {
        let requests = self.site.service.received_requests().await.unwrap();
        let mut paths: Vec<_> = requests
            .iter()
            .map(|request| request.url.path().to_owned())
            .filter(|path| path != "/token")
            .collect();
        paths.sort();
        paths
    }

    async fn reads(&self) -> usize {
        let asked = self.asked().await;
        let reads = asked.iter().filter(|path| path.starts_with("/v1/records/"));
        reads.count()
    }
}

#[tokio::test]
async fn a_held_start_places_the_restore_hold_and_nothing_due_goes_out() {
    let due = Due::restored().await;
    let site = &due.site;
    assert_eq!(site.holds().await, json!([false, true]));
    let before = site.jobs().await;

    let held = Held::serving(&due.file).await;
    assert_eq!(site.holds().await, json!([true, true]));
    let metrics = scrape_metrics(&site.http, &due.metrics).await;
    for series in [
        "coordinator_sending_held 1",
        "coordinator_hold_active{hold=\"restore\"} 1",
        "coordinator_runs_restore_review_required 3",
    ] {
        assert!(metrics.lines().any(|line| line == series), "{metrics}");
    }
    tokio::time::sleep(LONGER_THAN_A_CLAIM).await;
    assert_eq!(site.jobs().await, before);
    assert!(site.service.received_requests().await.unwrap().is_empty());

    let (status, body) = site.start_case(&due.file.origin).await;
    assert_eq!(
        (status, &body["code"]),
        (409, &json!("admission.recovery-only"))
    );
    let event = format!("events/{BILLS}/any");
    let (status, body) = site
        .post(&due.file.origin, &event, "operator", json!({}))
        .await;
    assert_eq!(
        (status, &body["code"]),
        (409, &json!("admission.recovery-only"))
    );
    held.stop().await;

    let journal = site.placed("restored");
    assert_eq!(journal.len(), 2, "{journal:?}");
    assert_eq!(journal[0]["reasonCode"], "database-restore");
    assert_eq!(journal[0]["actorRef"], json!(held_start_reference()));
    assert!(journal[0].get("operatorReference").is_none());
    assert_eq!(journal[1]["outcome"], "accepted");
    due.site.stop().await;
}

#[tokio::test]
async fn each_thing_goes_out_once_after_a_person_released_the_hold() {
    let due = Due::restored().await;
    let (site, origin) = (&due.site, &due.file.origin);
    let person = "deployment-operator";

    let held = Held::serving(&due.file).await;
    let refused = site
        .post(origin, "release-restore-hold", person, stated())
        .await;
    assert_eq!(refused.1["code"], "restore.unresolved");
    held.stop().await;

    // Without the option the hold still stands, and the log says so first.
    let ordinary = Process::serving(&due.file, &[]).await;
    let told = said(&ordinary.seen.join("\n"));
    let first = told.iter().find(|(level, _)| level == "WARN").unwrap();
    assert!(first.1.starts_with(HOLD), "{told:#?}");
    tokio::time::sleep(LONGER_THAN_A_CLAIM).await;
    assert!(due.asked().await.is_empty());
    assert_eq!(site.holds().await, json!([true, true]));
    for (path, body) in [
        (
            "complete-execution-recovery",
            attested("executionHistoryComplete"),
        ),
        ("release-restore-hold", stated()),
        (
            "release-admission-hold",
            attested("admissionHistoryComplete"),
        ),
    ] {
        let (status, body) = site.post(origin, path, person, body).await;
        assert_eq!(status, 200, "{path}: {body}");
    }
    ordinary.stop().await;
    assert!(due.asked().await.is_empty());

    let ordinary = Process::serving(&due.file, &[]).await;
    assert!(!ordinary.seen.iter().any(|line| line.contains(HOLD)));
    assert_eq!(site.holds().await, json!([false, false]));
    for run in [due.step, due.retry, due.timer] {
        let path = format!("runs/{run}/retry-same");
        let (status, body) = site.post(origin, &path, "operator", stated()).await;
        assert_eq!(status, 200, "{body}");
    }
    site.await_finished(&[due.step, due.retry]).await;
    tokio::time::sleep(LONGER_THAN_A_CLAIM).await;
    let asked = due.asked().await;
    assert_eq!(asked[..2], ["/bills", "/bills"], "{asked:?}");
    assert!(
        asked[2].starts_with("/v1/records/applications"),
        "{asked:?}"
    );
    assert_eq!(asked.len(), 3, "{asked:?}");
    ordinary.stop().await;

    // Why a person releases it only after a start without the option.
    Held::serving(&due.file).await.stop().await;
    assert_eq!(site.holds().await, json!([true, true]));
    due.site.stop().await;
}

/// A read that failed before the backup has its request saved, so nobody has to
/// repeat it by hand. It waits for the release like everything else.
#[tokio::test]
async fn a_case_that_was_repeating_a_read_goes_on_by_itself_after_the_release() {
    let due = Due::restored().await;
    let (site, origin) = (&due.site, &due.file.origin);
    let away = Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .with_priority(1)
        .mount_as_scoped(&site.service)
        .await;
    let ordinary = Process::serving(&due.file, &[]).await;
    site.await_finished(&[due.step, due.retry]).await;
    let failed = format!(
        "SELECT to_jsonb(count(*)) FROM {{schema}}.jobs WHERE run_id='{}' AND state='pending' AND attempt>0 AND command IS NOT NULL",
        due.timer
    );
    tokio::time::timeout(Duration::from_secs(20), async {
        while site.rows(&failed).await != 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the read failed once");
    ordinary.stop().await;
    drop(away);
    let before = due.reads().await;
    assert!(before > 0);
    site.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'")
        .await;

    let person = "deployment-operator";
    let held = Held::serving(&due.file).await;
    let reviewed = attested("executionHistoryComplete");
    let (status, body) = site
        .post(origin, "complete-execution-recovery", person, reviewed)
        .await;
    assert_eq!(status, 200, "{body}");
    held.stop().await;

    // No case waits for its review now, so the hold alone keeps an ordinary
    // process from taking the read.
    let waiting = site.jobs().await;
    let ordinary = Process::serving(&due.file, &[]).await;
    tokio::time::sleep(LONGER_THAN_A_CLAIM).await;
    ordinary.stop().await;
    assert_eq!(site.jobs().await, waiting);

    let held = Held::serving(&due.file).await;
    let (status, body) = site
        .post(origin, "release-restore-hold", person, stated())
        .await;
    assert_eq!(status, 200, "{body}");
    tokio::time::sleep(LONGER_THAN_A_CLAIM).await;
    held.stop().await;
    assert_eq!(due.reads().await, before);

    let ordinary = Process::serving(&due.file, &[]).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        while due.reads().await == before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the read goes on without a person");
    ordinary.stop().await;
    assert_eq!(bills(&site.service).await, 2);
    due.site.stop().await;
}

/// Casework counts every `2xx` as delivered. The event only says that a result
/// can be read, so a held start takes it, and a forged one stays out.
#[tokio::test]
async fn a_held_start_takes_the_event_of_a_review_result() {
    let mut site = Site::start().await;
    let key = [0xa7; 32];
    private(&site.f.root_path.join("completion-key"), &key);
    let authorization = site.f.doc["connections"]["payments"]["authorization"].clone();
    site.f.doc["connections"]["review"] = json!({
        "type": "casework-review-producer",
        "baseUrl": site.service.uri(),
        "profile": "coordinator-producer",
        "producer": "coordinator",
        "authorization": authorization,
        "completion": {
            "recipientBinding": "coordinator-v1",
            "hmacSha256KeyRef": "secret:file/completion-key",
        },
        "resultCheckSeconds": 900,
    });
    let file = site.file("restored");
    local_cli(&file.path, "apply", true);
    let held = Held::serving(&file).await;
    for (key, status) in [(key, 204), ([0x31; 32], 401)] {
        let event = Uuid::new_v4().to_string();
        let body = json!({
            "type": "review.completed",
            "eventId": event,
            "requestId": Uuid::new_v4(),
            "resultId": Uuid::new_v4(),
            "completedAt": Utc::now().to_rfc3339(),
        })
        .to_string();
        let sent = u64::try_from(Utc::now().timestamp()).unwrap();
        let keys = DeliveryKeys::new(DeliveryKey::new(&key).unwrap(), None).unwrap();
        let signature = sign(&keys, &event, sent, body.as_bytes()).unwrap();
        let answer = site
            .http
            .post(format!("{}{REVIEW_COMPLETIONS_PATH}", file.origin))
            .header("registry-recipient-binding", "coordinator-v1")
            .header("content-type", "application/json")
            .header("webhook-id", event)
            .header("webhook-timestamp", sent)
            .header("webhook-signature", signature)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), status);
    }
    held.stop().await;
    assert!(site.service.received_requests().await.unwrap().is_empty());
    site.stop().await;
}

/// While everything is held, a person can end a case in doubt after a look at
/// the receiver. Nobody can repeat it. Neither sends anything.
#[tokio::test]
async fn a_held_start_lets_a_person_end_a_case_in_doubt_and_repeat_none() {
    let mut site = Site::start().await;
    let file = site.file("restored");
    local_cli(&file.path, "apply", true);
    let lost = Mock::given(method("POST"))
        .and(path("/bills"))
        .respond_with(ResponseTemplate::new(504))
        .with_priority(1)
        .mount_as_scoped(&site.service)
        .await;
    let run = site.admit(&file, 1).await[0];
    let ordinary = Process::serving(&file, &[]).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        while site.jobs().await[0]["state"] != "unknown" {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the command is in doubt");
    ordinary.stop().await;
    drop(lost);
    assert_eq!(bills(&site.service).await, 1);

    let held = Held::serving(&file).await;
    let job = site.jobs().await[0].take();
    let looked = json!({"reasonCode": "receiver-recovered", "operatorReference": "LOOK-1"});
    let retry = format!("runs/{run}/retry-same");
    let (status, body) = site
        .post(&file.origin, &retry, "operator", looked.clone())
        .await;
    assert_eq!((status, &body["code"]), (409, &json!("retry.refused")));
    let mut ended = looked;
    ended["expected"] = json!({
        "step": "create",
        "generation": job["generation"],
        "attempt": job["attempt"],
        "held": false,
        "checked": "receiver",
    });
    let cancel = format!("runs/{run}/cancel");
    let (status, body) = site.post(&file.origin, &cancel, "operator", ended).await;
    assert_eq!(
        (status, &body["state"]),
        (200, &json!("cancelled-after-effect")),
        "{body}"
    );
    tokio::time::sleep(LONGER_THAN_A_CLAIM).await;
    assert_eq!(bills(&site.service).await, 1);
    assert_eq!(site.holds().await, json!([true, true]));
    held.stop().await;
    site.stop().await;
}

/// The hold that stands keeps its actor, its reason, its time and every review,
/// also when a person placed it or already ended the reviews.
#[tokio::test]
async fn a_held_start_leaves_a_hold_that_stands_as_it_is() {
    for by_a_person in [false, true] {
        let mut site = Site::start().await;
        let file = site.file("restored");
        local_cli(&file.path, "apply", true);
        site.admit(&file, 2).await;
        if by_a_person {
            let store = deployment::open(&file.runtime, false).await.unwrap();
            let reason = attested_reason(CoordinatorReasonCode::Incident, "INCIDENT-7");
            store.set_restore_hold(&operator(), &reason).await.unwrap();
        } else {
            Held::serving(&file).await.stop().await;
        }
        assert_eq!(site.holds().await, json!([true, true]));
        let entries = if by_a_person { 0 } else { 2 };
        assert_eq!(site.placed("restored").len(), entries);
        let first = site.written().await;
        // A backup can hold a hold whose reviews had ended. A person has to
        // place it again, so the log asks for that.
        let told = said(&Held::serving(&file).await.stop().await);
        let [hold, stood] = [HOLD, STOOD].map(|start| position(&told, start));
        assert_eq!((told[stood].0.as_str(), hold < stood), ("WARN", true));
        assert_eq!(site.written().await, first);

        let store = deployment::open(&file.runtime, false).await.unwrap();
        let reason = attested_reason(CoordinatorReasonCode::DatabaseRestore, "RESTORE-1");
        store
            .complete_execution_recovery(&operator(), &reason, true, true)
            .await
            .unwrap();
        drop(store);
        let reviewed = site.written().await;
        assert_ne!(reviewed, first);
        Held::serving(&file).await.stop().await;
        assert_eq!(site.written().await, reviewed);
        assert_eq!(site.placed("restored").len(), entries);
        site.stop().await;
    }
}

#[tokio::test]
async fn of_two_held_starts_at_the_same_moment_one_places_the_hold() {
    let mut site = Site::start().await;
    let files = [site.file("one"), site.file("two")];
    local_cli(&files[0].path, "apply", true);
    let runs = site.admit(&files[0], 2).await;
    // Both have seen no hold and wait for the same row.
    site.sql("BEGIN; SELECT id FROM {schema}.control WHERE id FOR UPDATE")
        .await;
    let held = files.each_ref().map(Held::start);
    site.await_waiting(2).await;
    site.sql("COMMIT").await;
    for held in held {
        held.await_serving().await;
        held.stop().await;
    }

    assert_eq!(site.holds().await, json!([true, true]));
    let told = "SELECT to_jsonb(count(*)) FROM {schema}.run_history WHERE kind='held'";
    assert_eq!(site.rows(told).await, json!(runs.len()));
    let mut outcomes = ["one", "two"].map(|name| {
        let journal = site.placed(name);
        assert_eq!(journal.len(), 2, "{journal:?}");
        journal[1]["outcome"].as_str().unwrap().to_owned()
    });
    outcomes.sort();
    assert_eq!(outcomes, ["accepted", "unchanged"]);
    site.stop().await;
}

#[tokio::test]
async fn a_hold_that_cannot_be_placed_opens_no_listener() {
    let mut site = Site::start().await;
    let file = site.file("restored");
    local_cli(&file.path, "apply", true);
    site.sql(
        "CREATE FUNCTION {schema}.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic'; END $$;
         CREATE TRIGGER refuse BEFORE UPDATE ON {schema}.control FOR EACH ROW EXECUTE FUNCTION {schema}.refuse()",
    )
    .await;
    // A start that listened first would stop at this port instead.
    let address = file.origin.trim_start_matches("http://");
    let taken = std::net::TcpListener::bind(address).unwrap();
    assert_refused(Held::start(&file).refused().await);
    assert_eq!(site.holds().await, json!([false, false]));
    assert_eq!(site.placed("restored")[1]["outcome"], "unknown");
    drop(taken);
    site.stop().await;
}

fn assert_refused(refusal: CoordinatorError) {
    assert!(
        refusal
            .message
            .starts_with("the restore hold could not be placed or recorded"),
        "{refusal}"
    );
    let action = refusal.suggested_action.unwrap();
    assert!(action.contains("not start it without the hold"), "{action}");
}

/// The journal refuses every entry after someone else wrote to its file. When it
/// refuses the first entry, nothing is held. When it refuses the last one, the
/// hold stands already. Coordinator does not start in either case.
#[tokio::test]
async fn a_held_start_whose_journal_refuses_opens_no_listener() {
    for (placed, wait) in [
        // The first look at the hold waits, before anything is written.
        (
            false,
            "LOCK TABLE {schema}.control IN ACCESS EXCLUSIVE MODE",
        ),
        // Only the change waits, after the first entry.
        (true, "SELECT id FROM {schema}.control WHERE id FOR UPDATE"),
    ] {
        let mut site = Site::start().await;
        let file = site.file("restored");
        local_cli(&file.path, "apply", true);
        // A start that listened first would stop at this port instead.
        let address = file.origin.trim_start_matches("http://");
        let taken = std::net::TcpListener::bind(address).unwrap();
        site.sql(&format!("BEGIN; {wait}")).await;
        let held = Held::start(&file);
        site.await_waiting(1).await;
        let journal = fs::OpenOptions::new()
            .append(true)
            .open(site.journal("restored"));
        journal.unwrap().write_all(b"{}\n").unwrap();
        site.sql("COMMIT").await;
        assert_refused(held.refused().await);
        assert_eq!(site.holds().await, json!([placed, placed]));
        assert_eq!(site.placed("restored").len(), usize::from(placed));
        drop(taken);
        site.stop().await;
    }
}

/// An ordinary process that still runs claims nothing more once the hold stands.
#[tokio::test]
async fn a_held_start_also_stops_an_ordinary_process_that_works() {
    let mut site = Site::start().await;
    let files = [site.file("ordinary"), site.file("restored")];
    local_cli(&files[0].path, "apply", true);
    let runs = site.admit(&files[0], 3).await;
    site.sql(&format!(
        "UPDATE {{schema}}.jobs SET next_attempt_at=clock_timestamp()+interval '1 hour' WHERE run_id<>'{}'",
        runs[0]
    ))
    .await;
    let ordinary = Process::serving(&files[0], &[]).await;
    site.await_finished(&runs[..1]).await;

    let held = Held::serving(&files[1]).await;
    site.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'")
        .await;
    let due = site.jobs().await;
    tokio::time::sleep(LONGER_THAN_A_CLAIM).await;
    assert_eq!(site.jobs().await, due);
    assert_eq!(bills(&site.service).await, 1);

    // A backup brings back what was erased after it, and that work does not wait.
    let erase = json!({"before": Utc::now(), "limit": 100});
    let person = "deployment-operator";
    let (status, body) = site
        .post(&files[1].origin, "retention", person, erase)
        .await;
    assert_eq!((status, body), (200, json!({"erased": 1})));
    held.stop().await;
    ordinary.stop().await;
    site.stop().await;
}

/// After the release of the restore hold, new cases stay out until a person has
/// shown the complete history. The log says why `/ready` still answers 503.
#[tokio::test]
async fn a_start_says_that_new_cases_are_still_held() {
    let mut site = Site::start().await;
    let file = site.file("restored");
    local_cli(&file.path, "apply", true);
    let runs = site.admit(&file, 1).await;
    site.sql("UPDATE {schema}.control SET admissions_hold=true")
        .await;
    let ordinary = Process::serving(&file, &[]).await;
    let told = said(&ordinary.seen.join("\n"));
    assert_eq!(told[position(&told, NEW_CASES)].0, "WARN");
    assert!(!told.iter().any(|(_, message)| message.starts_with(HOLD)));
    site.await_finished(&runs).await;
    let (status, body) = site.start_case(&file.origin).await;
    assert_eq!((status, &body["code"]), (409, &json!("admission.held")));
    let ready = site.http.get(format!("{}/ready", file.origin)).send().await;
    assert_eq!(ready.unwrap().status(), 503);
    ordinary.stop().await;
    site.stop().await;
}

#[tokio::test]
async fn only_a_held_start_places_the_hold() {
    let mut site = Site::start().await;
    let metrics = site.metrics();
    let file = site.file("restored");
    local_cli(&file.path, "apply", true);
    let before = site.written().await;
    for (options, sends_nothing) in [(&[][..], 0), (&["--recovery-only"], 1)] {
        let mut crashed = Process::serving(&file, options).await;
        crashed.child.kill().unwrap();
        crashed.child.wait().unwrap();
        let again = Process::serving(&file, options).await;
        assert!(!again.seen.iter().any(|line| line.contains(HOLD)));
        let gauge = format!("coordinator_sending_held {sends_nothing}");
        let metrics = scrape_metrics(&site.http, &metrics).await;
        assert!(metrics.lines().any(|line| line == gauge), "{metrics}");
        again.stop().await;
        assert_eq!(site.written().await, before, "{options:?}");
    }
    assert!(site.placed("restored").is_empty());
    site.stop().await;
}

/// The restored database names other connections, and its last command came from
/// another database. It comes up held, and the hold is what the log says first.
#[tokio::test]
async fn the_hold_is_the_main_message_after_a_restore() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let runs = site.admit(&applied, 1).await;
    site.sent_elsewhere(runs[0]).await;

    let held = Held::serving(&other).await;
    assert_eq!(site.holds().await, json!([true, true]));
    tokio::time::sleep(LONGER_THAN_A_CLAIM).await;
    let told = said(&held.stop().await);
    let [hold, elsewhere, settings] =
        [HOLD, ELSEWHERE, WARNING].map(|start| position(&told, start));
    let first = told.iter().position(|(level, _)| level == "WARN");
    assert_eq!(first, Some(hold), "{told:#?}");
    assert!(hold < elsewhere && elsewhere < settings, "{told:#?}");
    assert_covered(&told[elsewhere]);
    assert_eq!(bills(&site.service).await + bills(&site.other).await, 0);

    // The same without the option, while the hold still stands.
    let ordinary = Process::serving(&applied, &[]).await;
    let told = said(&ordinary.seen.join("\n"));
    let [hold, elsewhere] = [HOLD, ELSEWHERE].map(|start| position(&told, start));
    assert_eq!((told[hold].0.as_str(), hold < elsewhere), ("WARN", true));
    assert_covered(&told[elsewhere]);
    ordinary.stop().await;
    site.stop().await;
}

/// It names no second problem and asks for nothing.
fn assert_covered((level, message): &(String, String)) {
    assert_eq!(level, "INFO", "{message}");
    assert!(message.contains("the restore hold covers it"), "{message}");
    assert!(!message.contains("stop Coordinator"), "{message}");
}

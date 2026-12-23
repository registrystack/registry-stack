//! A document store that accepts calls and never answers holds up the file
//! deletions, and nothing else.
use std::time::Duration;

use registry_platform_config::Posture;
use registry_platform_httputil::{client::StaticToken, PeerPolicy};

use super::maintenance_audit_regressions::{clock_project, due_clock};
use super::*;

/// Accept every connection and keep it open without an answer.
async fn store_that_never_answers() -> (DocumentStore, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((connection, _)) = listener.accept().await {
            open.push(connection);
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    let store = DocumentStore::new(
        format!("http://{address}/").parse().unwrap(),
        PeerPolicy::from_posture(Posture::Production),
        Arc::new(StaticToken::new("synthetic-casework-token").unwrap()),
        "case-files",
        serde_json::from_value(json!("casework")).unwrap(),
    )
    .unwrap();
    (store, calls)
}

async fn eventually(f: &Fixture, what: &str, sql: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !f.db.query_one(sql, &[]).await.unwrap().get::<_, bool>(0) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} while the document store does not answer"));
}

#[tokio::test]
async fn a_document_store_that_never_answers_holds_up_no_other_case() {
    let mut project = clock_project(false);
    project["reviewPolicies"]["notice-review"]["stages"][0]["asks"] =
        json!({"answerWithin": {"hours": 1}});
    project["trustedProducers"]["notice-service"]["readsAsks"] = json!(true);
    let f = Fixture::new(project).await;
    let (documents, calls) = store_that_never_answers().await;
    let service = f.service.clone().with_document_store(Some(documents));
    for _ in 0..3 {
        f.db.execute(
            "INSERT INTO casework_review_file_erasures(document_id) VALUES($1)",
            &[&Uuid::new_v4()],
        )
        .await
        .unwrap();
    }
    // Complete before the work starts, and not due: a pass that met it half
    // prepared would plan it from today.
    let (_, clock_task) = due_clock(&f, "due-clock").await;
    f.db.execute(
        "UPDATE casework_review_clock_occurrences
            SET next_action_at=now()+interval '1 hour' WHERE task_id=$1",
        &[&clock_task],
    )
    .await
    .unwrap();
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let work = tokio::spawn(background_work_for_test(
        service,
        stopping,
        Duration::from_millis(50),
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a file deletion is asked for");

    // Everything below falls due after the deletion started to wait.
    f.db.execute(
        "UPDATE casework_review_clock_occurrences
            SET next_action_at=now()-interval '1 second' WHERE task_id=$1",
        &[&clock_task],
    )
    .await
    .unwrap();
    eventually(
        &f,
        "a due clock is handled",
        "SELECT count(*)=1 FROM casework_review_clock_effects WHERE effect_kind='step'",
    )
    .await;

    let asked = f.create("expired-question").await;
    let task = f.task(asked.request_id).await;
    let held = f.claim(task, "a").await;
    f.service
        .ask_applicant(
            &actor("a", CaseworkActsAs::Staff),
            task,
            ReviewTaskAskRequest {
                text: "Which lot is this?".into(),
                wants: vec![ReviewAskWant::Answer {}],
            },
            f.profile(),
            "human-source-token",
            held.revision,
            "ask",
        )
        .await
        .unwrap();
    f.db.batch_execute(
        "UPDATE casework_review_asks
            SET asked_at=now()-interval '2 hours', due_at=now()-interval '1 hour'",
    )
    .await
    .unwrap();
    eventually(
        &f,
        "an expired question is closed",
        "SELECT bool_and(state='expired') FROM casework_review_asks",
    )
    .await;

    let ended = f.create("past-retention").await;
    f.service
        .cancel_review_request(
            &actor("notice-service", CaseworkActsAs::Requester),
            ended.request_id,
            ReviewCancelRequest {
                subject: f.request("past-retention").subject,
                reason: "Sent twice".into(),
            },
            "cancel",
        )
        .await
        .unwrap();
    f.db.execute(
        "UPDATE casework_review_requests
            SET terminal_at=now()-interval '2 seconds',
                result_available_until=now()-interval '1 second'
          WHERE request_id=$1",
        &[&ended.request_id],
    )
    .await
    .unwrap();
    eventually(
        &f,
        "a result past its retention is erased",
        "SELECT count(*)=0 FROM casework_review_tasks t
           JOIN casework_review_requests r USING(request_id)
          WHERE r.result_available_until<now()",
    )
    .await;

    // The call that waits for an answer does not hold up a stop, and every
    // deletion is still listed.
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), work)
        .await
        .expect("the background work stops while a deletion waits")
        .unwrap();
    let waiting: i64 =
        f.db.query_one("SELECT count(*) FROM casework_review_file_erasures", &[])
            .await
            .unwrap()
            .get(0);
    assert_eq!(waiting, 3);
}

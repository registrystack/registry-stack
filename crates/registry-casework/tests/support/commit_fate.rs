// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_platform_testing::CommitProxy;

#[tokio::test]
async fn a_task_claim_survives_a_connection_cut_at_commit() {
    let base = std::env::var("CASEWORK_REVIEW_TEST_DATABASE_URL")
        .expect("disposable review database required");
    let proxy = CommitProxy::start(&base).await;
    let f = Fixture::at_database(project_value(false, false), proxy.url()).await;
    let request = f.create("cut-at-commit").await;
    let task = f.task(request.request_id).await;
    let written = f.audit.entries().len();

    let (claimed, event) = proxy
        .lose_reply(claim(&f.service, task, "cut-at-commit"), async {
            // Read the committed event independently while the caller still waits.
            f.db.query_one(
                "SELECT event_id FROM casework_review_history
                  WHERE task_id = $1 AND kind = 'task-claimed'",
                &[&task],
            )
            .await
            .expect("the claim committed")
            .get::<_, Uuid>(0)
        })
        .await;

    assert_eq!(claimed.unwrap().revision, 2);
    assert_eq!(task_revision(&f, task).await, 2);
    let entries = f.audit.entries();
    claim_pair(&entries[written..], true);
    assert_eq!(entries[written + 1]["record"]["eventId"], event.to_string());
}

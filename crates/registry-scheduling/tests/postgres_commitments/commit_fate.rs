// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_platform_testing::CommitProxy;

#[tokio::test]
async fn an_appointment_survives_a_connection_cut_at_commit() {
    let proxy = CommitProxy::start(&database_url()).await;
    let fx = fixture_publishing_with_hook_and_status(
        proxy.url(),
        read_policy(POLICY).unwrap(),
        &["north-counter".into(), "two-counter".into()],
        "http://127.0.0.1:9/scheduling-hooks",
        None,
        registry_platform_config::Posture::Production,
        1,
    )
    .await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let before = fx.capture.entries().len();
    let create = || fx.post("/v1/appointments", &fx.agent, "cut-at-commit", body.clone());

    let ((status, appointment), stored_id) = proxy
        .lose_reply(create(), async {
            // The attempt must already be visible before the client sees EOF.
            fx.admin
                .query_one(
                    "SELECT receipt->'claim'->>'claimId' FROM scheduling_attempts
                      WHERE idempotency_key = 'cut-at-commit' AND state = 'completed'",
                    &[],
                )
                .await
                .expect("the appointment committed")
                .get::<_, String>(0)
        })
        .await;

    assert_eq!(status, StatusCode::CREATED, "{appointment}");
    assert_eq!(appointment["appointmentId"], stored_id);
    let response = one_request_and_one_response(&fx.capture.entries()[before..]);
    assert_eq!(response["operation"], "appointment.create");
    assert_eq!(response["outcome"], "allowed");
    assert_eq!(response["reason"], "authorization.allowed");
    let (status, replayed) = create().await;
    assert_eq!(status, StatusCode::CREATED, "{replayed}");
    assert_eq!(replayed["appointmentId"], stored_id);
}

// SPDX-License-Identifier: Apache-2.0

//! A live hold across a policy publication. A hold is confirmed under the
//! current policy revision when every offering it uses is unchanged since
//! the revision it was made under, and is refused as `policy.changed`, still
//! live, when one of them changed. A process that does not serve the current
//! revision yet decides nothing.

use super::*;

/// The offering a bundle adds to the primary one.
const BUNDLED_OFFERING: &str = SECOND_OFFERING;

/// The test policy with a second offering a bundle may add, the window
/// offering, room for several holds of one caller, and an observer of every
/// confirmed appointment.
fn held_policy() -> SchedulingPolicy {
    let text = policy_with_window()
        .replacen("service: registry-review", "service: registry-update", 1)
        .replace("maximumPerCaller: 2", "maximumPerCaller: 5");
    read_policy(&format!(
        "{text}hooks:\n  confirmed-observer:\n    phase: after\n    trigger: appointment.confirmed\n    projection: [appointmentId, policyRevision]\n    handler: {{type: url, destinationId: appointment-events}}\n"
    ))
    .expect("the hold policy")
}

fn pools() -> Vec<String> {
    vec!["north-counter".to_owned(), "two-counter".to_owned()]
}

/// A deployment serving [`held_policy`] with its window published at `start`.
async fn held_fixture(start: DateTime<Utc>) -> Fixture {
    let fx = fixture_publishing_policy(held_policy(), &pools()).await;
    fx.store
        .replace_facts(SCHEDULING_ID, &records_with_window(start))
        .await
        .expect("publish the window records");
    fx
}

/// `policy` with one offering edited.
fn with_offering(
    policy: &SchedulingPolicy,
    offering: &str,
    edit: impl FnOnce(&mut OfferingPolicy),
) -> SchedulingPolicy {
    let mut edited = policy.clone();
    edit(
        edited
            .offerings
            .iter_mut()
            .find(|candidate| candidate.id == offering)
            .expect("the edited offering"),
    );
    edited
}

/// `policy` with an edit no hold depends on: another offering's length and
/// label.
fn with_unrelated_edit(policy: &SchedulingPolicy) -> SchedulingPolicy {
    with_offering(policy, OVERLAPPING_OFFERING, |offering| {
        offering.label = "90-minute counter update".to_owned();
        offering
            .exact_time
            .as_mut()
            .expect("the edited offering is exact-time")
            .duration_minutes = 90;
    })
}

fn bundled(fx: &Fixture, slot: DateTime<Utc>) -> Value {
    let mut request = admission(fx, OFFERING, slot);
    request["additionalAllocations"] = json!([{"offering": BUNDLED_OFFERING}]);
    request
}

async fn hold(fx: &Fixture, key: &str, request: Value) -> Uuid {
    let (status, hold) = fx.post("/v1/holds", &fx.agent, key, request).await;
    assert_eq!(status, StatusCode::CREATED, "{key}: {hold}");
    Uuid::parse_str(hold["holdId"].as_str().expect("a hold id")).expect("a hold UUID")
}

/// Confirm `hold` through `http`, the edge of whichever process serves it.
async fn confirm(http: &Router, fx: &Fixture, key: &str, hold: Uuid) -> (StatusCode, Value) {
    send(
        http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some(key.to_owned()),
        Some(json!({"hold": hold, "admission": null})),
    )
    .await
}

/// The revision every hold in these tests is made under.
fn made_under(fx: &Fixture) -> i64 {
    i64::try_from(fx.revision).expect("a bounded revision")
}

/// The state, policy revision, and booking count that follow one attempt on
/// `hold`.
async fn ledger(admin: &tokio_postgres::Client, hold: Uuid) -> (String, i64, i64) {
    let row = admin
        .query_one(
            "SELECT state, policy_revision, \
             (SELECT count(*) FROM scheduling_claims WHERE kind='booking') \
             FROM scheduling_claims WHERE claim_id=$1",
            &[&hold],
        )
        .await
        .expect("read the claim ledger");
    (row.get(0), row.get(1), row.get(2))
}

/// `hold` is still live under the revision it was made under and nothing was
/// booked.
async fn assert_nothing_booked(fx: &Fixture, hold: Uuid, label: &str) {
    assert_eq!(
        ledger(&fx.admin, hold).await,
        ("active".to_owned(), made_under(fx), 0),
        "{label}"
    );
}

fn assert_problem((status, problem): &(StatusCode, Value), expected: StatusCode, code: &str) {
    assert_eq!(*status, expected, "{problem}");
    assert_eq!(problem["code"], code, "{problem}");
}

async fn stored_attempts(admin: &tokio_postgres::Client, key: &str) -> i64 {
    admin
        .query_one(
            "SELECT count(*) FROM scheduling_attempts WHERE idempotency_key=$1",
            &[&key],
        )
        .await
        .expect("count the stored attempts")
        .get(0)
}

/// Wait until `sessions` other sessions wait, directly or behind each other,
/// on a lock `holder` has.
async fn wait_for_blocked(holder: &tokio_postgres::Client, sessions: i64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let blocked: i64 = holder
            .query_one(
                "WITH RECURSIVE sessions AS (SELECT DISTINCT pid FROM pg_locks), \
                 edges AS MATERIALIZED (\
                   SELECT pid, unnest(pg_blocking_pids(pid)) AS blocker FROM sessions), \
                 blocked(pid) AS (\
                   SELECT pid FROM edges WHERE blocker=pg_backend_pid() \
                   UNION \
                   SELECT edges.pid FROM edges JOIN blocked ON edges.blocker=blocked.pid) \
                 SELECT count(*) FROM blocked",
                &[],
            )
            .await
            .expect("read the blocked sessions")
            .get(0);
        if blocked >= sessions {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "only {blocked} of {sessions} sessions wait on the held lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Exact-time, bundle, and window holds all survive a publication that leaves
/// their offerings alone. Each booking, its receipt, its confirmation notice,
/// and its hook event name the revision it was checked under, and the
/// consumed hold keeps the revision it was made under.
#[tokio::test]
async fn a_hold_confirms_after_another_offering_changes() {
    let start = window_start();
    let fx = held_fixture(start).await;
    let exact_slot = first_slot(&fx, OFFERING, 420, 560).await;
    let bundle_slot = first_slot(&fx, OFFERING, 600, 740).await;
    let holds = [
        (
            "exact",
            1_i64,
            hold(&fx, "exact-hold", admission(&fx, OFFERING, exact_slot)).await,
        ),
        (
            "bundle",
            1,
            hold(&fx, "bundle-hold", bundled(&fx, bundle_slot)).await,
        ),
        (
            "window",
            0,
            hold(
                &fx,
                "window-hold",
                arrival(&fx, start, None)["admission"].clone(),
            )
            .await,
        ),
    ];

    let restarted = republished(&fx, with_unrelated_edit(&held_policy()), &pools()).await;
    let current = made_under(&fx) + 1;
    for (label, reminders, hold) in holds {
        let key = format!("{label}-confirm");
        let (status, appointment) = confirm(&restarted, &fx, &key, hold).await;
        assert_eq!(status, StatusCode::CREATED, "{label}: {appointment}");
        let id = Uuid::parse_str(appointment["appointmentId"].as_str().expect("an id"))
            .expect("an appointment UUID");
        let row = fx
            .admin
            .query_one(
                "SELECT \
                   (SELECT policy_revision FROM scheduling_claims WHERE claim_id=$1), \
                   (SELECT (receipt->>'policyRevision')::bigint FROM scheduling_attempts \
                    WHERE idempotency_key=$2), \
                   (SELECT (payload->>'policyRevision')::bigint FROM scheduling_outbox \
                    WHERE claim_id=$1 AND purpose='confirmation'), \
                   (SELECT count(*) FROM scheduling_outbox \
                    WHERE claim_id=$1 AND purpose='reminder')",
                &[&id, &key],
            )
            .await
            .expect("read the booking");
        assert_eq!(row.get::<_, i64>(0), current, "{label}: the booking");
        assert_eq!(row.get::<_, i64>(1), current, "{label}: the receipt");
        assert_eq!(row.get::<_, i64>(2), current, "{label}: the notice");
        assert_eq!(row.get::<_, i64>(3), reminders, "{label}: the reminders");
        let (state, revision, _) = ledger(&fx.admin, hold).await;
        assert_eq!(
            (state.as_str(), revision),
            ("consumed", made_under(&fx)),
            "{label}: the hold"
        );
        assert!(
            captured_hook_envelopes(&fx)
                .await
                .iter()
                .any(|(_, trigger, record, ..)| {
                    trigger == "appointment.confirmed" && record.contains(&id.to_string())
                }),
            "{label}: the hook event"
        );
    }
}

/// One change to a published offering.
type OfferingEdit = fn(&mut OfferingPolicy);

fn exact_terms(offering: &mut OfferingPolicy) -> &mut registry_scheduling_core::ExactTimeOffering {
    offering
        .exact_time
        .as_mut()
        .expect("the held offering is exact-time")
}

/// Any change to the held offering's own entry refuses the confirmation: the
/// terms the hold was made under are no longer published, and the current
/// ones were never offered to this caller. The hold keeps its capacity until
/// the caller releases it.
#[tokio::test]
async fn a_hold_whose_offering_changed_is_refused_and_stays_live() {
    let fx = held_fixture(window_start()).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let hold_id = hold(&fx, "changed-hold", admission(&fx, OFFERING, slot)).await;
    let policy = held_policy();
    let edits: [(&str, OfferingEdit); 6] = [
        ("duration", |offering| {
            exact_terms(offering).duration_minutes = 60;
        }),
        ("buffer", |offering| {
            exact_terms(offering).buffer_after_minutes = 15;
        }),
        ("reminder", |offering| {
            offering.reminders[0].offset_minutes = 90;
        }),
        ("cutoff", |offering| {
            offering.cancellation_cutoff_minutes = 60;
        }),
        ("label", |offering| {
            offering.label = "Counter visit".to_owned();
        }),
        ("because", |offering| {
            offering.because = "A counter visit.".to_owned();
        }),
    ];
    let mut restarted = fx.http.clone();
    for (label, edit) in edits {
        restarted = republished(&fx, with_offering(&policy, OFFERING, edit), &pools()).await;
        let key = format!("changed-{label}");
        for attempt in ["first", "replayed"] {
            let answer = confirm(&restarted, &fx, &key, hold_id).await;
            assert_problem(&answer, StatusCode::PRECONDITION_FAILED, "policy.changed");
            assert_nothing_booked(&fx, hold_id, &format!("{label}, {attempt}")).await;
        }
        assert_eq!(stored_attempts(&fx.admin, &key).await, 1, "{label}");
    }

    // The hold still takes its slot, and releasing it is the way on.
    let rebook = |key: &'static str| {
        let mut request = admission(&fx, OFFERING, slot);
        request["policyRevision"] = json!(fx.revision + 6);
        send(
            restarted.clone(),
            "POST".to_owned(),
            "/v1/holds".to_owned(),
            fx.agent.clone(),
            Some(key.to_owned()),
            Some(request),
        )
    };
    assert_problem(
        &rebook("changed-still-held").await,
        StatusCode::CONFLICT,
        "capacity.exhausted",
    );
    let (status, released) = send(
        restarted.clone(),
        "DELETE".to_owned(),
        format!("/v1/holds/{hold_id}"),
        fx.agent.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{released}");
    let (status, held_again) = rebook("changed-held-again").await;
    assert_eq!(status, StatusCode::CREATED, "{held_again}");
}

/// Every line of a bundle counts, not the primary one alone.
#[tokio::test]
async fn a_bundle_hold_is_refused_when_only_an_additional_offering_changed() {
    let fx = held_fixture(window_start()).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let hold_id = hold(&fx, "line-hold", bundled(&fx, slot)).await;
    let changed = with_offering(&held_policy(), BUNDLED_OFFERING, |offering| {
        offering.cancellation_cutoff_minutes = 60;
    });
    let restarted = republished(&fx, changed, &pools()).await;
    assert_problem(
        &confirm(&restarted, &fx, "line-confirm", hold_id).await,
        StatusCode::PRECONDITION_FAILED,
        "policy.changed",
    );
    assert_nothing_booked(&fx, hold_id, "the refused bundle").await;
}

/// The hold's revision is compared with the current one only: a change that
/// came and went in between leaves the hold confirmable.
#[tokio::test]
async fn a_hold_confirms_when_the_offering_is_published_back() {
    let fx = held_fixture(window_start()).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let hold_id = hold(&fx, "back-hold", admission(&fx, OFFERING, slot)).await;
    let changed = with_offering(&held_policy(), OFFERING, |offering| {
        offering.cancellation_cutoff_minutes = 60;
    });
    let restarted = republished(&fx, changed, &pools()).await;
    assert_problem(
        &confirm(&restarted, &fx, "back-changed", hold_id).await,
        StatusCode::PRECONDITION_FAILED,
        "policy.changed",
    );
    let restarted = republished(&fx, held_policy(), &pools()).await;
    let (status, appointment) = confirm(&restarted, &fx, "back-confirm", hold_id).await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
}

/// A release that writes the same policy another way advances the revision
/// without changing an offering. The stored documents differ, and the hold
/// still confirms.
#[tokio::test]
async fn a_rewritten_policy_document_does_not_void_a_hold() {
    let fx = held_fixture(window_start()).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let hold_id = hold(&fx, "rewritten-hold", admission(&fx, OFFERING, slot)).await;
    let mut stored: Value = fx
        .admin
        .query_one(
            "SELECT policy_document FROM scheduling_policy_revisions WHERE policy_revision=$1",
            &[&made_under(&fx)],
        )
        .await
        .expect("read the stored policy")
        .get(0);
    let held = stored
        .pointer_mut(&format!("/offerings/{OFFERING}/exactTime"))
        .and_then(Value::as_object_mut)
        .expect("the held offering's terms");
    assert!(
        held.insert("openingCoverage".to_owned(), json!("service-interval"))
            .is_none()
            && held
                .insert("allowResourceSelection".to_owned(), json!(false))
                .is_none(),
        "this release leaves the defaults out"
    );
    let digest = "sha256:0000000000000000000000000000000000000000000000000000000000000002";
    begin_current_test_writer(&fx.admin).await;
    let rewritten = fx
        .admin
        .execute(
            "WITH revision AS (UPDATE scheduling_policy_revisions \
               SET policy_document=$1, policy_digest=$2 WHERE policy_revision=$3 RETURNING 1) \
             UPDATE scheduling_meta SET policy_digest=$2 WHERE EXISTS (SELECT 1 FROM revision)",
            &[&stored, &digest, &made_under(&fx)],
        )
        .await
        .expect("store the policy as the other release wrote it");
    commit_current_test_writer(&fx.admin).await;
    assert_eq!(rewritten, 1);

    let restarted = republished(&fx, held_policy(), &pools()).await;
    let (_, revision, _) = fx
        .store
        .scheduling_meta()
        .await
        .expect("the deployment metadata");
    assert_eq!(
        revision,
        made_under(&fx) + 1,
        "the other form advances the revision"
    );
    let (status, appointment) = confirm(&restarted, &fx, "rewritten-confirm", hold_id).await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
}

/// A held revision that cannot be read proves nothing about the offering, so
/// the hold is refused, not confirmed. A corrupt document is a damaged
/// database and answers unavailable, without spending the key.
#[tokio::test]
async fn an_unreadable_held_revision_is_refused_not_confirmed() {
    let fx = held_fixture(window_start()).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let hold_id = hold(&fx, "unreadable-hold", admission(&fx, OFFERING, slot)).await;
    let restarted = republished(&fx, with_unrelated_edit(&held_policy()), &pools()).await;
    let current = serde_json::to_value(held_policy()).expect("the policy document");
    let mut earlier = current.clone();
    earlier["services"] = json!([{"id": "registry-update", "label": "Registry record update"}]);
    let mut corrupt = current.clone();
    corrupt["offerings"] = json!("damaged");
    let store = |document: Option<Value>| {
        let (admin, revision) = (&fx.admin, made_under(&fx));
        async move {
            let replaced = admin
                .execute(
                    "UPDATE scheduling_policy_revisions SET policy_document=$1 \
                     WHERE policy_revision=$2",
                    &[&document, &revision],
                )
                .await
                .expect("replace the held revision's document");
            assert_eq!(replaced, 1);
        }
    };

    for (key, document) in [("missing-document", None), ("earlier-form", Some(earlier))] {
        store(document).await;
        assert_problem(
            &confirm(&restarted, &fx, key, hold_id).await,
            StatusCode::PRECONDITION_FAILED,
            "policy.changed",
        );
        assert_nothing_booked(&fx, hold_id, key).await;
    }
    store(Some(corrupt)).await;
    assert_problem(
        &confirm(&restarted, &fx, "corrupt-document", hold_id).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "service.unavailable",
    );
    assert_nothing_booked(&fx, hold_id, "corrupt").await;
    assert_eq!(stored_attempts(&fx.admin, "corrupt-document").await, 0);

    store(Some(current)).await;
    let (status, appointment) = confirm(&restarted, &fx, "corrupt-document", hold_id).await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
}

/// A publication that closes the held day leaves the offering's own entry
/// alone, so the opening check of a new booking is what refuses the hold, for
/// a window as for an exact time.
#[tokio::test]
async fn a_window_hold_is_not_confirmed_into_a_day_the_policy_closed() {
    let start = window_start();
    let fx = held_fixture(start).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let exact = hold(&fx, "closed-exact-hold", admission(&fx, OFFERING, slot)).await;
    let window = hold(
        &fx,
        "closed-window-hold",
        arrival(&fx, start, None)["admission"].clone(),
    )
    .await;
    let mut closing = held_policy();
    closing.openings[0].effective_from = (start + TimeDelta::days(2)).date_naive().to_string();
    let restarted = republished(&fx, closing, &pools()).await;
    for (key, hold_id) in [
        ("closed-exact-confirm", exact),
        ("closed-window-confirm", window),
    ] {
        assert_problem(
            &confirm(&restarted, &fx, key, hold_id).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "schedule.unpublished",
        );
        assert_nothing_booked(&fx, hold_id, key).await;
    }
}

/// A closure in the records closes the held day too, with no publication at
/// all.
#[tokio::test]
async fn a_window_hold_is_not_confirmed_into_a_day_the_records_closed() {
    let start = window_start();
    let fx = held_fixture(start).await;
    let hold_id = hold(
        &fx,
        "records-closed-hold",
        arrival(&fx, start, None)["admission"].clone(),
    )
    .await;
    let open = records_with_window(start);
    let mut closed = open.clone();
    closed.exceptions.push(CalendarExceptionRecord {
        id: "counter-closure".to_owned(),
        location: "north-counter".to_owned(),
        kind: ExceptionRecordKind::Closure,
        date: start.date_naive().to_string(),
        start_time: "00:00".to_owned(),
        end_time: "24:00".to_owned(),
        reopens: None,
        authority: None,
    });
    fx.store
        .replace_facts(SCHEDULING_ID, &closed)
        .await
        .expect("close the held day");
    assert_problem(
        &confirm(&fx.http, &fx, "records-closed-confirm", hold_id).await,
        StatusCode::CONFLICT,
        "location.closed",
    );
    assert_nothing_booked(&fx, hold_id, "the closed day").await;

    fx.store
        .replace_facts(SCHEDULING_ID, &open)
        .await
        .expect("open the held day again");
    let (status, appointment) = confirm(&fx.http, &fx, "records-open-confirm", hold_id).await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
}

/// Publication first. The confirmation of a process that still serves the
/// earlier policy waits behind the publication and then decides nothing: it
/// cannot know the current terms. Its key stays free, so the same request
/// books once the process serves the current policy.
#[tokio::test]
async fn a_confirm_that_waited_for_a_publication_books_nothing_and_its_key_still_works() {
    let fx = held_fixture(window_start()).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let hold_id = hold(&fx, "raced-hold", admission(&fx, OFFERING, slot)).await;
    let current = with_unrelated_edit(&held_policy());
    let before = fx.capture.entries().len();

    fx.admin
        .batch_execute(
            "BEGIN; \
             SELECT 1 FROM scheduling_supply WHERE supply_id='north-counter' FOR UPDATE",
        )
        .await
        .expect("hold the pool anchor");
    let publication = {
        let (store, policy) = (fx.store.clone(), current.clone());
        tokio::spawn(async move {
            store
                .apply_policy(SCHEDULING_ID, &policy.policy_digest(), &pools(), &policy)
                .await
        })
    };
    wait_for_blocked(&fx.admin, 1).await;
    let confirmation = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some("raced-confirm".to_owned()),
        Some(json!({"hold": hold_id, "admission": null})),
    ));
    wait_for_blocked(&fx.admin, 2).await;
    fx.admin
        .batch_execute("COMMIT")
        .await
        .expect("release the pool anchor");

    let published = publication
        .await
        .expect("the publication task")
        .expect("the publication commits");
    assert_eq!(published, made_under(&fx) + 1);
    assert_problem(
        &confirmation.await.expect("the confirmation answers"),
        StatusCode::SERVICE_UNAVAILABLE,
        "service.unavailable",
    );
    one_unfinished_response(
        &fx.capture.entries().split_off(before),
        "commitment.policy-stale",
    );
    assert_nothing_booked(&fx, hold_id, "the raced confirmation").await;
    assert_eq!(stored_attempts(&fx.admin, "raced-confirm").await, 0);

    let restarted = republished(&fx, current, &pools()).await;
    let (status, appointment) = confirm(&restarted, &fx, "raced-confirm", hold_id).await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
}

/// Confirmation first. A publication that arrives while a confirmation holds
/// its anchor waits for it: the booking commits under the revision it was
/// checked under, and the publication follows.
#[tokio::test]
async fn a_publication_waits_for_a_confirm_in_flight() {
    let fx = held_fixture(window_start()).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let hold_id = hold(&fx, "first-hold", admission(&fx, OFFERING, slot)).await;

    // The confirmation takes its anchor and then waits on its hold.
    fx.admin
        .batch_execute(&format!(
            "BEGIN; SELECT 1 FROM scheduling_claims WHERE claim_id='{hold_id}' FOR UPDATE"
        ))
        .await
        .expect("hold the claim");
    let confirmation = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some("first-confirm".to_owned()),
        Some(json!({"hold": hold_id, "admission": null})),
    ));
    wait_for_blocked(&fx.admin, 1).await;
    let publication = {
        let store = fx.store.clone();
        tokio::spawn(async move {
            let policy = with_offering(&held_policy(), OFFERING, |offering| {
                offering.label = "Counter visit".to_owned();
            });
            store
                .apply_policy(SCHEDULING_ID, &policy.policy_digest(), &pools(), &policy)
                .await
        })
    };
    wait_for_blocked(&fx.admin, 2).await;
    fx.admin
        .batch_execute("COMMIT")
        .await
        .expect("release the claim");

    let (status, appointment) = confirmation.await.expect("the confirmation answers");
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
    let published = publication
        .await
        .expect("the publication task")
        .expect("the publication commits");
    assert_eq!(published, made_under(&fx) + 1);
    let bookings: Vec<i64> = fx
        .admin
        .query(
            "SELECT policy_revision FROM scheduling_claims WHERE kind='booking'",
            &[],
        )
        .await
        .expect("read the bookings")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        bookings,
        [made_under(&fx)],
        "one booking, under the revision it met"
    );
}

/// A hold that would confirm across the publication is still refused when
/// its task grant lapses while the confirmation waits.
#[tokio::test]
async fn a_grant_that_lapses_while_a_publication_moves_is_refused() {
    let fx = held_fixture(window_start()).await;
    let slot = first_slot(&fx, OFFERING, 420, 560).await;
    let hold_id = hold(&fx, "lapsing-hold", admission(&fx, OFFERING, slot)).await;
    let restarted = republished(&fx, with_unrelated_edit(&held_policy()), &pools()).await;

    // A publication in progress holds the anchor.
    fx.admin
        .batch_execute("BEGIN; SELECT 1 FROM scheduling_supply ORDER BY supply_id FOR UPDATE")
        .await
        .expect("hold every supply anchor");
    let confirmation = tokio::spawn(send(
        restarted,
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some("lapsing-confirm".to_owned()),
        Some(json!({"hold": hold_id, "admission": null})),
    ));
    wait_for_blocked(&fx.admin, 1).await;
    // The grant is over and the hold is still live.
    let lapsed = pinned_now() + TimeDelta::seconds(301);
    fx.store.pin_clock(Arc::new(move || lapsed));
    fx.admin
        .batch_execute("COMMIT")
        .await
        .expect("release the supply anchors");
    assert_problem(
        &confirmation.await.expect("the confirmation answers"),
        StatusCode::FORBIDDEN,
        "operation.not-authorized",
    );
    assert_nothing_booked(&fx, hold_id, "the lapsed grant").await;
}

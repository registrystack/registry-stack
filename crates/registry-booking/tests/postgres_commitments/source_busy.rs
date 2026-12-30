// SPDX-License-Identifier: Apache-2.0

use super::*;

const BUSY_SCOPE: &str = "booking-busy-write";

pub(super) fn profiles() -> BTreeMap<String, BusyImportProfileConfig> {
    let profile = |source_id: &str| BusyImportProfileConfig {
        scope: BUSY_SCOPE.to_owned(),
        source_id: source_id.to_owned(),
        resources: vec!["station-1".to_owned()],
        maximum_past_days: 2,
        maximum_future_days: 60,
        maximum_span_days: 7,
        maximum_freshness_minutes: 120,
        impact_projection: BusyImpactProjection::CountOnly,
        default: false,
    };
    BTreeMap::from([
        ("calendar-a".to_owned(), profile("calendar-a")),
        ("calendar-b".to_owned(), profile("calendar-b")),
    ])
}

pub(super) fn source_router(
    fx: &Fixture,
    profiles: &BTreeMap<String, BusyImportProfileConfig>,
) -> Router {
    let policy = read_policy(POLICY).expect("the source-busy test policy");
    let digest = policy.policy_digest();
    let store = fx.store.clone().with_busy_source_profiles(profiles);
    let keying = AuditHashSecret::new(vec![0x42; 32]).expect("the test audit hash secret");
    let service = Arc::new(
        BookingService::new(
            store.clone(),
            policy,
            PROJECT_ID.to_owned(),
            i64::try_from(fx.revision).expect("the revision fits i64"),
            digest,
            AuditKeyHasher::Keyed(keying),
            fx.audit.clone(),
            7,
            &authenticator(),
        )
        .with_hooks(fx.hooks.clone()),
    );
    router(HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_booking::config::DEFAULT_POSTURE,
        ),
        service,
        authenticator: Arc::new(authenticator_with_busy_profiles(profiles.clone())),
    })
}

pub(super) fn reconciliation(
    expected_revision: u64,
    status: &str,
    start: DateTime<Utc>,
    records: Value,
) -> Value {
    let now = pinned_now();
    json!({
        "expectedRevision": expected_revision,
        "observedAt": stamp(now),
        "freshUntil": if status == "fresh" {
            Value::String(stamp(now + TimeDelta::minutes(60)))
        } else {
            Value::Null
        },
        "coverage": {
            "start": stamp(start - TimeDelta::hours(1)),
            "end": stamp(start + TimeDelta::hours(4)),
            "resources": ["station-1"]
        },
        "status": status,
        "records": records
    })
}

async fn apply(http: &Router, token: &str, profile: &str, body: Value) -> (StatusCode, Value) {
    send(
        http.clone(),
        "POST".to_owned(),
        format!("/v1/source-busy/apply?accessProfile={profile}"),
        token.to_owned(),
        None,
        Some(body),
    )
    .await
}

#[tokio::test]
async fn fractional_search_and_allocation_agree_at_imported_busy_boundaries() {
    let mut fx = fixture().await;
    let mut profiles = profiles();
    profiles.remove("calendar-b");
    fx.http = source_router(&fx, &profiles);
    let slot = pinned_now() + TimeDelta::hours(5);
    let step = TimeDelta::minutes(30);
    // The busy period covers the first microsecond of this slot. A search
    // starting half a second later no longer reads it in the snapshot.
    let request = reconciliation(
        0,
        "fresh",
        slot,
        json!([{
            "externalUid": "busy-boundary",
            "externalRevision": "sequence:1",
            "resource": "station-1",
            "start": slot - step,
            "end": slot + TimeDelta::microseconds(1)
        }]),
    );
    let token = operational_token("calendar-importer", BUSY_SCOPE);
    let (status, applied) = apply(&fx.http, &token, "calendar-a", request).await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    let before = slot - step * 2;
    let next = slot + step;
    for (start, expected) in [
        (before, vec![before, next]),
        (slot + TimeDelta::milliseconds(500), vec![next]),
    ] {
        let uri = format!(
            "/v1/availability?offering={OFFERING}&start={}&end={}",
            start.to_rfc3339_opts(SecondsFormat::AutoSi, true),
            stamp(next + step)
        );
        let (status, page) = fx.get(&uri, &fx.reader).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let starts: Vec<_> = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| moment(item, "start"))
            .collect();
        assert_eq!(starts, expected);
    }
    for (start, key, expected) in [
        (slot, "overlap", StatusCode::CONFLICT),
        (
            next + TimeDelta::nanoseconds(1),
            "off-grid",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (before, "before", StatusCode::CREATED),
        (next, "next", StatusCode::CREATED),
    ] {
        let mut request = admission(&fx, OFFERING, start);
        request["start"] = json!(start);
        let (status, response) = fx
            .post(
                "/v1/appointments",
                &fx.agent,
                key,
                json!({"admission": request}),
            )
            .await;
        assert_eq!(status, expected, "{response}");
    }
}

#[tokio::test]
async fn source_owned_reconciliation_is_cas_bounded_private_and_capacity_effective() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let second = first + TimeDelta::minutes(60);
    let (status, booked) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "before-source-busy",
            json!({"admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{booked}");

    let profiles = profiles();
    let http = source_router(&fx, &profiles);
    let source_token = operational_token("calendar-importer", BUSY_SCOPE);
    let external_a = "private-external-uid-a";
    let request_a = reconciliation(
        0,
        "fresh",
        first,
        json!([
            {
                "externalUid": external_a,
                "externalRevision": "sequence:1",
                "resource": "station-1",
                "start": stamp(first),
                "end": stamp(first + TimeDelta::minutes(30))
            },
            {
                "externalUid": "private-external-uid-a-2",
                "externalRevision": "sequence:1",
                "resource": "station-1",
                "start": stamp(second),
                "end": stamp(second + TimeDelta::minutes(30))
            }
        ]),
    );
    let (status, preview) = send(
        http.clone(),
        "POST".to_owned(),
        "/v1/source-busy/preview?accessProfile=calendar-a".to_owned(),
        source_token.clone(),
        None,
        Some(request_a.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["currentRevision"], 0);
    assert_eq!(preview["added"], 2);
    assert_eq!(preview["impacts"]["total"], 1);
    let audit_before = fx.capture.entries().len();
    let (status, applied_a) = apply(&http, &source_token, "calendar-a", request_a.clone()).await;
    assert_eq!(status, StatusCode::OK, "{applied_a}");
    assert_eq!(applied_a["kind"], "applied");
    assert_eq!(applied_a["revision"], 1);
    assert_eq!(applied_a["impacts"]["total"], 1);
    assert_eq!(applied_a["impacts"]["detailsAvailable"], false);
    assert_eq!(applied_a["impacts"]["truncated"], true);
    assert!(applied_a["impacts"].get("items").is_none());

    let audit = serde_json::to_string(&fx.capture.entries().split_off(audit_before)).unwrap();
    assert!(!audit.contains(external_a));
    assert!(!audit.contains(booked["appointmentId"].as_str().unwrap()));

    let (status, replay) = apply(&http, &source_token, "calendar-a", request_a.clone()).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["kind"], "already-applied");
    assert_eq!(replay["requestDigest"], applied_a["requestDigest"]);

    let mut mismatched = request_a;
    mismatched["records"][0]["externalRevision"] = json!("sequence:2");
    let (status, problem) = apply(&http, &source_token, "calendar-a", mismatched).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");

    let request_b = reconciliation(
        0,
        "fresh",
        first,
        json!([{
            "externalUid": "private-external-uid-b",
            "externalRevision": "sequence:4",
            "resource": "station-1",
            "start": stamp(second),
            "end": stamp(second + TimeDelta::minutes(30))
        }]),
    );
    let (status, applied_b) = apply(&http, &source_token, "calendar-b", request_b).await;
    assert_eq!(status, StatusCode::OK, "{applied_b}");

    let (status, refusal) = send(
        http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some("blocked-by-source-busy".to_owned()),
        Some(json!({"admission": admission(&fx, OFFERING, second)})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refusal}");

    let mut outage = reconciliation(1, "unavailable", first, json!([]));
    outage["observedAt"] = json!(stamp(pinned_now() + TimeDelta::seconds(1)));
    let (status, unavailable) = apply(&http, &source_token, "calendar-a", outage).await;
    assert_eq!(status, StatusCode::OK, "{unavailable}");
    assert_eq!(unavailable["deleted"], 0);

    let mut recovered_empty = reconciliation(2, "fresh", first, json!([]));
    recovered_empty["observedAt"] = json!(stamp(pinned_now() + TimeDelta::seconds(2)));
    let (status, recovered) = apply(&http, &source_token, "calendar-a", recovered_empty).await;
    assert_eq!(status, StatusCode::OK, "{recovered}");
    assert_eq!(recovered["deleted"], 2);
    let rows = fx
        .admin
        .query(
            "SELECT source_id,count(*)::bigint FROM scheduling_busy_intervals GROUP BY source_id ORDER BY source_id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, String>(0), "calendar-b");
    assert_eq!(rows[0].get::<_, i64>(1), 1);
}

#[tokio::test]
async fn older_observation_at_the_current_revision_cannot_replace_newer_busy_state() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let profiles = profiles();
    let http = source_router(&fx, &profiles);
    let source_token = operational_token("calendar-importer", BUSY_SCOPE);

    let newer = reconciliation(
        0,
        "fresh",
        first,
        json!([{
            "externalUid": "newer-observation",
            "externalRevision": "sequence:2",
            "resource": "station-1",
            "start": stamp(first),
            "end": stamp(first + TimeDelta::minutes(30))
        }]),
    );
    let (status, applied) = apply(&http, &source_token, "calendar-a", newer).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], 1);

    let older_observed_at = pinned_now() - TimeDelta::minutes(30);
    let mut older_empty = reconciliation(1, "fresh", first, json!([]));
    older_empty["observedAt"] = json!(stamp(older_observed_at));
    older_empty["freshUntil"] = json!(stamp(older_observed_at + TimeDelta::minutes(60)));
    let (status, refusal) = apply(&http, &source_token, "calendar-a", older_empty).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refusal}");

    let row = fx
        .admin
        .query_one(
            "SELECT h.revision,c.observed_at,count(b.external_uid)::bigint \
             FROM scheduling_busy_source_heads h \
             JOIN scheduling_busy_source_coverage c ON c.source_id=h.source_id \
             LEFT JOIN scheduling_busy_intervals b ON b.source_id=h.source_id \
             WHERE h.source_id='calendar-a' GROUP BY h.revision,c.observed_at",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    assert_eq!(row.get::<_, DateTime<Utc>>(1), pinned_now());
    assert_eq!(row.get::<_, i64>(2), 1);

    let (status, blocked) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "still-blocked-by-newer-source-busy",
            json!({"admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
}

#[tokio::test]
async fn equal_observation_cannot_replace_overlapping_busy_state() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let profiles = profiles();
    let http = source_router(&fx, &profiles);
    let source_token = operational_token("calendar-importer", BUSY_SCOPE);

    let first_snapshot = reconciliation(
        0,
        "fresh",
        first,
        json!([{
            "externalUid": "equal-observation",
            "externalRevision": "sequence:1",
            "resource": "station-1",
            "start": stamp(first),
            "end": stamp(first + TimeDelta::minutes(30))
        }]),
    );
    let (status, applied) = apply(&http, &source_token, "calendar-a", first_snapshot).await;
    assert_eq!(status, StatusCode::OK, "{applied}");

    let conflicting_empty = reconciliation(1, "fresh", first, json!([]));
    let (status, refusal) = apply(&http, &source_token, "calendar-a", conflicting_empty).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refusal}");

    let row = fx
        .admin
        .query_one(
            "SELECT h.revision,count(b.external_uid)::bigint \
             FROM scheduling_busy_source_heads h \
             LEFT JOIN scheduling_busy_intervals b ON b.source_id=h.source_id \
             WHERE h.source_id='calendar-a' GROUP BY h.revision",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    assert_eq!(row.get::<_, i64>(1), 1);
}

#[tokio::test]
async fn exact_digest_replay_returns_the_original_bounded_outcome() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let (status, booked) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "source-busy-replay-impact",
            json!({"admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{booked}");

    let profiles = profiles();
    let http = source_router(&fx, &profiles);
    let source_token = operational_token("calendar-importer", BUSY_SCOPE);
    let request = reconciliation(
        0,
        "fresh",
        first,
        json!([
            {
                "externalUid": "replay-outcome-a",
                "externalRevision": "sequence:1",
                "resource": "station-1",
                "start": stamp(first),
                "end": stamp(first + TimeDelta::minutes(30))
            },
            {
                "externalUid": "replay-outcome-b",
                "externalRevision": "sequence:1",
                "resource": "station-1",
                "start": stamp(first + TimeDelta::minutes(60)),
                "end": stamp(first + TimeDelta::minutes(90))
            }
        ]),
    );
    let (status, applied) = apply(&http, &source_token, "calendar-a", request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["added"], 2);
    assert_eq!(applied["impacts"]["total"], 1);

    let appointment_id = booked["appointmentId"].as_str().unwrap();
    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/cancel"),
            &fx.agent,
            "source-busy-replay-cancel",
            json!({"observedRevision": booked["revision"], "reason": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");

    let (status, replay) = apply(&http, &source_token, "calendar-a", request).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["kind"], "already-applied");
    assert_eq!(replay["revision"], applied["revision"]);
    assert_eq!(replay["requestDigest"], applied["requestDigest"]);
    assert_eq!(replay["added"], applied["added"]);
    assert_eq!(replay["changed"], applied["changed"]);
    assert_eq!(replay["deleted"], applied["deleted"]);
    assert_eq!(
        replay["retainedOutsideAuthority"],
        applied["retainedOutsideAuthority"]
    );
    assert_eq!(
        replay["retainedAcrossCoverageBoundary"],
        applied["retainedAcrossCoverageBoundary"]
    );
    assert_eq!(replay["impacts"], applied["impacts"]);
}

#[tokio::test]
async fn exact_digest_replay_without_the_original_outcome_is_unresolved() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let profiles = profiles();
    let http = source_router(&fx, &profiles);
    let source_token = operational_token("calendar-importer", BUSY_SCOPE);
    let request = reconciliation(
        0,
        "fresh",
        first,
        json!([{
            "externalUid": "legacy-outcome",
            "externalRevision": "sequence:1",
            "resource": "station-1",
            "start": stamp(first),
            "end": stamp(first + TimeDelta::minutes(30))
        }]),
    );
    let (status, applied) = apply(&http, &source_token, "calendar-a", request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    fx.admin
        .execute(
            "UPDATE scheduling_busy_source_heads SET last_outcome=NULL WHERE source_id='calendar-a'",
            &[],
        )
        .await
        .unwrap();

    let (status, unresolved) = apply(&http, &source_token, "calendar-a", request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{unresolved}");
    assert_eq!(unresolved["code"], "service.unavailable");

    let row = fx
        .admin
        .query_one(
            "SELECT h.revision,count(b.external_uid)::bigint \
             FROM scheduling_busy_source_heads h \
             LEFT JOIN scheduling_busy_intervals b ON b.source_id=h.source_id \
             WHERE h.source_id='calendar-a' GROUP BY h.revision",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    assert_eq!(row.get::<_, i64>(1), 1);
}

#[tokio::test]
async fn source_busy_impacts_include_window_room_reservations() {
    use super::multi_window::{room, session, session_start, sessions_fixture, FIRST_WINDOW};

    let mut first = session(FIRST_WINDOW, 1, session_start(2), 2);
    first.resources = room();
    let fx = sessions_fixture(vec![first.clone()]).await;
    let profiles = profiles();
    let http = source_router(&fx, &profiles);
    let credential = operational_token("source-operator", BUSY_SCOPE);
    let request = reconciliation(
        0,
        "fresh",
        first.start,
        json!([{
            "externalUid": "synthetic-busy-event", "externalRevision": "1", "resource": "station-1",
            "start": stamp(first.start), "end": stamp(first.end)
        }]),
    );
    let (status, preview) = send(
        http,
        "POST".into(),
        "/v1/source-busy/preview?accessProfile=calendar-a".into(),
        credential,
        None,
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["impacts"]["total"], 1, "{preview}");
}

#[tokio::test]
async fn zero_stock_member_with_missing_source_coverage_does_not_block_a_positive_alternative() {
    let fx = fixture().await;
    let start = first_slot(&fx, OFFERING, 300, 700).await;
    let (mut facts, _) = fx.store.facts().await.unwrap();
    let pool = facts
        .pools
        .iter_mut()
        .find(|p| p.id == "north-counter")
        .unwrap();
    let mut alternative = pool.members[0].clone();
    alternative.resource_id = "station-alternative".into();
    pool.members[0].capacity_units = 0;
    pool.members.push(alternative);
    fx.owner.replace_facts(PROJECT_ID, &facts).await.unwrap();
    let profiles = profiles();
    let http = source_router(&fx, &profiles);
    let (status, result) = send(
        http,
        "POST".into(),
        "/v1/appointments".into(),
        fx.agent.clone(),
        Some("positive-alternative".into()),
        Some(json!({"admission": admission(&fx, OFFERING, start)})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
}

async fn send_raw(
    http: Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let body = match body {
        Some(value) => Body::from(value.to_string()),
        None => Body::empty(),
    };
    let response = http
        .oneshot(builder.body(body).expect("a well-formed test request"))
        .await
        .expect("an in-process request always answers");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("a bounded test body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("a JSON test body")
    };
    (status, headers, value)
}

fn refusal_total(authenticator: &BookingAuthenticator) -> u64 {
    let mut out = registry_platform_metrics::Exposition::new();
    authenticator
        .refusals()
        .counter()
        .write(&mut out)
        .expect("refusal counter writes");
    out.finish()
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
        .sum()
}

fn source_router_with_auth(
    fx: &Fixture,
    busy_profiles: &BTreeMap<String, BusyImportProfileConfig>,
    operational_profiles: BTreeMap<String, OperationalReadProfileConfig>,
) -> (Router, Arc<BookingAuthenticator>) {
    let policy = read_policy(POLICY).expect("the source-busy test policy");
    let digest = policy.policy_digest();
    let store = fx.store.clone().with_busy_source_profiles(busy_profiles);
    let keying = AuditHashSecret::new(vec![0x42; 32]).expect("the test audit hash secret");
    let profiles = AuthorizationProfiles {
        reads_scope: "booking-read".to_owned(),
        availability_scope: None,
        explain_scope: "booking-explain".to_owned(),
        appointment_read_profiles: operational_profiles,
        busy_import_profiles: busy_profiles.clone(),
    };
    let authenticator = Arc::new(
        BookingAuthenticator::new(
            profiles,
            vec![IssuerSource::new(
                "main",
                TokenVerifierConfig::access_token_profile(
                    ISSUER,
                    vec![AUDIENCE.to_owned()],
                    vec![Algorithm::HS256],
                    vec!["at+jwt".to_owned()],
                )
                .with_scope_claim("registry_scopes")
                .with_allowed_clients(vec![CLIENT.to_owned()]),
                Arc::new(JwksFetcher::new_static(
                    serde_json::from_value(json!({"keys": [{
                        "kty": "oct",
                        "kid": "test",
                        "alg": "HS256",
                        "use": "sig",
                        "k": URL_SAFE_NO_PAD.encode(SECRET),
                    }]}))
                    .expect("the test signing keys"),
                    JwksFetcherConfig::defaults(),
                )),
                DeclaredKinds::None,
                AUDIENCE,
            )],
        )
        .expect("authenticator builds"),
    );
    let service = Arc::new(
        BookingService::new(
            store,
            policy,
            PROJECT_ID.to_owned(),
            i64::try_from(fx.revision).expect("the revision fits i64"),
            digest,
            AuditKeyHasher::Keyed(keying),
            fx.audit.clone(),
            7,
            &authenticator,
        )
        .with_hooks(fx.hooks.clone()),
    );
    let http = router(HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_booking::config::DEFAULT_POSTURE,
        ),
        service,
        authenticator: Arc::clone(&authenticator),
    });
    (http, authenticator)
}

fn operational_query_without_profile(
    service: &str,
    location: &str,
    resource: Option<&str>,
) -> String {
    let start = pinned_now();
    let end = pinned_now() + TimeDelta::days(1);
    let mut uri = format!(
        "/v1/operational/appointments?service={service}&location={location}&start={}&end={}&timeBasis=displayed",
        stamp(start),
        stamp(end),
    );
    if let Some(resource) = resource {
        uri.push_str(&format!("&resource={resource}"));
    }
    uri
}

#[tokio::test]
async fn an_ambiguous_route_answers_400_with_the_admitted_profile_ids() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let busy = profiles();
    let (http, auth) = source_router_with_auth(&fx, &busy, BTreeMap::new());
    let token = operational_token("calendar-importer", BUSY_SCOPE);
    let request = reconciliation(0, "fresh", first, json!([]));

    for uri in ["/v1/source-busy/preview", "/v1/source-busy/apply"] {
        let (status, headers, body) = send_raw(
            http.clone(),
            "POST",
            uri,
            Some(&token),
            Some(request.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(body["code"], "access-profile.ambiguous", "{uri}: {body}");
        assert_eq!(
            body["type"],
            "https://id.registrystack.org/problems/registry-booking/access-profile/ambiguous"
        );
        assert_eq!(body["title"], "Ambiguous access profile");
        assert_eq!(body["status"], 400);
        assert_eq!(
            body["accessProfiles"],
            json!(["calendar-a", "calendar-b"]),
            "{uri}: {body}"
        );
    }
    assert_eq!(
        refusal_total(&auth),
        0,
        "ambiguity is not counted as a refusal"
    );

    // Operational route with two admitting profiles and no default.
    let op_token = operational_token(
        "ops-user",
        "booking-appointments-desk booking-appointments-supervisor",
    );
    let op_uri = operational_query_without_profile("registry-update", "north-counter", None);
    let (status, headers, body) =
        send_raw(fx.http.clone(), "GET", &op_uri, Some(&op_token), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(body["code"], "access-profile.ambiguous", "{body}");
    assert_eq!(body["accessProfiles"], json!(["desk", "supervisor"]));
    assert_eq!(
        refusal_total(&fx.authenticator),
        0,
        "operational ambiguity is not counted as a refusal"
    );
}

#[tokio::test]
async fn a_route_where_one_profile_admits_is_served_without_a_selector() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let mut busy = profiles();
    busy.get_mut("calendar-a").unwrap().scope = "booking-busy-a".to_owned();
    busy.get_mut("calendar-b").unwrap().scope = "booking-busy-b".to_owned();
    let (http, _) = source_router_with_auth(&fx, &busy, BTreeMap::new());
    let token = operational_token("calendar-importer", "booking-busy-a");
    let request = reconciliation(0, "fresh", first, json!([]));

    let (status, _, preview) = send_raw(
        http.clone(),
        "POST",
        "/v1/source-busy/preview",
        Some(&token),
        Some(request.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["sourceId"], "calendar-a");

    let (status, _, applied) = send_raw(
        http,
        "POST",
        "/v1/source-busy/apply",
        Some(&token),
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["sourceId"], "calendar-a");

    let op_token = operational_token("ops-user", "booking-appointments-desk");
    let op_uri = operational_query_without_profile("registry-update", "north-counter", None);
    let (status, _, page) = send_raw(fx.http.clone(), "GET", &op_uri, Some(&op_token), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
}

#[tokio::test]
async fn the_default_profile_wins_when_it_is_among_several_that_admit() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let make_busy = |source_id: &str, scope: &str, is_default: bool| -> BusyImportProfileConfig {
        serde_json::from_value(json!({
            "scope": scope,
            "sourceId": source_id,
            "resources": ["station-1"],
            "maximumPastDays": 2,
            "maximumFutureDays": 60,
            "maximumSpanDays": 7,
            "maximumFreshnessMinutes": 120,
            "default": is_default,
        }))
        .expect("busy profile config parses default flag")
    };
    let busy = BTreeMap::from([
        (
            "calendar-a".to_owned(),
            make_busy("calendar-a", "busy-a", false),
        ),
        (
            "calendar-b".to_owned(),
            make_busy("calendar-b", "busy-b", true),
        ),
        (
            "calendar-c".to_owned(),
            make_busy("calendar-c", "busy-c", false),
        ),
    ]);
    let (http, _) = source_router_with_auth(&fx, &busy, BTreeMap::new());
    let request = reconciliation(0, "fresh", first, json!([]));

    // When the default profile is among those that admit, it wins.
    let token_with_default = operational_token("calendar-importer", "busy-a busy-b");
    let (status, _, preview) = send_raw(
        http.clone(),
        "POST",
        "/v1/source-busy/preview",
        Some(&token_with_default),
        Some(request.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["sourceId"], "calendar-b");

    // When the default profile is NOT among those that admit, ambiguity still answers 400.
    let token_without_default = operational_token("calendar-importer", "busy-a busy-c");
    let (status, _, ambiguous) = send_raw(
        http,
        "POST",
        "/v1/source-busy/preview",
        Some(&token_without_default),
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{ambiguous}");
    assert_eq!(ambiguous["code"], "access-profile.ambiguous");
    assert_eq!(
        ambiguous["accessProfiles"],
        json!(["calendar-a", "calendar-c"])
    );

    // Same on operational appointments.
    let make_op = |scope: &str, is_default: bool| -> OperationalReadProfileConfig {
        serde_json::from_value(json!({
            "scope": scope,
            "maximumPastDays": 7,
            "maximumFutureDays": 31,
            "maximumSpanDays": 7,
            "permissions": [{
                "service": "registry-update",
                "location": "north-counter",
                "resources": {"type": "unrestricted"}
            }],
            "projection": {"fields": ["resource"]},
            "default": is_default
        }))
        .expect("operational profile config parses default flag")
    };
    let op_profiles = BTreeMap::from([
        ("alpha".to_owned(), make_op("op-alpha", false)),
        ("beta".to_owned(), make_op("op-beta", true)),
    ]);
    let (op_http, _) = source_router_with_auth(&fx, &BTreeMap::new(), op_profiles);
    let op_token = operational_token("ops-user", "op-alpha op-beta");
    let op_uri = operational_query_without_profile("registry-update", "north-counter", None);
    let (status, _, page) = send_raw(op_http, "GET", &op_uri, Some(&op_token), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
}

#[tokio::test]
async fn the_ambiguity_answer_names_only_profiles_the_token_admits() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let mut busy = profiles();
    busy.get_mut("calendar-a").unwrap().scope = "busy-a".to_owned();
    busy.get_mut("calendar-b").unwrap().scope = "busy-b".to_owned();
    let mut third = busy["calendar-a"].clone();
    third.scope = "busy-c".to_owned();
    third.source_id = "calendar-c".to_owned();
    busy.insert("calendar-c".to_owned(), third);

    let (http, _) = source_router_with_auth(&fx, &busy, BTreeMap::new());
    let token = operational_token("calendar-importer", "busy-a busy-c");
    let request = reconciliation(0, "fresh", first, json!([]));
    let (status, _, body) = send_raw(
        http,
        "POST",
        "/v1/source-busy/preview",
        Some(&token),
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "access-profile.ambiguous");
    assert_eq!(body["accessProfiles"], json!(["calendar-a", "calendar-c"]));
}

#[tokio::test]
async fn the_ambiguity_answer_is_the_same_for_an_existing_and_a_missing_resource() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let busy = profiles();
    let (http, _) = source_router_with_auth(&fx, &busy, BTreeMap::new());
    let token = operational_token("calendar-importer", BUSY_SCOPE);

    let existing = reconciliation(0, "fresh", first, json!([]));
    let mut missing = existing.clone();
    missing["coverage"]["resources"] = json!(["missing-station"]);

    let (s1, h1, mut b1) = send_raw(
        http.clone(),
        "POST",
        "/v1/source-busy/preview",
        Some(&token),
        Some(existing),
    )
    .await;
    let (s2, h2, mut b2) = send_raw(
        http,
        "POST",
        "/v1/source-busy/preview",
        Some(&token),
        Some(missing),
    )
    .await;
    assert_eq!(s1, StatusCode::BAD_REQUEST);
    assert_eq!(s1, s2);
    assert_eq!(h1.get("cache-control"), h2.get("cache-control"));
    b1.as_object_mut().unwrap().remove("traceId");
    b2.as_object_mut().unwrap().remove("traceId");
    assert_eq!(b1, b2);
    assert_eq!(b1["code"], "access-profile.ambiguous");

    // Operational route: existing vs missing service/location/resource.
    let op_token = operational_token(
        "ops-user",
        "booking-appointments-desk booking-appointments-supervisor",
    );
    let existing_uri =
        operational_query_without_profile("registry-update", "north-counter", Some("station-1"));
    let missing_uri = operational_query_without_profile(
        "no-such-service",
        "no-such-location",
        Some("missing-station"),
    );
    let (os1, _, mut ob1) =
        send_raw(fx.http.clone(), "GET", &existing_uri, Some(&op_token), None).await;
    let (os2, _, mut ob2) =
        send_raw(fx.http.clone(), "GET", &missing_uri, Some(&op_token), None).await;
    assert_eq!(os1, StatusCode::BAD_REQUEST);
    assert_eq!(os1, os2);
    ob1.as_object_mut().unwrap().remove("traceId");
    ob2.as_object_mut().unwrap().remove("traceId");
    assert_eq!(ob1, ob2);
    assert_eq!(ob1["code"], "access-profile.ambiguous");
}

#[tokio::test]
async fn retired_profile_query_parameter_is_refused_as_invalid_request() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let busy = profiles();
    let (http, _) = source_router_with_auth(&fx, &busy, BTreeMap::new());
    let token = operational_token("calendar-importer", BUSY_SCOPE);
    let request = reconciliation(0, "fresh", first, json!([]));

    for uri in [
        "/v1/source-busy/preview?profile=calendar-a",
        "/v1/source-busy/apply?profile=calendar-a",
    ] {
        let (status, _, body) = send_raw(
            http.clone(),
            "POST",
            uri,
            Some(&token),
            Some(request.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["code"], "request.invalid", "{uri}: {body}");
    }

    let op_token = operational_token("ops-user", "booking-appointments-desk");
    let op_uri = format!(
        "{}&profile=desk",
        operational_query_without_profile("registry-update", "north-counter", None)
    );
    let (status, _, body) = send_raw(fx.http.clone(), "GET", &op_uri, Some(&op_token), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "request.invalid", "{body}");
}

#[tokio::test]
async fn a_valid_caller_admitted_by_no_profile_answers_403() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let busy = profiles();
    let (http, _) = source_router_with_auth(&fx, &busy, BTreeMap::new());
    let request = reconciliation(0, "fresh", first, json!([]));

    let (status, headers, body) = send_raw(
        http,
        "POST",
        "/v1/source-busy/preview",
        Some(&fx.reader),
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(headers.get("www-authenticate").is_none());
    assert_eq!(body["code"], "profile.not-authorized", "{body}");

    let op_uri = operational_query_without_profile("registry-update", "north-counter", None);
    let (status, headers, body) =
        send_raw(fx.http.clone(), "GET", &op_uri, Some(&fx.reader), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(headers.get("www-authenticate").is_none());
    assert_eq!(body["code"], "profile.not-authorized", "{body}");
}

#[tokio::test]
async fn an_anonymous_request_still_answers_401() {
    let fx = fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 700).await;
    let busy = profiles();
    let (http, _) = source_router_with_auth(&fx, &busy, BTreeMap::new());
    let request = reconciliation(0, "fresh", first, json!([]));

    let (status, headers, body) =
        send_raw(http, "POST", "/v1/source-busy/preview", None, Some(request)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(
        headers
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );
    assert_eq!(body["code"], "authentication.refused", "{body}");

    let op_uri = operational_query_without_profile("registry-update", "north-counter", None);
    let (status, headers, body) = send_raw(fx.http.clone(), "GET", &op_uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(
        headers
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );
    assert_eq!(body["code"], "authentication.refused", "{body}");
}

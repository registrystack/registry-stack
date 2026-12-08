// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_scheduling::config::RuntimeConfig;

const AVAILABILITY_SCOPE: &str = "scheduling:public-availability";
const SERVICE_PRINCIPAL: &str = "principal-public-availability";

fn public_router(fx: &Fixture) -> Router {
    let runtime = include_str!(
        "../../../../products/scheduling/examples/standalone-exact-time/runtime.example.yaml"
    )
    .replacen(
        "  oidc:\n",
        &format!("  oidc:\n    readsScope: scheduling-read\n    explainScope: scheduling-explain\n    availabilityScope: {AVAILABILITY_SCOPE}\n"),
        1,
    );
    let loaded = RuntimeConfig::loader(DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    })
    .parse_str::<RuntimeConfig>(&runtime, |_| None)
    .expect("the configured availability scope loads");
    let profiles = AuthorizationProfiles::from(&loaded.config.authentication.oidc);
    fx.http_authenticating(authenticator_with_profiles(profiles, DeclaredKinds::None))
}

async fn get(http: &Router, uri: &str, token: &str) -> (StatusCode, Value) {
    send(
        http.clone(),
        "GET".into(),
        uri.into(),
        token.into(),
        None,
        None,
    )
    .await
}

#[tokio::test]
async fn the_availability_scope_reads_only_the_bounded_availability_route() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (appointment, _) = booked(&fx, 480, 620, "public-scope-existing").await;
    let initial_counts = committed_row_counts(&fx).await;
    let available = format!("{}&limit=1", availability_uri(OFFERING, 300, 440));
    let token = operational_token(SERVICE_PRINCIPAL, AVAILABILITY_SCOPE);

    // The feature is closed in deployments that omit the new scope.
    let (status, _) = fx.get(&available, &token).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "GET /v1/availability without a configured scope"
    );

    let http = public_router(&fx);
    assert_eq!(
        get(&http, "/v1/services", &fx.reader).await.0,
        StatusCode::OK
    );
    let (status, ordinary) = get(&http, &available, &fx.reader).await;
    assert_eq!(status, StatusCode::OK, "{ordinary}");
    let (status, public) = get(&http, &available, &token).await;
    assert_eq!(status, StatusCode::OK, "{public}");
    assert_eq!(public["items"], ordinary["items"]);
    assert_eq!(public["items"].as_array().expect("items").len(), 1);
    for (credential, expected) in [
        (&fx.reader, StatusCode::OK),
        (&token, StatusCode::FORBIDDEN),
    ] {
        let (status, _) = send(
            http.clone(),
            "HEAD".into(),
            available.clone(),
            credential.clone(),
            None,
            None,
        )
        .await;
        assert_eq!(status, expected, "HEAD retains the standing read scope");
    }
    let cursor = public["nextCursor"].as_str().expect("cursor");
    let (status, continued) = get(&http, &format!("{available}&cursor={cursor}"), &token).await;
    assert_eq!(status, StatusCode::OK, "{continued}");
    assert_ne!(continued["items"], public["items"]);
    let changed = format!("{}&cursor={cursor}", availability_uri(OFFERING, 300, 460));
    let (status, problem) = get(&http, &changed, &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["code"], "cursor.invalid");
    let (status, problem) = get(
        &http,
        &availability_uri("unlisted-offering", 300, 440),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{problem}");

    for (route, path) in [
        ("GET /v1/services", "/v1/services".to_owned()),
        ("GET /v1/offerings", "/v1/offerings".to_owned()),
        ("GET /v1/locations", "/v1/locations".to_owned()),
        ("GET /v1/resources", "/v1/resources".to_owned()),
        (
            "GET /v1/appointments by external reference",
            appointments_by_reference_uri("registered-case", 1, None),
        ),
        (
            "GET /v1/appointments/{appointment}",
            format!("/v1/appointments/{appointment}"),
        ),
        (
            "GET /v1/availability/explain",
            format!(
                "/v1/availability/explain?offering={OFFERING}&start={}",
                stamp(slot)
            ),
        ),
    ] {
        let (status, problem) = get(&http, &path, &token).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{route}");
        assert!(
            problem["code"] == "profile.not-authorized",
            "{route}: expected profile.not-authorized"
        );
    }
    for (path, body, code) in [
        (
            "/v1/availability/preview",
            json!({"offering": OFFERING, "start": stamp(slot)}),
            "profile.not-authorized",
        ),
        (
            "/v1/holds",
            admission(&fx, OFFERING, slot),
            "operation.not-authorized",
        ),
        (
            "/v1/appointments",
            json!({"admission": admission(&fx, OFFERING, slot)}),
            "operation.not-authorized",
        ),
    ] {
        let (status, problem) = send(
            http.clone(),
            "POST".into(),
            path.into(),
            token.clone(),
            Some("public-scope-ceiling".into()),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "POST {path}");
        assert!(problem["code"] == code, "POST {path}: expected {code}");
    }
    assert_eq!(committed_row_counts(&fx).await, initial_counts);
}

#[tokio::test]
async fn a_public_availability_answer_requires_a_value_free_audit_receipt() {
    let fx = fixture().await;
    let http = public_router(&fx);
    let uri = availability_uri(OFFERING, 300, 440);
    let token = operational_token(SERVICE_PRINCIPAL, AVAILABILITY_SCOPE);

    let standing = get(&http, &uri, &fx.reader).await;
    assert_eq!(standing.0, StatusCode::OK);
    assert!(fx.capture.entries().is_empty());

    let response = http
        .clone()
        .oneshot(
            Request::builder()
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("user-agent", "synthetic-visitor-agent")
                .header(
                    "traceparent",
                    "00-11111111111111111111111111111111-2222222222222222-01",
                )
                .body(Body::empty())
                .expect("valid HTTP request"),
        )
        .await
        .expect("in-process router answers");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let entries = fx.capture.entries();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry["schema"], SCHEDULING_AUDIT_SCHEMA);
    assert_eq!(entry["phase"], "response");
    let actor = entry["record"]["actor"]
        .as_str()
        .expect("service pseudonym");
    assert_ne!(actor, SERVICE_PRINCIPAL);
    assert_eq!(
        entry["record"],
        json!({"operation": "availability.read", "actor": actor, "outcome": "allowed"})
    );
    for value in [
        SERVICE_PRINCIPAL,
        OFFERING,
        "synthetic-visitor-agent",
        "11111111111111111111111111111111",
    ] {
        assert!(!entry.to_string().contains(value));
    }

    fx.capture.refuse_after(entries.len());
    let (status, problem) = get(&http, &uri, &token).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    assert!(problem.get("items").is_none());
    assert_eq!(get(&http, &uri, &fx.reader).await.0, StatusCode::OK);
}

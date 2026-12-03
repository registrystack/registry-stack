use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use registry_breg_client::{
    BRegAsOfListRequest, BRegBoundingBox, BRegGeoJsonListRequest, BRegGeoJsonOptions,
    BRegRecordOptions, BRegRelationshipListRequest, BRegSnapshotListRequest, BaseRegistryClient,
    BaseRegistryClientConfig, BaseRegistryClientError, TransportKind,
};
use registry_platform_httputil::client::{BearerToken, TokenError, TokenProvider};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use url::Url;

const RECORD_ID: &str = "00000000-0000-4000-8000-000000000001";
const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const LINK: &str = "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </prefix/v1/schemas/company>; rel=\"describedby\"";

#[derive(Debug)]
struct CountingToken(AtomicUsize);

#[async_trait]
impl TokenProvider for CountingToken {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        BearerToken::new("token")
    }
}

#[derive(Clone)]
struct StateData(Arc<Mutex<Vec<String>>>);

async fn handler(State(state): State<StateData>, request: Request<Body>) -> Response<Body> {
    let uri = request.uri().to_string();
    let accept = request
        .headers()
        .get("accept")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    state.0.lock().unwrap().push(format!("{accept} {uri}"));
    if accept == "application/geo+json" {
        let list = !uri.contains(RECORD_ID);
        let mut document = if list {
            json!({
                "type":"FeatureCollection",
                "features":[feature(Value::Null)],
                "numberReturned":1,
                "registry":{"pageInfo":{"nextCursor": if uri.contains("cursor") { Value::Null } else { json!("geo-next") }}}
            })
        } else {
            feature(Value::Null)
        };
        if uri.contains("large-geojson") {
            if list {
                document["features"][0]["properties"]["padding"] =
                    json!("x".repeat(2 * 1024 * 1024));
            } else {
                document["properties"]["padding"] = json!("x".repeat(2 * 1024 * 1024));
            }
        }
        return response("application/geo+json", document, false, false);
    }

    let collection = uri.contains(":current")
        || uri.contains(":as-of")
        || uri.contains(":snapshot")
        || uri.contains("/related");
    let mut document = if collection {
        json!({
            "items":[record()],
            "pageInfo":{"nextCursor": if uri.contains("cursor") { Value::Null } else { json!("next") }},
            "meta":meta()
        })
    } else {
        json!({"data":record(),"meta":meta()})
    };
    if uri.contains(":snapshot") {
        document["snapshot"] = json!("breg1_00000000-0000-4000-8000-000000000002");
        if uri.contains("timestamp-normalized") || uri.contains("timestamp-mismatch") {
            document["validAt"] = if uri.contains("timestamp-mismatch") {
                json!("2026-09-10T00:00:01Z")
            } else {
                json!("2026-09-10T00:00:00Z")
            };
        }
    }
    let etag = !collection && !uri.contains("/revisions/");
    response("application/json", document, true, etag)
}

fn feature(geometry: Value) -> Value {
    json!({
        "type":"Feature", "id":RECORD_ID, "geometry":geometry,
        "properties":{"label":"one"}, "registry":{"revision":1}
    })
}

fn record() -> Value {
    json!({"recordId":RECORD_ID,"revisionId":"1","domainData":{"label":"one"}})
}

fn meta() -> Value {
    json!({"registryId":"registry","datasetId":"dataset","recordTypeId":"company"})
}

fn response(media: &str, value: Value, link: bool, etag: bool) -> Response<Body> {
    let mut response = Response::new(Body::from(serde_json::to_vec(&value).unwrap()));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert("content-type", media.parse().unwrap());
    response
        .headers_mut()
        .insert("traceparent", TRACEPARENT.parse().unwrap());
    if link {
        response.headers_mut().insert("link", LINK.parse().unwrap());
    }
    if etag {
        response
            .headers_mut()
            .insert("etag", "\"breg-record\"".parse().unwrap());
    }
    response
}

async fn client(provider: Arc<CountingToken>) -> (BaseRegistryClient, Arc<Mutex<Vec<String>>>) {
    client_with_maximum_response_bytes(
        provider,
        registry_breg_client::DEFAULT_MAXIMUM_RESPONSE_BYTES,
    )
    .await
}

async fn client_with_maximum_response_bytes(
    provider: Arc<CountingToken>,
    maximum: u64,
) -> (BaseRegistryClient, Arc<Mutex<Vec<String>>>) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = StateData(captured.clone());
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(any(handler)).with_state(state),
        )
        .await
        .unwrap();
    });
    let config = BaseRegistryClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/prefix")).unwrap(),
    )
    .with_token_provider(provider)
    .with_maximum_response_bytes(maximum);
    (BaseRegistryClient::new(config).unwrap(), captured)
}

#[tokio::test]
async fn snapshot_valid_at_uses_the_servers_canonical_utc_representation() {
    let provider = Arc::new(CountingToken(AtomicUsize::new(0)));
    let (client, captured) = client(provider).await;
    let request = BRegSnapshotListRequest::default()
        .valid_at("2026-09-10T00:00:00.000Z")
        .unwrap();

    let page = client
        .list_snapshot_records("timestamp-normalized", &request)
        .await
        .expect("equivalent canonical server validAt");
    assert_eq!(page.value.valid_at.as_deref(), Some("2026-09-10T00:00:00Z"));
    let continuation = page
        .value
        .continuation
        .as_ref()
        .expect("snapshot response has another page");
    assert_eq!(
        serde_json::to_value(continuation).unwrap()["validAt"],
        "2026-09-10T00:00:00Z"
    );
    let continued = client
        .continue_snapshot_list(continuation)
        .await
        .expect("normalized validAt identity survives continuation");
    assert_eq!(
        continued.value.valid_at.as_deref(),
        Some("2026-09-10T00:00:00Z")
    );
    assert!(captured
        .lock()
        .unwrap()
        .iter()
        .any(|value| value.contains("validAt=2026-09-10T00%3A00%3A00Z")));

    let error = client
        .list_snapshot_records("timestamp-mismatch", &request)
        .await
        .expect_err("a different instant must remain a protocol failure");
    assert!(matches!(error, BaseRegistryClientError::Protocol { .. }));
}

#[tokio::test]
async fn geojson_uses_the_configured_response_body_bound() {
    let provider = Arc::new(CountingToken(AtomicUsize::new(0)));
    let high_limit = 3 * 1024 * 1024;
    let (client, _) = client_with_maximum_response_bytes(provider.clone(), high_limit).await;
    let feature = client
        .get_geojson_record("large-geojson", RECORD_ID, &BRegGeoJsonOptions::default())
        .await
        .expect("configured bound above two MiB permits the response");
    assert_eq!(
        feature.value.properties["padding"].as_str().unwrap().len(),
        2 * 1024 * 1024
    );
    let first = client
        .list_geojson_records(
            "large-geojson",
            &BRegGeoJsonListRequest::default().limit(1).unwrap(),
        )
        .await
        .expect("configured bound applies to a GeoJSON collection");
    assert_eq!(
        first.value.value.features[0].properties["padding"]
            .as_str()
            .unwrap()
            .len(),
        2 * 1024 * 1024
    );
    let continued = client
        .continue_geojson_list(first.value.continuation.as_ref().unwrap())
        .await
        .expect("configured bound applies to GeoJSON continuation pages");
    assert_eq!(
        continued.value.value.features[0].properties["padding"]
            .as_str()
            .unwrap()
            .len(),
        2 * 1024 * 1024
    );

    let (client, _) = client_with_maximum_response_bytes(provider, 2 * 1024 * 1024).await;
    let error = client
        .get_geojson_record("large-geojson", RECORD_ID, &BRegGeoJsonOptions::default())
        .await
        .expect_err("configured body bound remains enforced");
    assert!(matches!(
        error,
        BaseRegistryClientError::Transport {
            kind: TransportKind::ResponseTooLarge
        }
    ));
    let error = client
        .continue_geojson_list(first.value.continuation.as_ref().unwrap())
        .await
        .expect_err("configured body bound remains enforced for continuation pages");
    assert!(matches!(
        error,
        BaseRegistryClientError::Transport {
            kind: TransportKind::ResponseTooLarge
        }
    ));
}

#[tokio::test]
async fn invalid_operation_specific_inputs_fail_before_token_or_io() {
    let provider = Arc::new(CountingToken(AtomicUsize::new(0)));
    let (client, captured) = client(provider.clone()).await;
    assert!(client
        .get_record_revision("companies", RECORD_ID, 0, &BRegRecordOptions::default())
        .await
        .is_err());
    assert!(client
        .list_relationship_records(
            "companies",
            RECORD_ID,
            "../related",
            &BRegRelationshipListRequest::default(),
        )
        .await
        .is_err());
    assert_eq!(provider.0.load(Ordering::SeqCst), 0);
    assert!(captured.lock().unwrap().is_empty());
}

#[tokio::test]
async fn read_routes_retain_operation_representation_and_snapshot_identity() {
    let provider = Arc::new(CountingToken(AtomicUsize::new(0)));
    let (client, captured) = client(provider).await;
    let bbox = BRegBoundingBox::new("100.1", "13.1", "100.2", "13.2").unwrap();
    let geo = BRegGeoJsonListRequest::default()
        .options(BRegGeoJsonOptions::default().access_profile("map").unwrap())
        .bbox(bbox)
        .limit(1)
        .unwrap();
    let first = client
        .list_geojson_records("companies", &geo)
        .await
        .unwrap();
    assert!(first.value.value.features[0].geometry.is_none());
    assert!(first.metadata.etag().is_none());
    client
        .continue_geojson_list(first.value.continuation.as_ref().unwrap())
        .await
        .unwrap();

    let as_of = BRegAsOfListRequest::new("2026-09-10T00:00:00Z")
        .unwrap()
        .options(
            BRegRecordOptions::default()
                .access_profile("reader")
                .unwrap(),
        );
    let first_as_of = client
        .list_records_as_of("companies", &as_of)
        .await
        .unwrap();
    let continuation = first_as_of
        .value
        .continuation
        .as_ref()
        .expect("next as-of page");
    client.continue_as_of_list(continuation).await.unwrap();
    let relationship = BRegRelationshipListRequest::default().limit(1).unwrap();
    client
        .list_relationship_records("companies", RECORD_ID, "related", &relationship)
        .await
        .unwrap();
    let snapshot = client
        .list_snapshot_records(
            "companies",
            &BRegSnapshotListRequest::default().limit(1).unwrap(),
        )
        .await
        .unwrap();
    let token = snapshot.value.continuation.as_ref().unwrap();
    let second = client.continue_snapshot_list(token).await.unwrap();
    assert_eq!(second.value.snapshot, snapshot.value.snapshot);

    client
        .get_record_revision("companies", RECORD_ID, 1, &BRegRecordOptions::default())
        .await
        .unwrap();
    let get_options = BRegRecordOptions::default();
    client
        .get_record("companies", RECORD_ID, &get_options)
        .await
        .unwrap();

    let captured = captured.lock().unwrap();
    assert!(captured.iter().any(|value| value == "application/geo+json /prefix/v1/records/companies?accessProfile=map&limit=1&bbox=100.1%2C13.1%2C100.2%2C13.2"));
    assert!(captured.iter().any(|value| value
        == "application/geo+json /prefix/v1/records/companies?accessProfile=map&cursor=geo-next"));
    assert!(captured.iter().any(|value| value
        .ends_with("/companies:as-of?accessProfile=reader&asOf=2026-09-10T00%3A00%3A00Z")));
    assert!(captured
        .iter()
        .any(|value| value.ends_with("/companies:as-of?accessProfile=reader&cursor=next")));
    assert!(captured
        .iter()
        .any(|value| value.contains(&format!("/companies/{RECORD_ID}/related?limit=1"))));
    assert!(captured
        .iter()
        .any(|value| value.contains("/companies:snapshot?cursor=next")));
    assert!(captured
        .iter()
        .any(|value| value.ends_with(&format!("/companies/{RECORD_ID}"))));
}

fn problem_for(status: u16) -> Response<Body> {
    let code = registry_breg_client::BRegProblemCode::ALL
        .into_iter()
        .find(|code| code.status() == status)
        .expect("a registered problem code for the status");
    let body = json!({
        "type": format!(
            "https://id.registrystack.org/problems/registry-breg/{}",
            code.code().replace('.', "/")
        ),
        "title": match status { 403 => "Forbidden", 404 => "Not Found", _ => "Internal Server Error" },
        "status": status,
        "detail": "The request was refused.",
        "code": code.code(),
        "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
    });
    let mut reply = response("application/problem+json", body, false, false);
    *reply.status_mut() = StatusCode::from_u16(status).unwrap();
    reply
        .headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    reply
}

#[tokio::test]
async fn plain_reads_refuse_non_200_success_in_one_exchange() {
    // (status, answer with a problem document, answer with a malformed 200 body)
    let cases: [(u16, bool, bool); 8] = [
        (201, false, false),
        (202, false, false),
        (204, false, false),
        (206, false, false),
        (403, true, false),
        (404, true, false),
        (500, true, false),
        (200, false, true),
    ];
    for (status, problem, malformed) in cases {
        for list in [false, true] {
            let label = format!("status {status} malformed {malformed} list {list}");
            let seen = Arc::new(AtomicUsize::new(0));
            let counter = seen.clone();
            let app = Router::new().fallback(any(move |request: Request<Body>| {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    if problem {
                        return problem_for(status);
                    }
                    let single = request.uri().path().ends_with(RECORD_ID);
                    let value = if malformed {
                        json!({"unexpected":"shape"})
                    } else if single {
                        json!({"data":record(),"meta":meta()})
                    } else {
                        json!({"items":[record()],"pageInfo":{"nextCursor":null},"meta":meta()})
                    };
                    let mut reply = response("application/json", value, true, single);
                    *reply.status_mut() = StatusCode::from_u16(status).unwrap();
                    reply
                }
            }));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client =
                BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
                    Url::parse(&format!("http://{address}/prefix")).unwrap(),
                ))
                .unwrap();
            let error = if list {
                client
                    .list_records(
                        "companies",
                        &registry_breg_client::BRegListRequest::default(),
                    )
                    .await
                    .map(|_| ())
            } else {
                client
                    .get_record("companies", RECORD_ID, &BRegRecordOptions::default())
                    .await
                    .map(|_| ())
            }
            .expect_err(&label);
            if problem {
                assert!(
                    matches!(&error, BaseRegistryClientError::Problem { status: got, .. } if *got == status),
                    "{label}: {error:?}"
                );
            } else if malformed {
                assert!(
                    matches!(
                        &error,
                        BaseRegistryClientError::Protocol {
                            status: 200,
                            failure: registry_breg_client::BRegProtocolFailure::Body,
                            ..
                        }
                    ),
                    "{label}: {error:?}"
                );
            } else {
                assert!(
                    matches!(&error, BaseRegistryClientError::Protocol { status: got, .. } if *got == status),
                    "{label}: {error:?}"
                );
            }
            assert_eq!(seen.load(Ordering::SeqCst), 1, "{label}");
            server.abort();
        }
    }
}

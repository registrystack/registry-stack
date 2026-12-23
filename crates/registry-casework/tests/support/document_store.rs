// SPDX-License-Identifier: Apache-2.0
//! A document store under the test's control. It keeps the service's upload
//! contract (one document per idempotency key, content checked against its
//! declared length and digest) and lets a test hold it in one state.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header::CONTENT_TYPE, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use registry_casework::DocumentStore;
use registry_casework_core::ContentDigest;
use registry_documents_client::{type_uri, ProblemCode};
use registry_platform_config::Posture;
use registry_platform_httputil::client::StaticToken;
use registry_platform_httputil::PeerPolicy;
use serde_json::{json, Value};
use tokio::sync::Notify;
use uuid::Uuid;

const TRACEPARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
pub const SERVICE_SUBJECT: &str = "casework-service";

pub fn digest(bytes: &[u8]) -> String {
    ContentDigest::for_bytes(bytes).as_str().to_owned()
}

#[derive(Clone)]
pub struct StoredDocument {
    pub key: String,
    pub reservation: Value,
    pub status: &'static str,
    pub content: Option<Vec<u8>>,
    /// Someone else than Casework is its custodian, for as long as it lasts.
    pub another_custodian: bool,
}

#[derive(Default)]
pub struct Controls {
    /// Every call answers 503.
    pub down: bool,
    /// Every call is accepted and never answered.
    pub silent: bool,
    /// The content is stored and the reply is lost.
    pub lose_upload_reply: bool,
    /// The reservation is made and the reply is lost.
    pub lose_reservation_reply: bool,
    /// The next reservation is made, and its reply waits for the test.
    pub pause_reservation: Option<Arc<Pause>>,
    /// The time to upload to every reservation made so far has passed.
    pub reservations_lapsed: bool,
    /// Every key used so far is past its retention.
    pub keys_expired: bool,
    /// Verification does not finish on its own.
    pub hold_verification: bool,
    /// The bytes a download returns in place of the stored ones.
    pub substitute: Option<Vec<u8>>,
    /// The policy of the store places new documents with someone else.
    pub another_custodian: bool,
    /// The bytes the store has room for, counting every document that is not
    /// erased with its declared length.
    pub quota: Option<u64>,
}

/// One reply held back: the test waits for `reached`, then lets it `go`.
#[derive(Default)]
pub struct Pause {
    pub reached: Notify,
    pub go: Notify,
}

#[derive(Default)]
pub struct Inner {
    pub documents: BTreeMap<Uuid, StoredDocument>,
    pub controls: Controls,
    /// Every call, as its method and purpose.
    pub calls: Vec<&'static str>,
}

#[derive(Clone, Default)]
pub struct FakeDocuments(Arc<Mutex<Inner>>);

impl FakeDocuments {
    pub fn with<T>(&self, change: impl FnOnce(&mut Inner) -> T) -> T {
        change(&mut self.0.lock().expect("the fake document store"))
    }

    pub fn set_status(&self, document_id: Uuid, status: &'static str) {
        self.with(|inner| {
            inner
                .documents
                .get_mut(&document_id)
                .expect("a stored document")
                .status = status;
        });
    }

    pub fn status(&self, document_id: Uuid) -> &'static str {
        self.with(|inner| inner.documents[&document_id].status)
    }

    /// Serve the store on loopback, beside an issuer of its token at
    /// `/oauth2/token`, and return its base URL.
    pub async fn serve(&self) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback listener");
        let address = listener.local_addr().expect("the listener address");
        let app = Router::new()
            .route("/oauth2/token", post(token))
            .route("/v1/documents", post(reserve))
            .route("/v1/documents/{id}", get(read))
            .route("/v1/documents/{id}/erasure", post(erase))
            .route("/v1/uploads/{id}/content", put(upload))
            .route(
                "/v1/documents/{id}/versions/{version}/content",
                get(content),
            )
            .layer(axum::extract::DefaultBodyLimit::disable())
            .layer(axum::middleware::from_fn_with_state(self.clone(), silence))
            .with_state(self.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.expect("the fake store") });
        format!("http://{address}/")
    }

    /// Serve the store and connect Casework to it.
    pub async fn connect(&self) -> DocumentStore {
        DocumentStore::new(
            self.serve().await.parse().expect("a URL"),
            PeerPolicy::from_posture(Posture::Production),
            Arc::new(StaticToken::new("synthetic-casework-token").expect("a token")),
            "case-files",
            serde_json::from_value(json!(SERVICE_SUBJECT)).expect("a subject"),
        )
        .expect("a document store connection")
    }

    fn enter(&self, call: &'static str, headers: &HeaderMap) -> Result<(), ProblemCode> {
        assert_eq!(
            headers["authorization"], "Bearer synthetic-casework-token",
            "Casework calls the document store as itself, never as its caller"
        );
        self.with(|inner| {
            inner.calls.push(call);
            if inner.controls.down {
                Err(ProblemCode::ServiceUnavailable)
            } else {
                Ok(())
            }
        })
    }
}

async fn token() -> Json<Value> {
    Json(json!({"access_token": "synthetic-casework-token",
                "token_type": "Bearer", "expires_in": 300}))
}

async fn silence(
    State(store): State<FakeDocuments>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let silent = store.with(|inner| {
        if inner.controls.silent {
            inner.calls.push("unanswered");
        }
        inner.controls.silent
    });
    if silent {
        std::future::pending::<()>().await;
    }
    next.run(request).await
}

fn problem(code: ProblemCode) -> Response {
    let status = code.http_status();
    (
        StatusCode::from_u16(status).expect("a status"),
        [
            (CONTENT_TYPE.as_str(), "application/problem+json"),
            ("traceparent", TRACEPARENT),
        ],
        json!({"type": type_uri(code.code()), "title": code.title(), "status": status,
               "detail": code.detail(), "code": code.code(),
               "traceId": "0af7651916cd43dd8448eb211c80319c"})
        .to_string(),
    )
        .into_response()
}

fn answer(status: StatusCode, body: Value) -> Response {
    (status, [("traceparent", TRACEPARENT)], Json(body)).into_response()
}

fn view(id: Uuid, document: &StoredDocument) -> Value {
    let requested = &document.reservation;
    let custodian = if document.another_custodian {
        json!({"subject": "somebody-else"})
    } else {
        requested["custodian"].clone()
    };
    let actions = if document.another_custodian {
        json!([])
    } else {
        json!(["request-erasure"])
    };
    json!({
        "id": id,
        "policy": {"id": requested["policyId"], "version": "1", "digest": digest(b"policy")},
        "custodian": custodian,
        "version": {
            "id": id, "status": document.status, "mediaType": requested["mediaType"],
            "expectedDigest": requested["expectedDigest"], "length": requested["length"],
            "reservedAt": "2026-10-22T08:00:00Z"},
        "actions": actions,
    })
}

async fn reserve(
    State(store): State<FakeDocuments>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(code) = store.enter("reserve", &headers) {
        return problem(code);
    }
    assert_eq!(body["custodian"]["subject"], SERVICE_SUBJECT);
    assert_eq!(body["policyId"], "case-files");
    for absent in ["label", "party", "issuingInstitution"] {
        assert!(body.get(absent).is_none(), "{absent} is never sent");
    }
    let key = headers["idempotency-key"].to_str().unwrap().to_owned();
    let (reply, pause) = store.with(|inner| (reservation(inner, key, body), pause(inner)));
    if let Some(pause) = pause {
        pause.reached.notify_one();
        pause.go.notified().await;
    }
    reply
}

fn pause(inner: &mut Inner) -> Option<Arc<Pause>> {
    inner.controls.pause_reservation.take()
}

fn reservation(inner: &mut Inner, key: String, body: Value) -> Response {
    let found = inner
        .documents
        .iter()
        .find(|(_, document)| document.key == key)
        .map(|(id, document)| (*id, document.reservation == body));
    if found.is_some() && inner.controls.keys_expired {
        return problem(ProblemCode::IdempotencyExpired);
    }
    if let Some((_, false)) = found {
        return problem(ProblemCode::IdempotencyKeyReused);
    }
    if let (None, Some(quota)) = (found, inner.controls.quota) {
        let declared = |reservation: &Value| reservation["length"].as_u64().expect("a length");
        let held: u64 = inner
            .documents
            .values()
            .filter(|document| document.status != "erased")
            .map(|document| declared(&document.reservation))
            .sum();
        if held + declared(&body) > quota {
            return problem(ProblemCode::CustodyQuotaExceeded);
        }
    }
    let window = if found.is_some() && inner.controls.reservations_lapsed {
        chrono::TimeDelta::hours(-1)
    } else {
        chrono::TimeDelta::hours(1)
    };
    let id = found.map_or_else(Uuid::new_v4, |(id, _)| id);
    let document = inner.documents.entry(id).or_insert(StoredDocument {
        key,
        reservation: body,
        status: "awaiting-content",
        content: None,
        another_custodian: inner.controls.another_custodian,
    });
    if inner.controls.lose_reservation_reply {
        return problem(ProblemCode::ServiceUnavailable);
    }
    answer(
        StatusCode::CREATED,
        json!({"document": view(id, document),
               "uploadPath": format!("/v1/uploads/{id}/content"),
               "uploadExpiresAt": (chrono::Utc::now() + window).to_rfc3339()}),
    )
}

async fn upload(
    State(store): State<FakeDocuments>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if let Err(code) = store.enter("upload", &headers) {
        return problem(code);
    }
    store.with(|inner| {
        let ready = !inner.controls.hold_verification;
        let document = inner.documents.get_mut(&id).expect("a reserved upload");
        if digest(&bytes) != document.reservation["expectedDigest"] {
            return problem(ProblemCode::UploadDigestMismatch);
        }
        document.content = Some(bytes.to_vec());
        document.status = if ready { "ready" } else { "pending" };
        if inner.controls.lose_upload_reply {
            return problem(ProblemCode::ServiceUnavailable);
        }
        answer(StatusCode::OK, view(id, &inner.documents[&id]))
    })
}

async fn read(
    State(store): State<FakeDocuments>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    if let Err(code) = store.enter("read", &headers) {
        return problem(code);
    }
    store.with(|inner| match inner.documents.get(&id) {
        Some(document) => answer(StatusCode::OK, view(id, document)),
        None => problem(ProblemCode::ResourceNotFound),
    })
}

async fn content(
    State(store): State<FakeDocuments>,
    Path((id, version)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Response {
    if let Err(code) = store.enter("content", &headers) {
        return problem(code);
    }
    assert_eq!(id, version, "the exact version is asked for");
    store.with(|inner| match inner.documents.get(&id) {
        Some(document) if document.status == "ready" => {
            let bytes = inner
                .controls
                .substitute
                .clone()
                .or_else(|| document.content.clone())
                .expect("stored content");
            (
                [
                    (CONTENT_TYPE.as_str(), "application/pdf"),
                    ("traceparent", TRACEPARENT),
                ],
                bytes,
            )
                .into_response()
        }
        Some(_) => problem(ProblemCode::DocumentVersionNotReleasable),
        None => problem(ProblemCode::ResourceNotFound),
    })
}

async fn erase(
    State(store): State<FakeDocuments>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    if let Err(code) = store.enter("erase", &headers) {
        return problem(code);
    }
    store.with(|inner| match inner.documents.get_mut(&id) {
        Some(document) => {
            document.status = "erased";
            document.content = None;
            answer(StatusCode::OK, view(id, &inner.documents[&id]))
        }
        None => problem(ProblemCode::ResourceNotFound),
    })
}

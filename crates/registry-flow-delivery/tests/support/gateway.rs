// SPDX-License-Identifier: Apache-2.0

//! A loopback-only SMS inbox. It deliberately sends no automatic report:
//! the test releases a signed report after checking Notifications’ pending state.
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use registry_platform_crypto::{constant_time_eq, mac::hmac_sha256};
use registry_platform_httputil::client::{build_client, OutboundOptions};
use serde_json::{json, Value};
use tokio::{net::TcpListener, time::sleep};
use uuid::Uuid;

use super::{secret, Deployment};

#[derive(Clone)]
struct Inbox {
    authorization: String,
    records: Arc<Mutex<Vec<Send>>>,
}

#[derive(Clone)]
pub struct Send {
    pub id: String,
    pub message: String,
    pub body: Value,
    key: String,
}

async fn receive(
    State(inbox): State<Inbox>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::BAD_REQUEST)
    };
    let supplied = header("authorization")?;
    if !constant_time_eq(
        supplied.as_bytes(),
        format!("Bearer {}", inbox.authorization).as_bytes(),
    ) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let key = header("idempotency-key")?;
    let message = header("x-request-id")?;
    let mut records = inbox.records.lock().unwrap();
    let id = if let Some(previous) = records.iter().find(|r| r.key == key) {
        if previous.body != body || previous.message != message {
            return Err(StatusCode::CONFLICT);
        }
        previous.id.clone()
    } else {
        let id = Uuid::new_v4().to_string();
        records.push(Send {
            id: id.clone(),
            message: message.into(),
            body,
            key: key.into(),
        });
        id
    };
    Ok(Json(json!({"id":id,"status":"queued"})))
}

pub struct Gateway {
    pub(super) bind: SocketAddr,
    pub(super) authorization: String,
    pub(super) key: String,
    inbox: Inbox,
    task: tokio::task::JoinHandle<()>,
}

impl Gateway {
    pub async fn start() -> Self {
        let authorization = secret();
        let inbox = Inbox {
            authorization: authorization.clone(),
            records: Arc::default(),
        };
        let app = Router::new()
            .route("/v1/messages", post(receive))
            .with_state(inbox.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bind = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            bind,
            authorization,
            key: secret(),
            inbox,
            task,
        }
    }

    pub fn len(&self) -> usize {
        self.inbox.records.lock().unwrap().len()
    }

    pub async fn receive(&self, index: usize) -> Send {
        for _ in 0..400 {
            if let Some(record) = self.inbox.records.lock().unwrap().get(index).cloned() {
                return record;
            }
            sleep(Duration::from_millis(100)).await;
        }
        panic!("no message reached the isolated gateway")
    }

    pub async fn report(&self, owner: &Deployment, send: &Send, valid: bool) -> StatusCode {
        let body = serde_json::to_vec(&json!({"id":send.id,"status":"delivered"})).unwrap();
        let mut signature = hmac_sha256(self.key.as_bytes(), &body);
        if !valid {
            signature[0] ^= 1;
        }
        let http = build_client(OutboundOptions {
            request_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
            user_agent: None,
            trusted_root_certificates: None,
        })
        .unwrap();
        http.post(format!(
            "{}/v1/provider-callbacks/sms-gateway",
            owner.port.origin()
        ))
        .header("content-type", "application/json")
        .header("x-gateway-signature", hex::encode(signature))
        .body(body)
        .send()
        .await
        .unwrap()
        .status()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

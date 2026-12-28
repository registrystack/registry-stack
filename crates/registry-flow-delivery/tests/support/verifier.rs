// SPDX-License-Identifier: Apache-2.0

//! An isolated, authenticated content verifier. Exactly one reviewed file
//! may enter custody. A second certificate receives a real owner rejection.
use std::sync::{Arc, OnceLock};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use registry_platform_config::sha256_uri;
use registry_platform_crypto::constant_time_eq;
use serde_json::{json, Value};
use tokio::net::TcpListener;

#[derive(Clone)]
struct Policy {
    authorization: String,
    digest: Arc<OnceLock<String>>,
}

async fn verify(
    State(policy): State<Policy>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, StatusCode> {
    let supplied = headers
        .get("authorization")
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !constant_time_eq(supplied.as_bytes(), policy.authorization.as_bytes()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let hash = sha256_uri(&body);
    if headers
        .get("x-content-sha256")
        .and_then(|v| v.to_str().ok())
        != hash.strip_prefix("sha256:")
        || headers.get("content-type").and_then(|v| v.to_str().ok()) != Some("application/pdf")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let approved = policy.digest.get() == Some(&hash) && body.starts_with(b"%PDF-");
    Ok(Json(
        json!({"verdict":if approved{"approved"}else{"rejected"}}),
    ))
}

pub struct Verifier {
    pub(super) url: String,
    pub(super) token: String,
    digest: Arc<OnceLock<String>>,
    task: tokio::task::JoinHandle<()>,
}

impl Verifier {
    pub async fn start() -> Self {
        let token = super::secret();
        let digest = Arc::new(OnceLock::new());
        let policy = Policy {
            authorization: format!("Bearer {token}"),
            digest: digest.clone(),
        };
        let app = Router::new()
            .route("/verify", post(verify))
            .with_state(policy);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/verify", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            url,
            token,
            digest,
            task,
        }
    }

    pub fn approve(&self, digest: &str) {
        self.digest
            .set(digest.to_owned())
            .expect("immutable file policy");
    }
}

impl Drop for Verifier {
    fn drop(&mut self) {
        self.task.abort();
    }
}

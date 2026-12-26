// SPDX-License-Identifier: Apache-2.0

//! A separate synthetic office for local delivery exercises. Each file belongs
//! to one installation with one OIDC issuer, audience and service principal.
//! The notification is the durable business effect. The short-lived receipt
//! can be pruned independently without reopening any business key.
use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use registry_flow_delivery::notification::{Acknowledgement, Notification};
use registry_platform_authcommon::parse_bearer_token;
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_oidc::{
    access_token_typ_set, public_jwks_document, Audience, JwksFetcher, JwksFetcherConfig,
    TokenVerifier, TokenVerifierConfig,
};
use registry_platform_yaml::Digest;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use uuid::Uuid;

const AUDIENCE: &str = "urn:local-office";
const SERVICE: &str = "address-notifier";

struct Office {
    path: PathBuf,
    verifier: TokenVerifier,
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args_os().skip(1);
    let jwks = std::fs::read(args.next().expect("public key set")).expect("read public key set");
    let keys = public_jwks_document(&jwks).expect("public keys");
    let config = TokenVerifierConfig::access_token_profile(
        "https://issuer.example.test",
        vec![AUDIENCE.into()],
        vec![jsonwebtoken::Algorithm::ES256],
        access_token_typ_set("at+jwt"),
    )
    .with_allowed_clients(vec![SERVICE.into()])
    .with_max_token_lifetime(Some(Duration::from_secs(300)));
    let verifier = TokenVerifier::new(
        config,
        Arc::new(JwksFetcher::new_static(
            serde_json::from_value(keys).expect("key set"),
            JwksFetcherConfig::defaults(),
        )),
    );
    let path = PathBuf::from(args.next().expect("private store path"));
    let db = Connection::open(&path).expect("open office store");
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS notifications (
            effect_key TEXT PRIMARY KEY NOT NULL,
            operation TEXT NOT NULL, event_ref TEXT NOT NULL, record_ref TEXT NOT NULL,
            UNIQUE (operation,event_ref)
        );
        CREATE TABLE IF NOT EXISTS receipts (
            effect_key TEXT PRIMARY KEY NOT NULL REFERENCES notifications,
            ack_ref TEXT NOT NULL, expires_at INTEGER NOT NULL
        );",
    )
    .expect("initialize office store");
    drop(db);
    let app = Router::new()
        .route("/v1/notifications", post(submit))
        .route("/v1/notifications/receipt", post(lookup))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(Arc::new(Office { path, verifier }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("{}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.expect("serve office");
}

type Reply = Result<Json<Acknowledgement>, StatusCode>;

async fn submit(State(office): State<Arc<Office>>, headers: HeaderMap, body: Bytes) -> Reply {
    office.handle(headers, body, true).await
}

async fn lookup(State(office): State<Arc<Office>>, headers: HeaderMap, body: Bytes) -> Reply {
    office.handle(headers, body, false).await
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, StatusCode> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(value)
}

impl Office {
    async fn handle(self: Arc<Self>, headers: HeaderMap, body: Bytes, write: bool) -> Reply {
        let bearer = parse_bearer_token(one(&headers, "authorization")?)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let caller = self
            .verifier
            .verify(bearer)
            .await
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let required = if write {
            "notification:write"
        } else {
            "notification:read"
        };
        if caller.claims.aud != Some(Audience::One(AUDIENCE.into()))
            || caller.claims.sub.as_deref() != Some(SERVICE)
            || caller
                .claims
                .extra
                .get("registry_actor_kind")
                .and_then(|v| v.as_str())
                != Some("service")
            || !caller.scopes.iter().any(|s| s == required)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let key =
            Digest::new(one(&headers, "idempotency-key")?).map_err(|_| StatusCode::BAD_REQUEST)?;
        let op = one(&headers, "registry-operation")?.to_owned();
        if !matches!(op.as_str(), "notify" | "remind")
            || one(&headers, "registry-version")? != "1"
            || one(&headers, "content-type")? != "application/json"
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let req: Notification =
            serde_json::from_value(parse_json_strict(&body).map_err(|_| StatusCode::BAD_REQUEST)?)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
        req.validate().map_err(|_| StatusCode::BAD_REQUEST)?;
        tokio::task::spawn_blocking(move || self.commit(key.as_str(), &op, &req, write))
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    }

    fn commit(
        &self,
        key: &str,
        op: &str,
        req: &Notification,
        write: bool,
    ) -> rusqlite::Result<Reply> {
        let mut db = Connection::open(&self.path)?;
        db.pragma_update(None, "synchronous", "FULL")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM receipts WHERE expires_at <= unixepoch()", [])?;
        let existing = tx
            .query_row(
                "SELECT effect_key,operation,event_ref,record_ref FROM notifications
            WHERE effect_key=?1 OR (operation=?2 AND event_ref=?3)",
                params![key, op, req.event_ref()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        if let Some((old, operation, event, record)) = existing {
            if old != key || operation != op || event != req.event_ref() || record != req.record() {
                return Ok(Err(StatusCode::CONFLICT));
            }
        } else if write {
            tx.execute(
                "INSERT INTO notifications VALUES (?1,?2,?3,?4)",
                params![key, op, req.event_ref(), req.record()],
            )?;
            tx.execute(
                "INSERT INTO receipts VALUES (?1,?2,unixepoch()+2)",
                params![key, Uuid::new_v4().to_string()],
            )?;
        } else {
            return Ok(Err(StatusCode::NOT_FOUND));
        }
        let id: Option<String> = tx
            .query_row(
                "SELECT ack_ref FROM receipts WHERE effect_key=?1",
                [key],
                |r| r.get(0),
            )
            .optional()?;
        tx.commit()?;
        let Some(id) = id else {
            return Ok(Err(StatusCode::GONE));
        };
        let (Ok(ack_ref), Ok(request_digest)) = (id.parse(), req.request_digest()) else {
            return Ok(Err(StatusCode::INTERNAL_SERVER_ERROR));
        };
        Ok(Ok(Json(Acknowledgement {
            ack_ref,
            event_ref: req.event_ref().into(),
            key: key.into(),
            operation: op.into(),
            version: 1,
            request_digest,
        })))
    }
}

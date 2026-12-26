// SPDX-License-Identifier: Apache-2.0

//! Real loopback installation. The TCP bridge pauses the first exchange in transit.
use chrono::Utc;
use registry_flow_delivery::{
    notification::{Connection, Notification, Operation, Protection},
    Effect, Failure, Mode,
};
use registry_platform_httputil::client::BearerToken;
use registry_platform_testing::{
    access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
};
use rusqlite::{Connection as Store, OpenFlags};
use serde_json::json;
use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::sleep,
};

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path) -> (Server, SocketAddr) {
    let mut child = Command::new(
        std::env::var("FLOW_RECEIVER_BIN")
            .expect("build --example flow-receiver, set FLOW_RECEIVER_BIN"),
    )
    .args([dir.join("keys.json"), dir.join("effects.sqlite")])
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    (Server(child), line.trim().parse().unwrap())
}

fn scope(operation: &'static str) -> Effect<'static> {
    Effect {
        institution: "city",
        run: "r1",
        element: "office",
        operation,
        destination: "local-office",
    }
}

fn installed(addr: SocketAddr, protection: Protection) -> Connection {
    Connection::install(
        format!("http://{addr}").parse().unwrap(),
        scope("notify").destination,
        ["notify", "remind"].map(|name| Operation::new(name, 1, protection).unwrap()),
    )
    .unwrap()
}

fn notification() -> Notification {
    Notification::new("ev-123", "ref-9").unwrap()
}

fn inspect(dir: &Path) -> Store {
    Store::open_with_flags(dir.join("effects.sqlite"), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn count(db: &Store) -> i64 {
    db.query_row("SELECT count(*) FROM notifications", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test]
async fn receiver_checks_the_caller_and_preserves_a_single_effect_after_receipt_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
    std::fs::write(
        dir.path().join("keys.json"),
        jwks_from_private_jwk(&key).to_string(),
    )
    .unwrap();
    let token = |aud: &str, scope: &str| {
        let now = Utc::now().timestamp();
        BearerToken::new(sign_compact_jwt_with_key(&key,"at+jwt",key.kid.as_deref().unwrap(),
            json!({"iss":"https://issuer.example.test","aud":aud,"sub":"address-notifier","client_id":"address-notifier",
                "scope":scope, "registry_actor_kind":"service","iat":now,"exp":now+120}))).unwrap()
    };
    let grant = || token("urn:local-office", "notification:write notification:read");
    let (server, addr) = start(dir.path());
    let db = inspect(dir.path());
    let direct = installed(addr, Protection::UniqueEvent);
    let command = direct.prepare(scope("notify"), 1, notification()).unwrap();
    for wrong in [
        token("urn:other", "notification:write"),
        token("urn:local-office", "notification:read"),
    ] {
        assert!(matches!(
            direct.exchange(&command, &wrong, Mode::First).await,
            Err(Failure::Denied)
        ));
    }
    assert_eq!(count(&db), 0);
    let lookup = installed(addr, Protection::LookupOnly);
    let held = lookup.prepare(scope("notify"), 1, notification()).unwrap();
    assert!(matches!(
        lookup.exchange(&held, &grant(), Mode::Repeat).await,
        Err(Failure::UnsafeRepeat)
    ));
    assert!(matches!(
        lookup.exchange(&held, &grant(), Mode::Lookup).await,
        Err(Failure::Unknown)
    ));
    assert_eq!(count(&db), 0);

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let via = installed(proxy.local_addr().unwrap(), Protection::UniqueEvent);
    let request = via.prepare(scope("notify"), 1, notification()).unwrap();
    let (started, waiting) = oneshot::channel();
    let (release, gate) = oneshot::channel();
    let bridge = tokio::spawn(async move {
        let (mut delayed, _) = proxy.accept().await.unwrap();
        assert!(delayed.peek(&mut [0; 16]).await.unwrap() > 0);
        started.send(()).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut client, _) = proxy.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut remote = TcpStream::connect(addr).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
                });
            }
        });
        gate.await.unwrap();
        let mut remote = TcpStream::connect(addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut delayed, &mut remote).await;
    });
    let first = async {
        let result = via.exchange(&request, &grant(), Mode::First).await;
        assert!(matches!(result, Err(Failure::Expired)));
    };
    let repeat = async {
        waiting.await.unwrap();
        let accepted = via
            .exchange(&request, &grant(), Mode::Repeat)
            .await
            .unwrap();
        let recovered = via
            .exchange(&request, &grant(), Mode::Lookup)
            .await
            .unwrap();
        assert_eq!(accepted.ack_ref, recovered.ack_ref);
        assert_eq!(count(&db), 1);
        sleep(Duration::from_millis(2200)).await;
        assert!(matches!(
            via.exchange(&request, &grant(), Mode::Lookup).await,
            Err(Failure::Expired)
        ));
        release.send(()).unwrap();
    };
    tokio::join!(first, repeat);
    bridge.abort();
    assert_eq!(count(&db), 1);
    let row: (String, String) = db
        .query_row("SELECT event_ref, record_ref FROM notifications", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(row, ("ev-123".into(), "ref-9".into()));
    assert_eq!(
        db.query_row("SELECT count(*) FROM receipts", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(server);
    let (_restarted, addr) = start(dir.path());
    let other = installed(addr, Protection::UniqueEvent);
    let duplicate = other.prepare(scope("notify"), 1, notification()).unwrap();
    assert!(matches!(
        other.exchange(&duplicate, &grant(), Mode::Repeat).await,
        Err(Failure::Expired)
    ));
    let changed = other
        .prepare(
            scope("notify"),
            1,
            Notification::new("ev-123", "ref-else").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        other.exchange(&changed, &grant(), Mode::First).await,
        Err(Failure::Binding)
    ));
    assert_eq!(count(&db), 1);
    let extra = other.prepare(scope("remind"), 1, notification()).unwrap();
    let receipt = other.exchange(&extra, &grant(), Mode::First).await.unwrap();
    let observed = other
        .exchange(&extra, &grant(), Mode::Lookup)
        .await
        .unwrap();
    assert_eq!(receipt.ack_ref, observed.ack_ref);
    assert_eq!(count(&db), 2);
}

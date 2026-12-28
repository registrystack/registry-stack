// SPDX-License-Identifier: Apache-2.0

//! Drive the same separately running office as the journey tests, including
//! delayed first arrival. Inspect its durable row independently of HTTP.
#![cfg(unix)]
use registry_flow_delivery::{
    notification::{Connection, Notification, Operation, Protection},
    Failure, Mode,
};
use registry_platform_httputil::client::BearerToken;
use rusqlite::{Connection as Store, OpenFlags};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, token: &str, ttl: u32) -> (Server, String) {
    let source = std::env::var_os("FLOW_INTEGRATION_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/integration")
        });
    let mut child = Command::new("python3")
        .current_dir(source)
        .args([
            "-B",
            "-c",
            r#"
from pathlib import Path
from receiver import receiver
import sys
with receiver(Path(sys.argv[1]), input(), receipt_ttl=int(sys.argv[2])) as port:
    print(port, flush=True)
    sys.stdin.read()
"#,
        ])
        .arg(dir)
        .arg(ttl.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.as_mut().unwrap(), "{token}").unwrap();
    let mut port = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let port: u16 = port
        .trim()
        .parse()
        .expect("starting the local receiving office");
    (Server(child), format!("http://127.0.0.1:{port}"))
}

const DEST: &str = "partner.local_office";

fn installed(url: &str, protection: Protection) -> Connection {
    Connection::install(
        url.parse().unwrap(),
        DEST,
        ["notify", "remind"].map(|name| Operation::new(name, 1, protection).unwrap()),
    )
    .unwrap()
}

fn rows(dir: &Path) -> Vec<(String, String, String)> {
    let db =
        Store::open_with_flags(dir.join("inbox.db"), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut query = db
        .prepare("SELECT event,record,operation FROM notifications ORDER BY event")
        .unwrap();
    let rows = query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    rows.collect::<Result<Vec<_>, _>>().unwrap()
}

#[tokio::test]
async fn lost_ack_is_recovered_after_restart_and_late_arrival_has_one_effect() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
    let secret = Uuid::new_v4().simple().to_string();
    let token = BearerToken::new(secret.clone()).unwrap();
    let (server, url) = start(home, &secret, 300);
    let office = installed(&url, Protection::UniqueEvent);
    let message = || Notification::new("event-1", "record-1").unwrap();
    let key = "sha256:flow-1";
    let cmd = office
        .prepare_key(DEST, "notify", 1, key, message())
        .unwrap();
    let wrong = BearerToken::new("wrong").unwrap();
    assert!(matches!(
        office.exchange(&cmd, &wrong, Mode::First).await,
        Err(Failure::Denied)
    ));
    let weak = installed(&url, Protection::LookupOnly);
    let held = weak.prepare_key(DEST, "notify", 1, key, message()).unwrap();
    assert!(matches!(
        weak.exchange(&held, &token, Mode::Repeat).await,
        Err(Failure::UnsafeRepeat)
    ));
    assert!(matches!(
        weak.exchange(&held, &token, Mode::Lookup).await,
        Err(Failure::Unknown)
    ));
    assert!(rows(home).is_empty());

    fs::write(home.join("lose-next-response"), []).unwrap();
    assert!(matches!(
        office.exchange(&cmd, &token, Mode::First).await,
        Err(Failure::Unknown)
    ));
    assert_eq!(
        rows(home),
        [("event-1".into(), "record-1".into(), key.into())]
    );
    drop(server);
    let (_server, url) = start(home, &secret, 1);
    let office = installed(&url, Protection::UniqueEvent);
    // Standalone test restart may change the port. Never present the stale
    // deployment binding to recover across an unapproved destination.
    let cmd = office
        .prepare_key(DEST, "notify", 1, key, message())
        .unwrap();
    let ack = office.exchange(&cmd, &token, Mode::Lookup).await.unwrap();
    assert_eq!(
        ack.output(),
        serde_json::json!({"status":"acknowledged","ack":"event-1"})
    );
    let replay = office.exchange(&cmd, &token, Mode::Repeat).await.unwrap();
    assert_eq!(ack.acknowledgement, replay.acknowledgement);
    let other = office
        .prepare_key(
            DEST,
            "notify",
            1,
            key,
            Notification::new("event-1", "other").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        office.exchange(&other, &token, Mode::Lookup).await,
        Err(Failure::InvalidEvidence)
    ));
    assert!(matches!(
        office.exchange(&other, &token, Mode::First).await,
        Err(Failure::Binding)
    ));

    // The same installed projection can be used by a second reviewed operation.
    let reminder = office
        .prepare_call(
            DEST,
            "reminder",
            "receiver.remind",
            1,
            "flow-2",
            &serde_json::json!({"step":"reminder","operation":"receiver.remind",
              "values":{"eventRef":"event-2","record":"record-1"}}),
        )
        .unwrap();
    assert!(matches!(
        office.exchange(&reminder, &wrong, Mode::First).await,
        Err(Failure::Denied)
    ));
    fs::write(home.join("hold-next"), []).unwrap();
    let delayed = office.exchange(&reminder, &token, Mode::First);
    let repeat = async {
        timeout(Duration::from_secs(3), async {
            while !home.join("held").exists() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(rows(home).len(), 1);
        assert!(matches!(
            office.exchange(&reminder, &token, Mode::Lookup).await,
            Err(Failure::Unknown)
        ));
        let ack = office
            .exchange(&reminder, &token, Mode::Repeat)
            .await
            .unwrap();
        let changed = office
            .prepare_key(
                DEST,
                "remind",
                1,
                "flow-2",
                Notification::new("event-2", "wrong").unwrap(),
            )
            .unwrap();
        assert!(matches!(
            office.exchange(&changed, &token, Mode::Lookup).await,
            Err(Failure::InvalidEvidence)
        ));
        sleep(Duration::from_millis(1100)).await;
        assert!(matches!(
            office.exchange(&reminder, &token, Mode::Lookup).await,
            Err(Failure::Unknown)
        ));
        fs::write(home.join("release"), []).unwrap();
        ack
    };
    let (delayed, repeat) = tokio::join!(delayed, repeat);
    assert_eq!(delayed.unwrap().acknowledgement, repeat.acknowledgement);
    assert_eq!(
        rows(home),
        [
            ("event-1".into(), "record-1".into(), key.into()),
            ("event-2".into(), "record-1".into(), "flow-2".into())
        ]
    );
}

#[tokio::test]
async fn authenticated_absence_is_not_proof_of_non_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
    let secret = Uuid::new_v4().simple().to_string();
    let token = BearerToken::new(secret.clone()).unwrap();
    let (_server, url) = start(home, &secret, 300);
    for protection in [Protection::UniqueEvent, Protection::LookupOnly] {
        let office = installed(&url, protection);
        let message = Notification::new("e", "r").unwrap();
        let cmd = office
            .prepare_key(DEST, "remind", 1, "key", message)
            .unwrap();
        assert!(office
            .observe(&cmd, &token, Mode::Lookup)
            .await
            .unwrap()
            .is_none());
        let wrong = BearerToken::new("wrong").unwrap();
        assert!(matches!(
            office.observe(&cmd, &wrong, Mode::Lookup).await,
            Err(Failure::Denied)
        ));
    }
    assert!(rows(home).is_empty());
}

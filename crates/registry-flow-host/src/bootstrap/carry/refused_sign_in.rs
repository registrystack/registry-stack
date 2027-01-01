// SPDX-License-Identifier: Apache-2.0
//! The token of a message step has ended. Its runs wait, and nobody has to
//! repair each of them after the operator replaced the file.
use super::{
    size_limits::{activate, command, desk, stage, until, Paths},
    *,
};
use crate::caller::tokens;
use std::sync::Mutex;

const TRACE: &str = "11111111111111111111111111111111";

/// What Notifications was sent: the key of each message, and the answer.
#[derive(Default)]
struct Desk {
    /// Refuse every message, whoever sends it.
    closed: bool,
    sent: Vec<(String, u16)>,
}

impl Desk {
    fn answer(&mut self, head: &str) -> (u16, Value) {
        let header = |name: &str| {
            head.lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.trim().to_owned())
        };
        assert!(head.starts_with("POST /v1/messages "), "{head}");
        let current = format!("Bearer {}", tokens::RENEWED);
        let status = match header("authorization") {
            Some(token) if token == current && self.closed => 403,
            Some(token) if token == current => 202,
            _ => 401,
        };
        let key = header("idempotency-key").unwrap();
        self.sent.push((key, status));
        let problem = |code: &str| {
            json!({"type":format!("https://id.registrystack.org/problems/registry-notifications/{}",
                    code.replace('.', "/")),
                "title":"Refused","status":status,"detail":"Refused.","code":code,"traceId":TRACE})
        };
        let id = uuid::Uuid::from_u128(self.sent.len() as u128);
        let body = match status {
            401 => problem("authentication.refused"),
            403 => problem("profile.not-authorized"),
            _ => json!({"id":id,"status":"queued","links":{
                "self":format!("/v1/messages/{id}"),"cancel":format!("/v1/messages/{id}/cancel")}}),
        };
        (status, body)
    }

    fn count(desk: &Mutex<Self>, status: u16) -> usize {
        let desk = desk.lock().unwrap();
        desk.sent.iter().filter(|(_, seen)| *seen == status).count()
    }
}

/// Notifications runs for the whole test, next to every stage of the host.
fn notifications() -> (String, Arc<Mutex<Desk>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let desk = Arc::new(Mutex::new(Desk::default()));
    let answers = desk.clone();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let length = head.to_ascii_lowercase();
            let length = length
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |length| length.trim().parse().unwrap());
            stream.read_exact(&mut vec![0; length]).unwrap();
            let (status, body) = answers.lock().unwrap().answer(&head);
            let media = if status == 202 {
                "json"
            } else {
                "problem+json"
            };
            let body = body.to_string();
            let reply = format!(
                "HTTP/1.1 {status} Answer\r\nContent-Type: application/{media}\r\n\
                 Cache-Control: no-store\r\nVary: authorization, accept\r\n\
                 traceparent: 00-{TRACE}-00f067aa0ba902b7-01\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            // A host that stops hangs up.
            let _hung_up = stream.write_all(reply.as_bytes());
        }
    });
    (origin, desk)
}

/// The maintained starter that sends one email, with a token from a file and a
/// short pause between two tries.
fn office(root: &Path, origin: &str) -> Paths {
    let starter = "../../products/flow/starters/notify";
    let starter = Path::new(env!("CARGO_MANIFEST_DIR")).join(starter);
    let starter = registry_flow_core::load(starter).unwrap();
    let mut recovery = json!(starter.plan.contracts["mail"].operations["send"][0].recovery);
    recovery["retryDelaySeconds"] = json!(1);
    let mut files = starter.sources().clone();
    let contract = files
        .get_mut("contracts/providers/notifications.email.json")
        .unwrap();
    let mut mail: Value = serde_json::from_slice(contract).unwrap();
    mail["operations"]["send"][0]["recovery"] = recovery;
    *contract = serde_json::to_vec(&mail).unwrap();
    let project = registry_flow_core::load_sources(files).unwrap();
    let package = root.join("package");
    let digest = project.build(&package).unwrap();
    fs::write(
        root.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter: {actorKind: service, accessProfiles: {flow: [inspect]}}
  messenger: {actorKind: service, accessProfiles: {notifications: [send]}}
",
    )
    .unwrap();
    let mut providers = json!({});
    for (alias, contract) in &project.plan.contracts {
        let name = format!("{}.json", contract.provider);
        let source = format!("contracts/providers/{name}");
        fs::write(root.join(&name), &project.sources()[&source]).unwrap();
        providers[alias] = json!({"provider":contract.provider,
            "contractRef":format!("secret:file/{name}"),
            "expectedDigest":project.plan.provider_digests[alias]});
    }
    let settings = json!(project.plan.contracts["mail"].operations["send"][0].settings);
    providers["mail"]["audience"] = json!("urn:mail");
    providers["mail"]["endpoint"] = json!(origin);
    providers["mail"]["operations"] = json!({"send":{"role":"messenger","profile":"send",
        "tokenRef":"secret:file/reader","attemptTimeoutMilliseconds":2000,
        "variants":[{"settings":settings,"delivery":{"type":"message","transport":"email","data":{}}}]}});
    let hooks = json!({"notify":{"provider":"source","source":"residents",
        "eventType":"address_changed","schema":"urn:change","replaySeconds":3600,
        "objectType":"resident","hmacSha256KeyRef":"secret:file/hook",
        "projection":{"to":"data.to"}}});
    let installation = root.join("installation.yaml");
    fs::write(
        &installation,
        json!({"apiVersion":ENVELOPE.api_version,"kind":ENVELOPE.kind,
            "secretProviders":{"file":{"root":root}},"providers":providers,"hooks":hooks})
        .to_string(),
    )
    .unwrap();
    let clients = json!({"counter":{"role":"counter","scopes":{"inspect":"read-all"}}});
    let runtime = machine_runtime(root, "1", &package, &digest, clients);
    (runtime, installation)
}

fn source() -> Principal {
    Principal {
        subject: "source".into(),
        role: "source:residents".into(),
        permissions: vec![Permission::Start, Permission::ReadAll, Permission::Cancel],
    }
}

fn admit_message(paths: &Paths, key: &str) -> uuid::Uuid {
    stage(async {
        let api = desk(paths, &[]).await;
        let input = json!({"to":"alex@example.test"});
        let source = source();
        let started = api.flow.admit(&source, "notify", key, input, None);
        started.await.unwrap().run
    })
}

fn serve<T>(paths: &Paths, work: impl Future<Output = T>) -> T {
    stage(async {
        tokio::select! {
            ended = command(paths, &[], |prior| Operation::Serve { prior }) => panic!("{ended}"),
            done = work => done,
        }
    })
}

/// Serve until Notifications refused the sign-in three more times.
fn refused_three_times(paths: &Paths, desk: &Mutex<Desk>, run: uuid::Uuid) {
    let before = Desk::count(desk, 401);
    serve(paths, async {
        // A host that stops before it kept the answer has to ask for it.
        while Desk::count(desk, 401) < before + 3 || read(paths, run).await.2 {
            sleep(Duration::from_millis(50)).await;
        }
    });
}

/// How the run ended, its attempts, and whether something may have left.
async fn read(paths: &Paths, run: uuid::Uuid) -> (Option<String>, i16, bool) {
    let runtime = load(&paths.0, &paths.1).unwrap();
    let database = runtime.database(false).await.unwrap();
    let session = database.protected_session().await.unwrap();
    let select = "SELECT r.outcome, e.attempts, e.first_handed_at IS NOT NULL
        FROM flow_runs r JOIN flow_effects e USING (run_id) WHERE run_id=$1";
    let row = session.query_one(select, &[&run]).await.unwrap();
    (row.get(0), row.get(1), row.get(2))
}

fn record(paths: &Paths, run: uuid::Uuid) -> (Option<String>, i16, bool) {
    stage(read(paths, run))
}

#[test]
#[ignore = "requires a fresh loopback FLOW_TEST_DATABASE_URL"]
fn a_message_waits_while_notifications_refuses_the_sign_in() {
    let dir = fixture();
    let root = dir.path().canonicalize().unwrap();
    let (origin, mail) = notifications();
    let paths = office(&root, &origin);
    stage(async {
        command(&paths, &[], |_none| Operation::Migrate).await;
        activate(&paths, &[]).await;
    });

    // The token in the file has ended. The step does not take its way for a
    // refused message, and no attempt of its author is spent.
    let first = admit_message(&paths, "one");
    refused_three_times(&paths, &mail, first);
    assert_eq!(record(&paths, first), (None, 0, false));
    serve(
        &paths,
        until(&paths, first, "waiting", Some("owner-unavailable")),
    );

    // The operator stops a run that waits. Nothing of it is anywhere.
    let second = admit_message(&paths, "two");
    refused_three_times(&paths, &mail, second);
    stage(async {
        let api = desk(&paths, &[]).await;
        let status = api.flow.status(&source(), second).await.unwrap();
        let cancel = Command {
            action: Action::Cancel,
            command_id: uuid::Uuid::new_v4(),
            expected_revision: status.revision,
            reason_code: "incident".into(),
            even_if_changed: false,
            send_again: false,
            report: None,
        };
        api.flow.command(&source(), second, &cancel).await.unwrap();
    });
    serve(&paths, until(&paths, second, "cancelled", None));
    assert_eq!(Desk::count(&mail, 202), 0);

    // A new token in the same file is all that the first run needs.
    fs::write(root.join("reader"), tokens::RENEWED).unwrap();
    serve(&paths, until(&paths, first, "completed", None));
    assert_eq!(record(&paths, first), (Some("accepted".into()), 1, true));
    assert_eq!(Desk::count(&mail, 202), 1);

    // Notifications refuses this message itself, and the step has a way for it.
    mail.lock().unwrap().closed = true;
    let third = admit_message(&paths, "three");
    serve(&paths, until(&paths, third, "completed", None));
    assert_eq!(record(&paths, third).0.as_deref(), Some("refused"));
    assert_eq!(Desk::count(&mail, 403), 1);

    // The first run sent the same message under the same key each time.
    let sent = &mail.lock().unwrap().sent;
    let (key, _) = sent.iter().find(|(_, status)| *status == 202).unwrap();
    assert_eq!(sent[0], (key.clone(), 401));
}

// SPDX-License-Identifier: Apache-2.0
//! Two accepted reviews per run, both due at the same time on a disposable ledger.
use super::desk::{admit, Desk};
use super::*;
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    time::{Duration as StdDuration, Instant},
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

struct Offices {
    desk: Desk,
    silent: SocketAddr,
    active: Arc<()>,
    peak: AtomicUsize,
    probes: AtomicUsize,
    lookups: AtomicUsize,
}

impl Offices {
    fn silent(&self, request: &Invocation, mode: Mode) -> bool {
        mode == Mode::Lookup
            && request.operation == "office.check"
            && self.desk.answered.load(SeqCst)
    }

    async fn wait(&self) {
        let _active = self.active.clone();
        self.peak
            .fetch_max(Arc::strong_count(&self.active) - 1, SeqCst);
        let mut socket = TcpStream::connect(self.silent).await.unwrap();
        let ended = socket.read_u8().await;
        panic!("the silent office never answers: {ended:?}");
    }
}

#[async_trait]
impl Owner for Offices {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }

    async fn fits(&self, request: &Invocation, mode: Mode) -> Result<()> {
        // Alternate to cover both phases regardless of the order of the timers.
        if self.silent(request, mode) && self.probes.fetch_add(1, SeqCst).is_multiple_of(2) {
            self.wait().await;
        }
        Ok(())
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        known: Option<&Acceptance>,
    ) -> Observation {
        if self.silent(request, mode) {
            self.lookups.fetch_add(1, SeqCst);
            self.wait().await;
        }
        self.desk.observe(request, mode, known).await
    }
}

fn offices() -> registry_flow_core::Index<Vec<u8>> {
    let mut files = fair_lookup::parallel(true, &["first", "second"]);
    let flow = files.get_mut("flow.yaml").unwrap();
    *flow = std::str::from_utf8(flow)
        .unwrap()
        .replace("products: [office]", "products: [office, other]")
        .replace(
            "office: desk.incoming",
            "office: desk.incoming, other: desk.other",
        )
        .into_bytes();
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(
            r#"id="second"><extensionElements><flow:call ref="office.check""#,
            r#"id="second"><extensionElements><flow:call ref="other.check""#,
        )
        .into_bytes();
    let contract = desk::office(3600).remove(recovery::PROVIDER).unwrap();
    let mut other: Value = serde_json::from_slice(&contract).unwrap();
    other["provider"] = json!("desk.other");
    files.insert(recovery::PROVIDER.into(), contract);
    files.insert(
        "contracts/providers/desk.other.json".into(),
        serde_json::to_vec(&other).unwrap(),
    );
    files
}

#[tokio::test]
async fn a_busy_step_keeps_its_attempt_and_runs_once_when_the_connection_is_free() {
    let owner = Arc::new(Desk::default());
    owner.answered.store(true, SeqCst);
    let (flow, caller, _dir) = fixture_with(
        owner.clone(),
        offices(),
        "intake",
        &["office.check", "other.check"],
        customer_binding(true),
    )
    .await;
    let run = admit(&flow, &caller, "busy", "blocked").await;
    let place = flow.connections.try_enter("office.check").unwrap().unwrap();
    let mut at = 1;
    let until = loop {
        assert!(at < 10);
        match recorded(&flow, run, at, false).await {
            Turn::Continue => at += 1,
            Turn::Until(end) => break end,
            _ => panic!("the busy step must wait"),
        }
    };
    assert_eq!(owner.sends(run), 1);
    let db = flow.db.protected_session().await.unwrap();
    db.query_one(
        "SELECT 1 FROM flow_effects WHERE run_id=$1 AND request->>'operation'='office.check'
        AND phase='unsent' AND attempts=0 AND lease_epoch=0 AND leased_until IS NULL",
        &[&run],
    )
    .await
    .unwrap();
    db.query_one(
        "SELECT 1 FROM flow_effects WHERE run_id=$1 AND request->>'operation'='other.check'
        AND disposition='committed'",
        &[&run],
    )
    .await
    .unwrap();
    drop(place);
    assert!(matches!(recorded(&flow, run, at, false).await, Turn::Until(end) if end == until));
    while at < 20 {
        at += 1;
        match recorded(&flow, run, at, false).await {
            Turn::Continue => {}
            Turn::Finalize => {
                assert!(matches!(
                    recorded(&flow, run, at + 1, true).await,
                    Turn::Done(_)
                ));
                assert_eq!(owner.sends(run), 2);
                return;
            }
            _ => panic!("both reviews have answers"),
        }
    }
    panic!("the released step must finish");
}

#[tokio::test]
async fn a_busy_connection_backs_off_without_changing_the_withdrawal_revision() {
    let owner = Arc::new(Desk::default());
    owner.answered.store(true, SeqCst);
    let (flow, caller, _dir) = fixture_with(
        owner.clone(),
        offices(),
        "intake",
        &["office.check", "other.check"],
        customer_binding(true),
    )
    .await;
    let run = admit(&flow, &caller, "busy", "blocked").await;
    let _place = flow.connections.try_enter("office.check").unwrap().unwrap();
    let mut at = 1;
    while matches!(recorded(&flow, run, at, false).await, Turn::Continue) {
        at += 1;
        assert!(at < 10);
    }
    let status = flow.status(&caller, run).await.unwrap();
    let revision = status.revision;
    let delay = |s: &Status| (s.due_at.unwrap() - s.checked_at.unwrap()).num_milliseconds();
    assert_eq!(delay(&status), 1_000);
    let mut previous = delay(&status);
    for n in 1..=8 {
        assert!(matches!(
            recorded(&flow, run, at + n, false).await,
            Turn::Until(_)
        ));
        let waiting = flow.status(&caller, run).await.unwrap();
        assert_eq!(waiting.revision, revision);
        let pause = delay(&waiting);
        assert!(
            pause <= 30_000 && pause > previous.min(23_999),
            "{pause} after {previous}"
        );
        previous = pause;
    }
    assert!(previous >= 24_000);
    flow.command(
        &caller,
        run,
        &Command {
            action: Action::Withdraw,
            command_id: uuid::Uuid::new_v4(),
            expected_revision: revision,
            reason_code: "requested".into(),
            report: None,
            send_again: false,
            even_if_changed: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(owner.sends(run), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_connection_leaves_a_worker_for_another_owner() {
    const RUNS: i64 = 200;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let owner = Arc::new(Offices {
        desk: Desk::default(),
        silent: listener.local_addr().unwrap(),
        active: Arc::new(()),
        peak: AtomicUsize::new(0),
        probes: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
    });
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move { assert_eq!(socket.read(&mut [0]).await.unwrap(), 0) });
        }
    });
    let mut binding = customer_binding(true);
    binding.attempt_timeout_milliseconds = 150;
    let mut other = binding.clone();
    other.destination = "other".into();
    let (flow, caller, _dir) = bound_fixture(
        owner.clone(),
        offices(),
        "intake",
        &[("office.check", binding), ("other.check", other)],
    )
    .await;
    let db = flow.db.protected_session().await.unwrap();
    for key in 0..RUNS {
        let finding = if key % 2 == 0 { "clear" } else { "blocked" };
        admit(&flow, &caller, &key.to_string(), finding).await;
    }
    let engine = Engine::start(flow.clone(), StdDuration::from_secs(120))
        .await
        .unwrap();
    let count = async |query: &str| db.query_one(query, &[]).await.unwrap().get::<_, i64>(0);
    timeout(StdDuration::from_secs(120), async {
        loop {
            assert_eq!(engine.sweep().await.unwrap().unavailable, 0);
            if count(
                "SELECT count(DISTINCT instance_id) FROM registry_flow_engine.orchestrator_queue
                WHERE visible_at > clock_timestamp()+interval '1 minute'",
            )
            .await
                == RUNS
            {
                break;
            }
            sleep(StdDuration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        count("SELECT count(*) FROM flow_runs WHERE state='waiting'").await,
        RUNS
    );
    assert_eq!(
        count("SELECT count(*) FROM flow_effects WHERE phase='accepted'").await,
        2 * RUNS
    );
    // Make the silent connection due first in every pair. Wake all timers together.
    owner.desk.answered.store(true, SeqCst);
    db.execute(
        "UPDATE flow_effects SET next_check=now()-CASE WHEN request->>'operation'='office.check'
        THEN interval '2 seconds' ELSE interval '1 second' END",
        &[],
    )
    .await
    .unwrap();
    let began = Instant::now();
    assert_eq!(
        db.execute(
            "UPDATE registry_flow_engine.orchestrator_queue SET visible_at=now()
        WHERE visible_at>now()+interval '1 minute'",
            &[]
        )
        .await
        .unwrap(),
        RUNS as u64
    );
    for wanted in [1, RUNS / 2, RUNS] {
        while count(
            "SELECT count(*) FROM flow_effects WHERE disposition='committed'
            AND request->>'operation'='other.check'",
        )
        .await
            < wanted
        {
            assert!(
                began.elapsed() < StdDuration::from_secs(120),
                "waiting for {wanted}"
            );
            sleep(StdDuration::from_millis(20)).await;
        }
        println!(
            "{wanted}/{RUNS} healthy replies recorded in {:?}",
            began.elapsed()
        );
    }
    engine.stop().await.unwrap();
    server.abort();
    let lookups = owner.lookups.load(SeqCst);
    let checks = owner.probes.load(SeqCst) - lookups;
    println!("{checks} silent checks and {lookups} silent lookups");
    assert!(checks > 0 && lookups > 0);
    assert_eq!(
        count("SELECT count(*) FROM flow_effects WHERE phase='accepted'").await,
        RUNS
    );
    assert_eq!(
        owner.peak.load(SeqCst),
        1,
        "one connection took both worker places"
    );
}

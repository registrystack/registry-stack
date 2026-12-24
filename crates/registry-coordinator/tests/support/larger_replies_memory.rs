// SPDX-License-Identifier: Apache-2.0
//! The memory of the real service while five outside replies of 1 MB end at the
//! same moment, and each case already keeps almost as much as it may.
use super::*;
use std::{
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};

const FLOW: &str = "large-reports";
/// Steps that call an outside service at the same time, at most.
const LANES: usize = 5;
/// Reads with `keep` in one workflow, at most.
const READS: usize = 8;
const MEGABYTE: usize = 1_048_576;
/// The name and the value of a field that nobody declared.
const CANARY: &str = "undeclared-canary";
/// What the memory may rise above that of the idle service.
const ALLOWED: usize = 250 * MEGABYTE;

/// One case reads eight reports and keeps 112,000 bytes of each.
fn write_project(root: &Path) {
    let report = json!({
        "type": "object", "additionalProperties": false, "required": ["status", "body"],
        "properties": {
            "status": {"type": "integer"},
            "body": {"type": "object", "additionalProperties": false, "required": ["texts"],
                "properties": {"texts": {"type": "array", "maxItems": 7,
                    "items": {"type": "string", "maxLength": 16_000}}}}
        }
    });
    let mut steps = json!({"done": {"type": "finish", "outcome": "done"}});
    let mut replies = json!({});
    let mut path = Vec::new();
    for read in 0..READS {
        let next = if read + 1 == READS {
            "done".to_owned()
        } else {
            format!("read-{}", read + 1)
        };
        steps[format!("read-{read}")] = json!({"type": "call", "operation": "report",
            "input": {"type": "input"}, "next": next});
        replies[format!("read-{read}")] =
            json!([{"type": "success", "value": {"status": 200, "body": {"texts": ["a"]}}}]);
        path.push(format!("read-{read}"));
    }
    path.push("done".to_owned());
    let workflow = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": FLOW, "version": "1"},
        "types": {"report": report},
        "operations": {"report": {"uses": "external.get/v1", "connection": "reports",
            "responseSchema": {"typeRef": "report"}, "keep": "declared"}},
        "workflow": {"input": {"operationInput": "report"}, "deadlineSeconds": 900,
            "start": "read-0", "steps": steps, "outcomes": {"done": {"type": "null"}}}
    });
    let fixture = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/fixture/v1",
        "kind": "CoordinatorFixture",
        "id": "all-reports", "admittedAt": "2026-10-27T00:00:00Z",
        "input": {"path": "report"}, "replies": replies,
        "expect": {"path": path, "state": "completed",
            "outcome": {"type": "named", "value": "done"}, "output": null}
    });
    fs::create_dir_all(root.join("fixtures")).unwrap();
    fs::write(root.join("workflow.yaml"), workflow.to_string()).unwrap();
    fs::write(root.join("fixtures/all-reports.yaml"), fixture.to_string()).unwrap();
}

/// Just under 1 MB, and just under the counted limit of 64 MB: 80,000 objects
/// that nobody declared, beside the texts that stay.
fn body() -> String {
    let texts = vec!["x".repeat(16_000); 7];
    let tiny = format!("[{}]", vec![r#"{"":0}"#; 80_000].join(","));
    let mut body = format!(
        r#"{{"texts":{},"tiny":{tiny},"{CANARY}":"{CANARY}"#,
        json!(texts)
    );
    body.push_str(&"y".repeat(MEGABYTE - body.len() - 2));
    body.push_str("\"}");
    assert_eq!(body.len(), MEGABYTE);
    body
}

/// Sends half of a reply, waits until as many replies as there are lanes are at
/// this point, and sends the rest of all of them at once.
#[derive(Clone)]
struct Reports {
    body: Arc<String>,
    half: Arc<tokio::sync::Barrier>,
    together: Arc<AtomicUsize>,
}

impl Reports {
    async fn answer(self, mut socket: TcpStream) {
        let mut head = Vec::new();
        while !head.windows(4).any(|end| end == b"\r\n\r\n") {
            let mut part = [0; 1_024];
            let read = socket.read(&mut part).await.unwrap();
            if read == 0 {
                return;
            }
            head.extend_from_slice(&part[..read]);
        }
        let start = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            self.body.len()
        );
        let (first, second) = self.body.as_bytes().split_at(self.body.len() / 2);
        socket.write_all(start.as_bytes()).await.unwrap();
        socket.write_all(first).await.unwrap();
        let met = tokio::time::timeout(Duration::from_secs(5), self.half.wait()).await;
        if met.is_ok_and(|met| met.is_leader()) {
            self.together.fetch_add(1, Ordering::SeqCst);
        }
        socket.write_all(second).await.unwrap();
        // The service may close first. It has the whole reply then.
        let _ = socket.shutdown().await;
    }
}

/// A line of `/proc/<pid>/status` in bytes.
fn memory(process: u32, name: &str) -> usize {
    let status = fs::read_to_string(format!("/proc/{process}/status")).unwrap();
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .unwrap();
    let kilobytes: usize = line.trim().trim_end_matches(" kB").parse().unwrap();
    kilobytes * 1_024
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn five_large_replies_at_once_stay_within_the_memory_of_the_service() {
    let reports = Reports {
        body: Arc::new(body()),
        half: Arc::new(tokio::sync::Barrier::new(LANES)),
        together: Arc::default(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = format!("http://{}", listener.local_addr().unwrap());
    let provider = tokio::spawn({
        let reports = reports.clone();
        async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                tokio::spawn(reports.clone().answer(socket));
            }
        }
    });

    let mut f = TwoFlowFixture::start().await;
    f.doc["connections"]["reports"] = json!({
        "type": "external-http", "baseUrl": service, "paths": ["report"],
        "maximumResponseBytes": MEGABYTE, "maximumConcurrentCalls": LANES,
        "responseSchema": {"type": "object", "required": ["status", "body"]}
    });
    let project = f.root_path.join("large-reports-project");
    write_project(&project);
    let pin = f.pin(&project, FLOW);
    let port = next_service_port();
    let origin = format!("http://127.0.0.1:{port}");
    f.doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
    let (path, _, _) = f.runtime("large-reports.yaml", json!([pin]));
    local_cli(&path, "apply", true);

    let mut child = ServiceProcess(
        std::process::Command::new(env!("CARGO_BIN_EXE_coordinator"))
            .arg("--runtime-config")
            .arg(&path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut lines = stderr_lines(&mut child);
    let mut seen = Vec::new();
    await_service_start(&mut lines, &mut seen).await;
    let http = registry_platform_httputil::reqwest_client();
    probe_service_readiness(&http, &origin, Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("service was not ready: {diagnostic}"));
    let idle = memory(child.id(), "VmRSS");

    let token = f.token("producer-wide", "owner-wide", "coordinator:start");
    let mut runs = Vec::new();
    for _ in 0..LANES {
        let key = Uuid::new_v4().to_string();
        let input = json!({"path": "report"});
        let (status, body) = start_run(&http, &origin, &token, &key, FLOW, input).await;
        assert_eq!(status, 200, "{body}");
        runs.push(Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap());
    }
    let mut slowest = Duration::ZERO;
    let end = Instant::now() + Duration::from_secs(120);
    for run in runs {
        loop {
            let asked = Instant::now();
            let ready = http.get(format!("{origin}/ready")).send().await.unwrap();
            assert_eq!(ready.status(), 200);
            slowest = slowest.max(asked.elapsed());
            let (state, failure, step, ..) = f.run_progress(run).await;
            if state == "finished" {
                break;
            }
            assert_eq!(state, "running", "{step}: {failure:?}");
            assert!(Instant::now() < end, "{step}: the case does not finish");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let highest = memory(child.id(), "VmHWM");
    let megabytes = |bytes: usize| bytes / MEGABYTE;
    println!(
        "idle {} MB, highest {} MB, slowest answer {slowest:?}",
        megabytes(idle),
        megabytes(highest)
    );
    assert!(
        reports.together.load(Ordering::SeqCst) >= READS / 2,
        "five replies were open at the same time"
    );
    assert!(
        highest.saturating_sub(idle) < ALLOWED,
        "idle {} MB, highest {} MB",
        megabytes(idle),
        megabytes(highest)
    );
    assert!(slowest < Duration::from_secs(1), "{slowest:?}");
    stop_service(&mut child).await;
    while let Some(line) = lines.recv().await {
        seen.push(line);
    }
    let audit = fs::read_to_string(f.root_path.join("audit.jsonl")).unwrap();
    for (name, text) in [("log", seen.join("\n")), ("audit file", audit)] {
        assert!(!text.is_empty(), "the {name} is empty");
        assert!(!text.contains(CANARY), "the {name} has an undeclared field");
    }
    provider.abort();
    f.stop().await;
}

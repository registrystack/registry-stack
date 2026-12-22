// SPDX-License-Identifier: Apache-2.0
//! Launch a separate worker and inspect the same store across process exits.
use axum::Router;
use serde_json::Value;
use std::{
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub async fn serve(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (url, task)
}

pub struct Process(Child);
impl Process {
    pub fn worker(config: &Path) -> Self {
        Self(
            Command::new(env!("CARGO_BIN_EXE_coordinator-test-worker"))
                .arg("--runtime-config")
                .arg(config)
                .arg("worker")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
    pub fn terminate(&mut self) {
        self.0.kill().unwrap();
        let status = self.0.wait().unwrap();
        assert!(
            !status.success(),
            "the worker really exited under interruption"
        );
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn cli(config: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinator-test-worker"))
        .args(["--format", "json", "--runtime-config"])
        .arg(config)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "local CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

pub async fn status_until(config: &Path, run: &str, state: &str) -> Value {
    let stop = Instant::now() + Duration::from_secs(50);
    loop {
        let status = cli(config, &["status", "--run", run]);
        if status["state"] == state {
            return status;
        }
        assert!(Instant::now() < stop, "run did not reach {state}: {status}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

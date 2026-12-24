// SPDX-License-Identifier: Apache-2.0
//! The history of a run as short lines that a test can compare.
use registry_coordinator::store::{Actor, HistoryEntry, Store};
use uuid::Uuid;

pub async fn entries(store: &Store, run: Uuid) -> Vec<HistoryEntry> {
    let reader = Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "synthetic-reader".into(),
        client_id: "synthetic-reader-client".into(),
        operator: true,
    };
    let page = store.history_owned(run, 100, None, &reader).await.unwrap();
    assert!(page.complete, "the history begins with the start");
    assert!(page.next_cursor.is_none(), "one page holds this history");
    page.entries
}

/// `kind step > result (cause)`, without the parts that an entry leaves out.
pub fn line(entry: &HistoryEntry) -> String {
    let mut line = format!("{} {}", entry.kind, entry.step);
    if let Some(result) = &entry.result {
        line.push_str(&format!(" > {result}"));
    }
    if let Some(cause) = &entry.cause {
        line.push_str(&format!(" ({cause})"));
    }
    line
}

// Not every test binary that includes this file compares a whole story.
#[allow(dead_code)]
pub async fn story(store: &Store, run: Uuid) -> Vec<String> {
    entries(store, run).await.iter().map(line).collect()
}

/// The newest stop or end that the history tells is the state of the run, with
/// its code. Returns the story.
pub async fn assert_tells_the_state(store: &Store, run: Uuid) -> Vec<String> {
    let status = store.status(run).await.unwrap();
    let entries = entries(store, run).await;
    let told = entries
        .iter()
        .rev()
        .find(|entry| matches!(entry.kind.as_str(), "stopped" | "ended"))
        .unwrap_or_else(|| panic!("no entry tells the state {}", status.state));
    let ended = matches!(
        status.state.as_str(),
        "finished" | "expired" | "cancelled" | "cancelled-after-effect"
    );
    assert_eq!(told.kind, if ended { "ended" } else { "stopped" });
    assert_eq!(told.result, Some(status.state.clone()));
    assert_eq!(told.step, status.step);
    let code = if status.state == "finished" {
        status.outcome
    } else {
        status.failure_code
    };
    assert_eq!(told.cause, code);
    entries.iter().map(line).collect()
}

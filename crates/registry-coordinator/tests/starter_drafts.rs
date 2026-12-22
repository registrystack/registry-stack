// SPDX-License-Identifier: Apache-2.0
//! The first report an owner reads for each maintained starter.
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn report(starter: &Path, arguments: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json"])
        .args(arguments)
        .arg(starter)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    assert!(output.status.success(), "{}: {report}", starter.display());
    report
}

// An empty draft has placed no register read, so no record can be left unused.
// `record_read.rs` covers the report for a placed read that nothing uses.
#[test]
fn an_empty_starter_draft_reports_no_blocker() {
    let starters =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/coordinator/starters");
    let mut drafts = 0;
    for starter in fs::read_dir(starters).unwrap() {
        let starter = starter.unwrap().path();
        // A starter with installed services is authored from them. The others
        // are complete projects.
        if !starter.join("dependencies.yaml").exists() {
            report(&starter, &["check"]);
            continue;
        }
        let draft = report(&starter, &["author", "--draft"]);
        assert_eq!(
            draft["rehearsalBlocker"],
            Value::Null,
            "{}",
            starter.display()
        );
        drafts += 1;
    }
    assert!(drafts > 0, "no starter has installed services");
}

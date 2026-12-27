// SPDX-License-Identifier: Apache-2.0
//! Offline v2 procedure execution and replay. See driver for optional capture.
#[path = "replay_procedures/driver.rs"]
mod driver;
#[path = "replay_procedures/fixture.rs"]
mod fixture;
#[path = "replay_procedures/oracle.rs"]
mod oracle;

use driver::{replay, Capture};
use fixture::{cases, EXAMPLE};
use registry_flow_core::{load_sources, verify};
use std::collections::BTreeSet;

#[test]
fn composed_waits_survive_every_restart() {
    let mut capture =
        std::env::var_os("FLOW_REPLAY_DIR").map(|path| Capture::open(path.into()).unwrap());
    let mut seen = BTreeSet::new();
    for (index, case) in cases().into_iter().enumerate() {
        let project = load_sources(case.sources()).unwrap();
        let report = project.test();
        assert!(
            report.diagnostics.is_empty(),
            "{case:?}: {:?}",
            report.diagnostics
        );
        assert_eq!(report.examples.len(), 1);
        assert_eq!(report.examples[EXAMPLE].end.as_deref(), Some(case.end()));

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("reviewed");
        let digest = project.digest().unwrap();
        assert_eq!(project.build(&dir).unwrap(), digest);
        let checked = verify(&dir, &digest).unwrap();
        assert_eq!(checked.sources(), project.sources());
        let run = format!("press-{index}");
        let state = replay(&case, &checked, &run, capture.as_mut());
        for key in state.completed.keys() {
            assert!(seen.insert(key.clone()), "cross-run completion at {run}");
        }
        if case.stop.is_none() {
            assert_eq!(report.examples[EXAMPLE].route, state.progress.route);
        }
    }
    if let Some(capture) = capture {
        capture.finish().unwrap();
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Time limits in calendar days, months and years, set by the owner of a drawn
//! procedure. The time zone comes from the installation.
use super::{
    correction,
    officer_decision::{examples, installation, journey, promote},
    order::laboratory,
    plan, save,
};
use registry_platform_config::sha256_uri;
use serde_json::Value;
use std::{fs, path::Path};

/// What the planner writes for a procedure in seconds, before and after a
/// limit can name calendar dates. A file that differs here makes every saved
/// draft and every saved version of that shape unreadable.
#[test]
fn a_procedure_in_seconds_keeps_every_file_of_its_draft_and_its_version() {
    let read = |root: &Path, name: &str| -> Value {
        serde_json::from_slice(&fs::read(root.join(name)).unwrap()).unwrap()
    };
    let decided = installation();
    let corrected = correction::installation();
    let ordered = laboratory();
    let order = read(ordered.path(), "choices.json");
    let samples = read(ordered.path(), "examples.json")["examples"]
        .as_array()
        .unwrap()
        .clone();
    for (name, root, choices, examples, draft, version) in [
        (
            "decision",
            decided.path(),
            journey(),
            examples(),
            "sha256:ef79263c4c9cba674a759e928fd3e0e78ac2fab412c90e2e1ee4a74df982fce7",
            "sha256:f0498af8ddbb882134de60dece32882178330ebd274d9b6dfe7f02afbb69654a",
        ),
        (
            "correction",
            corrected.path(),
            correction::journey(14, "intake"),
            correction::full_examples("intake"),
            "sha256:acf84bf00e314812245f6bf3d49a86e1c8abf2dfff7a7b3b4c8512ef0627a9ca",
            "sha256:2b56b44542d399382d98c9cfa24ed5acd44e5779f2c145d7af28afae45dce5bb",
        ),
        (
            "order",
            ordered.path(),
            order,
            samples,
            "sha256:1ebfab88e8c95023f51b545373b8815805feda029cba1532a0781e32c24d024d",
            "sha256:7c48f4514d8ca314d16741dd27b22af038fb7c3489e66bd130de22770455a477",
        ),
    ] {
        let digest = |report: &Value| sha256_uri(report["files"].to_string().as_bytes());
        let drafted = plan(root, &choices, true);
        assert_eq!(digest(&drafted), draft, "{name}");
        save(root, &drafted);
        assert_eq!(digest(&promote(root, &examples, true)), version, "{name}");
    }
}

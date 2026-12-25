// SPDX-License-Identifier: Apache-2.0
//! Only a consumer that was built for long attempts may ask for them. Its slow
//! calls would otherwise hold its other work, its lease and its stop.

use std::path::{Path, PathBuf};

/// Coordinator limits the lanes of each connection, and works out its stop time
/// from its longest attempt.
const CONSUMERS: [&str; 1] = ["registry-coordinator"];

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("a readable source folder") {
        let path = entry.expect("a readable entry").path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn only_named_consumers_ask_for_long_attempts() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the folder of the crates");
    let mut callers = Vec::new();
    for entry in std::fs::read_dir(crates).expect("the crates") {
        let directory = entry.expect("a readable entry").path();
        let name = directory
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a crate name")
            .to_owned();
        let source = directory.join("src");
        if name == env!("CARGO_PKG_NAME") || !source.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        sources(&source, &mut files);
        if files.iter().any(|file| {
            std::fs::read_to_string(file)
                .expect("a source file")
                .contains("for_long_calls")
        }) {
            callers.push(name);
        }
    }
    assert_eq!(callers, CONSUMERS);
}

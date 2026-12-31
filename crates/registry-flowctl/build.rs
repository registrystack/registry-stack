// SPDX-License-Identifier: Apache-2.0
//! Embed the checked native starters from the product sources.
use std::{env, fs, path::Path};
fn embed(root: &Path, dir: &Path, entries: &mut Vec<String>) {
    for item in fs::read_dir(dir).unwrap() {
        let item = item.unwrap();
        let kind = item.file_type().unwrap();
        let path = item.path();
        if kind.is_dir() {
            embed(root, &path, entries)
        } else if kind.is_file() {
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            let (_, source) = relative.split_once('/').expect("starter-relative path");
            let native = source == "flow.yaml"
                || [
                    ("processes/", ".bpmn"),
                    ("decisions/", ".dmn"),
                    ("contracts/requests/", ".schema.json"),
                    ("contracts/providers/", ".json"),
                    ("examples/", ".json"),
                ]
                .iter()
                .any(|(prefix, suffix)| {
                    source
                        .strip_prefix(prefix)
                        .and_then(|s| s.strip_suffix(suffix))
                        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
                });
            if !native {
                continue;
            }
            entries.push(format!(
                "({relative:?},include_bytes!({:?}) as &[u8]),",
                path.canonicalize().unwrap()
            ));
        }
    }
}
fn main() {
    let examples = Path::new("../../products/flow/examples");
    let starters = Path::new("../../products/flow/starters");
    for root in [examples, starters] {
        println!("cargo:rerun-if-changed={}", root.display());
    }
    let mut entries = Vec::new();
    for id in [
        "blank",
        "quote",
        "permit",
        "permit-timed",
        "shared",
        "office",
        "notify",
        "documents",
        "classification",
        "waiting-room",
    ] {
        let root = match id {
            "waiting-room" => examples,
            _ => starters,
        };
        let template = root.join(id);
        assert!(fs::symlink_metadata(&template).unwrap().is_dir());
        embed(root, &template, &mut entries);
    }
    entries.sort();
    fs::write(
        Path::new(&env::var("OUT_DIR").unwrap()).join("starters.rs"),
        format!("&[{}]", entries.join("\n")),
    )
    .unwrap();
}

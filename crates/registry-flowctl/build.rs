// SPDX-License-Identifier: Apache-2.0
//! Embed the checked native starters directly from the product examples.
use std::{env, fs, path::Path};
fn embed(dir: &Path, entries: &mut Vec<String>) {
    for item in fs::read_dir(dir).unwrap() {
        let item = item.unwrap();
        let kind = item.file_type().unwrap();
        let path = item.path();
        if kind.is_dir() {
            embed(&path, entries)
        } else if kind.is_file() {
            let relative = path
                .strip_prefix("../../products/flow/examples")
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            entries.push(format!(
                "({relative:?},include_bytes!({:?}) as &[u8]),",
                path.canonicalize().unwrap()
            ));
        }
    }
}
fn main() {
    let root = Path::new("../../products/flow/examples");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut entries = Vec::new();
    embed(root, &mut entries);
    entries.sort();
    fs::write(
        Path::new(&env::var("OUT_DIR").unwrap()).join("starters.rs"),
        format!("&[{}]", entries.join("\n")),
    )
    .unwrap();
}

// SPDX-License-Identifier: Apache-2.0
//! The root CLI catalog cannot link the database workspace. Keep the native
//! command trees beside their binaries and check them with the same walker.

pub fn check<C: clap::CommandFactory>() {
    let reference = registry_cli_reference::command_reference(C::command(), None, None);
    let text = serde_json::to_string_pretty(&reference).unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("cli-reference.json");
    if std::env::var("FLOW_WRITE_CLI_REFERENCE").as_deref() == Ok("1") {
        std::fs::write(&path, &text).unwrap();
    }
    assert!(
        std::fs::read_to_string(&path).is_ok_and(|current| current == text),
        "{} is stale. Run FLOW_WRITE_CLI_REFERENCE=1 cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --workspace --bins native_cli_reference and review the diff.",
        path.display()
    );
}

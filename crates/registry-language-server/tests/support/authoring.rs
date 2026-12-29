// SPDX-License-Identifier: Apache-2.0
use std::process::Command;

/// Start without project tools or service configuration. On macOS Cargo
/// supplies the search path for the dynamically linked AWS-LC FIPS library.
pub fn isolated_server() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_registry-language-server"));
    command.env_clear().env("PATH", "");
    #[cfg(target_os = "macos")]
    if let Some(path) = std::env::var_os("DYLD_FALLBACK_LIBRARY_PATH") {
        command.env("DYLD_FALLBACK_LIBRARY_PATH", path);
    }
    command
}

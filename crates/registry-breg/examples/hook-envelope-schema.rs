// SPDX-License-Identifier: Apache-2.0
//! Export the derived canonical JSON Schema for the shared hook envelope.

use std::{env, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = env::args_os().skip(1);
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("--output")) {
        return Err("usage: hook-envelope-schema --output FILE".into());
    }
    let output = PathBuf::from(
        arguments
            .next()
            .ok_or("usage: hook-envelope-schema --output FILE")?,
    );
    if arguments.next().is_some() {
        return Err("usage: hook-envelope-schema --output FILE".into());
    }
    let schema =
        serde_json::to_value(schemars::schema_for!(registry_platform_hooks::HookEnvelope))?;
    let bytes = registry_platform_canonical_json::canonicalize_json(&schema)?;
    fs::write(output, bytes)?;
    Ok(())
}

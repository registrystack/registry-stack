// SPDX-License-Identifier: Apache-2.0
use std::{env, fs, path::PathBuf};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let (Some(flag), Some(dir), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: flow-schema --output DIRECTORY".into());
    };
    if flag != "--output" {
        return Err("expected --output".into());
    }
    let path = PathBuf::from(dir);
    fs::create_dir_all(&path)?;
    for (name, content) in registry_flow_core::schema::documents()? {
        fs::write(path.join(name), content)?;
    }
    Ok(())
}

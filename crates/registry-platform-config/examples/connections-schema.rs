// SPDX-License-Identifier: Apache-2.0

//! Generate the schemas of the function connection mapping and its check report.

use std::{fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(flag), Some(directory), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: connections-schema --output <directory>".into());
    };
    if flag != "--output" {
        return Err("usage: connections-schema --output <directory>".into());
    }
    let directory = PathBuf::from(directory);
    fs::create_dir_all(&directory)?;
    for (name, schema) in registry_platform_config::connections::schemas()? {
        fs::write(directory.join(name), schema)?;
    }
    Ok(())
}

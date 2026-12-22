// SPDX-License-Identifier: Apache-2.0
use registry_coordinator::authoring::{dependencies_schema, pack_schema, service_schema};
use std::{ffi::OsStr, fs, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [flag, output] = args.as_slice() else {
        return Err("usage: authoring-schemas --output <directory>".into());
    };
    if flag != OsStr::new("--output") {
        return Err("usage: authoring-schemas --output <directory>".into());
    }
    let output = Path::new(output);
    fs::create_dir_all(output)?;
    for (name, schema) in [
        ("dependencies", dependencies_schema()?),
        ("pack", pack_schema()?),
        ("service", service_schema()?),
    ] {
        fs::write(output.join(format!("{name}.schema.json")), schema)?;
    }
    Ok(())
}

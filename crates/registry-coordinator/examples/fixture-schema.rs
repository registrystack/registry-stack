// SPDX-License-Identifier: Apache-2.0
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--output")) {
        return Err("usage: fixture-schema --output <directory>".into());
    }
    let output = args
        .next()
        .ok_or("usage: fixture-schema --output <directory>")?;
    if args.next().is_some() {
        return Err("usage: fixture-schema --output <directory>".into());
    }
    std::fs::create_dir_all(&output)?;
    std::fs::write(
        std::path::Path::new(&output).join("fixture.schema.json"),
        registry_coordinator::scenarios::fixture_schema()?,
    )?;
    Ok(())
}

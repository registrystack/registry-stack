// SPDX-License-Identifier: Apache-2.0
use clap::Parser;
use std::path::PathBuf;
#[derive(Parser)]
struct Arguments {
    #[arg(long)]
    output: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = Arguments::parse().output;
    for (name, bytes) in registry_flow::schema::documents()? {
        let path = folder.join(name);
        std::fs::create_dir_all(path.parent().ok_or("missing output directory")?)?;
        std::fs::write(path, bytes)?;
    }
    Ok(())
}

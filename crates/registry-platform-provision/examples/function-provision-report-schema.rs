// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use clap::Parser;
use registry_platform_provision::cli::function_report_schema_document;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    output: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = Args::parse().output;
    let document = function_report_schema_document()?;
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output, document)?;
    Ok(())
}

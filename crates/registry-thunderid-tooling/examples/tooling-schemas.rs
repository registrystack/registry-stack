// SPDX-License-Identifier: Apache-2.0
//! Write the generated JSON Schemas (task connection, identity facts, identity deployment):
//!
//! ```bash
//! cargo run -p registry-thunderid-tooling --features schema \
//!   --example tooling-schemas -- --output products/platform/schemas
//! ```

fn main() -> std::process::ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let flag = arguments.next();
    let caller = flag.as_deref() == Some(std::ffi::OsStr::new("--function-caller-output"));
    if !caller && flag.as_deref() != Some(std::ffi::OsStr::new("--output")) {
        eprintln!("usage: tooling-schemas [--output | --function-caller-output] <directory>");
        return std::process::ExitCode::from(2);
    }
    let Some(output) = arguments.next().map(std::path::PathBuf::from) else {
        eprintln!("usage: tooling-schemas --output <directory>");
        return std::process::ExitCode::from(2);
    };
    if arguments.next().is_some() {
        eprintln!("usage: tooling-schemas --output <directory>");
        return std::process::ExitCode::from(2);
    }
    use registry_thunderid_tooling::schema;
    let generated = if caller {
        schema::function_caller_schema()
            .map(|contents| [(schema::FUNCTION_CALLER_SCHEMA_FILE, contents)].into())
    } else {
        schema::schema_documents()
    };
    let documents = match generated {
        Ok(documents) => documents,
        Err(error) => {
            eprintln!("schema generation failed: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    if let Err(error) = std::fs::create_dir_all(&output) {
        eprintln!("schema generation failed: {error}");
        return std::process::ExitCode::FAILURE;
    }
    for (name, contents) in documents {
        if let Err(error) = std::fs::write(output.join(name), contents) {
            eprintln!("schema generation failed: {error}");
            return std::process::ExitCode::FAILURE;
        }
    }
    std::process::ExitCode::SUCCESS
}

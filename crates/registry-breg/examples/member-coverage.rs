// SPDX-License-Identifier: Apache-2.0
//! Write or inspect for which parts of a compiled model the upgrade rehearsal
//! has a request.

use std::{env, error::Error, fs, path::Path};

use registry_breg::member_coverage::generate;

const USAGE: &str =
    "usage: member-coverage --output FILE | --missing PROJECT_ID | --beyond PROJECT_DIRECTORY";

fn main() -> Result<(), Box<dyn Error>> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    let [action, subject] = arguments.as_slice() else {
        return Err(USAGE.into());
    };
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lines = match action.as_str() {
        "--output" => {
            fs::write(subject, generate::coverage_file(&repository)?)?;
            Vec::new()
        }
        "--missing" => generate::missing(&repository, subject)?,
        "--beyond" => generate::beyond_the_requests(&repository, Path::new(subject))?,
        _ => return Err(USAGE.into()),
    };
    for line in lines {
        println!("{line}");
    }
    Ok(())
}

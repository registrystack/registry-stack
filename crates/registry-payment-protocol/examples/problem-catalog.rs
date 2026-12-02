// SPDX-License-Identifier: Apache-2.0

use registry_payment_protocol::PaymentProblemCode;
use serde_json::json;
use std::{env, fs, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (Some(flag), Some(output), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("usage: problem-catalog --output <file>");
        return ExitCode::from(2);
    };
    if flag != "--output" {
        eprintln!("usage: problem-catalog --output <file>");
        return ExitCode::from(2);
    }

    let entries: Vec<_> = PaymentProblemCode::ALL
        .iter()
        .copied()
        .map(|code| {
            json!({
                "uri": code.type_uri(),
                "code": code.as_str(),
                "title": code.as_str(),
                "description": code.description(),
                "httpStatuses": [code.status()],
            })
        })
        .collect();
    let mut bytes =
        serde_json::to_vec_pretty(&json!({"entries": entries})).expect("catalog serializes");
    bytes.push(b'\n');
    if fs::write(PathBuf::from(output), bytes).is_err() {
        eprintln!("problem catalog could not be written");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

// SPDX-License-Identifier: Apache-2.0

use std::process::ExitCode;

fn main() -> ExitCode {
    // Never let a parser's panic payload reach a terminal or an operator log.
    std::panic::set_hook(Box::new(|_| {
        eprintln!("error[registry-transform.internal-error] The command stopped unexpectedly.");
    }));
    std::panic::catch_unwind(registry_transform::run).unwrap_or(ExitCode::from(3))
}

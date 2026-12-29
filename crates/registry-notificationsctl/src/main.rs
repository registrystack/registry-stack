// SPDX-License-Identifier: Apache-2.0

//! The `notificationsctl` binary entry point.

use std::process::ExitCode;

fn main() -> ExitCode {
    registry_notificationsctl::main_entry()
}

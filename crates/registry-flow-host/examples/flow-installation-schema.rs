// SPDX-License-Identifier: Apache-2.0
use std::io::{self, Write};

fn main() -> io::Result<()> {
    if std::env::args_os().nth(1).is_some() {
        return Err(io::Error::other("expected no arguments"));
    }
    let bytes = registry_flow_host::installation::schema()?;
    io::stdout().write_all(&bytes)
}

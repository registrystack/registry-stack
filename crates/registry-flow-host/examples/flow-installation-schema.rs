// SPDX-License-Identifier: Apache-2.0
use std::io::{self, Write};

fn main() -> io::Result<()> {
    io::stdout().write_all(&registry_flow_host::installation::schema()?)
}
